#!/usr/bin/env python3
"""Loader and collector for tokio_poll_profiler.c (issue #648).

Finds Tokio executor polls that block a worker thread, and the call stacks
responsible, in an unmodified tessera-api binary. No recompilation or
redeployment is needed:

  * uprobe/uretprobe on every monomorphisation of
    tokio::runtime::task::raw::poll time each task poll on each worker
    thread, gated on scheduler::*::Context::run_task so blocking-pool work
    (spawn_blocking, the worker launch task) is not mistaken for a stall;
  * uprobes on known blocking hot spots (ark_groth16 prove/verify, the
    rocksdb_* C API, stellar-xdr codecs) attribute the time to a symbol;
  * a sched_switch tracepoint and a low-frequency CPU-clock perf event
    capture the off-CPU / on-CPU stack while the poll is stalled.

Every poll that runs for at least --min-stall-ms is streamed through a BPF
ring buffer. This collector turns those events into:

  tessera_tokio_poll_stall_seconds{cause}       histogram of stalled polls
  tessera_tokio_poll_stall_culprit_total{symbol} stalls attributed to a probe
  tessera_tokio_polls_total                      polls observed by the uprobe
  tessera_tokio_poll_stall_events_dropped_total  ring-buffer reservation failures

and folded stacks (Brendan Gregg's flamegraph.pl / speedscope / inferno
format) written to --folded-output periodically, on SIGUSR1 and at exit.

Requires root (or CAP_BPF + CAP_PERFMON + CAP_SYS_RESOURCE), BCC
(python3-bpfcc), Linux >= 5.8 (BPF ring buffer) and prometheus-client.

  sudo ./tokio_poll_profiler.py --pid "$(pgrep -f tessera-api)" \
      --folded-output /tmp/tokio-stalls.folded --port 9438
"""

from __future__ import annotations

import argparse
import ctypes as ct
import os
import re
import resource
import signal
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol, Sequence, Tuple

# prometheus_client is imported lazily in main() / TokioStallCollector so the
# pure helpers can be imported (and unit tested) without any third-party deps.

# --------------------------------------------------------------------------
# Symbols
# --------------------------------------------------------------------------

# tokio/src/runtime/task/raw.rs: `unsafe fn poll<T: Future, S: Schedule>(ptr)`
# is stored in each task's vtable, so a real symbol exists for every
# (future, scheduler) pair. Legacy mangling:
#   _ZN5tokio7runtime4task3raw4poll17h0123456789abcdefE
# v0 mangling (-C symbol-mangling-version=v0):
#   _RINvNtNtNtCs<hash>_5tokio7runtime4task3raw4poll...
DEFAULT_POLL_SYMBOL_RE = (
    r"^(_ZN5tokio7runtime4task3raw4poll17h[0-9a-f]{16}E"
    r"|_R.*NtNtNtC[0-9A-Za-z_]*5tokio7runtime4task3raw4poll.*)$"
)

# Scheduler frame that polls async tasks. raw::poll is also used by the
# blocking pool (spawn_blocking and the BlockingTask<Launch> each worker runs
# in), so polls are only timed while inside one of these.
DEFAULT_RUN_TASK_SYMBOL_RE = (
    r"^(_ZN5tokio7runtime9scheduler(12multi_thread6worker|14current_thread)"
    r"7Context8run_task17h[0-9a-f]{16}E"
    r"|_RNvM.*5tokio7runtime9scheduler(12multi_thread6worker|14current_thread).*7Context8run_task)$"
)

# Blocking hot spots known to end up on async workers in tessera-api. Each
# entry is an independent regex over mangled (or C) symbol names.
DEFAULT_SUSPECT_SYMBOL_RES: Tuple[str, ...] = (
    # Arkworks Groth16 proving / verification.
    r"^_ZN11ark_groth16.*(prove|verify).*",
    # rust-rocksdb links librocksdb statically and calls its C API.
    r"^rocksdb_(get|get_cf|multi_get|multi_get_cf|put|put_cf|write|delete|delete_cf"
    r"|flush|flush_cf|compact_range|compact_range_cf|open|create_iterator)$",
    # stellar-xdr encode/decode.
    r"^_ZN11stellar_xdr.*(read_xdr|write_xdr|from_xdr|to_xdr).*",
)

COUNTER_NAMES = ("polls", "stalls", "ringbuf_drops", "depth_overflow")
STACK_NONE = -1

# Stalls start at --min-stall-ms (10ms by default); buckets cover 10ms .. 10s.
STALL_BUCKETS: Tuple[float, ...] = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

CAUSE_SUSPECT = "suspect"
CAUSE_OFF_CPU = "off_cpu"
CAUSE_ON_CPU = "on_cpu"
CAUSE_UNKNOWN = "unknown"
CAUSES = (CAUSE_SUSPECT, CAUSE_OFF_CPU, CAUSE_ON_CPU, CAUSE_UNKNOWN)

MAX_FOLDED_STACKS = 10_000
OTHER_STACK = "[other stacks]"


class StallEventStruct(ct.Structure):
    """Mirror of `struct stall_event` in tokio_poll_profiler.c (96 bytes)."""

    _fields_ = [
        ("start_ns", ct.c_uint64),
        ("duration_ns", ct.c_uint64),
        ("best_off_ns", ct.c_uint64),
        ("total_off_ns", ct.c_uint64),
        ("suspect_ip", ct.c_uint64),
        ("suspect_ns", ct.c_uint64),
        ("pid", ct.c_uint32),
        ("tid", ct.c_uint32),
        ("cpu_samples", ct.c_uint32),
        ("off_ustack", ct.c_int32),
        ("off_kstack", ct.c_int32),
        ("cpu_ustack", ct.c_int32),
        ("cpu_kstack", ct.c_int32),
        ("suspect_ustack", ct.c_int32),
        ("comm", ct.c_char * 16),
    ]


@dataclass
class StallEvent:
    start_ns: int
    duration_ns: int
    pid: int
    tid: int
    comm: str = ""
    best_off_ns: int = 0
    total_off_ns: int = 0
    cpu_samples: int = 0
    suspect_ip: int = 0
    suspect_ns: int = 0
    off_ustack: int = STACK_NONE
    off_kstack: int = STACK_NONE
    cpu_ustack: int = STACK_NONE
    cpu_kstack: int = STACK_NONE
    suspect_ustack: int = STACK_NONE

    @property
    def duration_seconds(self) -> float:
        return self.duration_ns / 1e9


def coerce_event(raw: Any) -> StallEvent:
    """Normalise a ring-buffer struct (or a dict in unit tests)."""

    def get(name: str, default: Any = 0) -> Any:
        if isinstance(raw, dict):
            return raw.get(name, default)
        return getattr(raw, name, default)

    comm = get("comm", b"")
    if isinstance(comm, bytes):
        comm = comm.split(b"\0", 1)[0].decode("utf-8", "replace")
    return StallEvent(
        start_ns=int(get("start_ns")),
        duration_ns=int(get("duration_ns")),
        pid=int(get("pid")),
        tid=int(get("tid")),
        comm=str(comm),
        best_off_ns=int(get("best_off_ns")),
        total_off_ns=int(get("total_off_ns")),
        cpu_samples=int(get("cpu_samples")),
        suspect_ip=int(get("suspect_ip")),
        suspect_ns=int(get("suspect_ns")),
        off_ustack=int(get("off_ustack", STACK_NONE)),
        off_kstack=int(get("off_kstack", STACK_NONE)),
        cpu_ustack=int(get("cpu_ustack", STACK_NONE)),
        cpu_kstack=int(get("cpu_kstack", STACK_NONE)),
        suspect_ustack=int(get("suspect_ustack", STACK_NONE)),
    )


def classify_cause(event: StallEvent) -> str:
    """Pick the evidence that best explains a stalled poll.

    A suspect probe or an off-CPU interval covering at least half the poll
    wins outright. Then come CPU samples (taken only once the poll is
    already over the threshold), then any partial evidence.
    """
    half = event.duration_ns / 2
    if event.suspect_ip and event.suspect_ns >= half:
        return CAUSE_SUSPECT
    if event.best_off_ns >= half and event.off_ustack >= 0:
        return CAUSE_OFF_CPU
    if event.cpu_samples > 0 and event.cpu_ustack >= 0:
        return CAUSE_ON_CPU
    if event.best_off_ns > 0 and event.off_ustack >= 0:
        return CAUSE_OFF_CPU
    if event.suspect_ip:
        return CAUSE_SUSPECT
    return CAUSE_UNKNOWN


def stacks_for_cause(event: StallEvent, cause: str) -> Tuple[int, int]:
    """(user stack id, kernel stack id) carrying the evidence for `cause`."""
    if cause == CAUSE_SUSPECT:
        return event.suspect_ustack, STACK_NONE
    if cause == CAUSE_OFF_CPU:
        return event.off_ustack, event.off_kstack
    if cause == CAUSE_ON_CPU:
        return event.cpu_ustack, event.cpu_kstack
    return STACK_NONE, STACK_NONE


def sanitize_frame(frame: str) -> str:
    """Folded stacks use ';' between frames and a trailing ' <count>'."""
    return frame.replace(";", ":").replace("\n", " ").strip() or "[unknown]"


def fold(frames: Iterable[str]) -> str:
    return ";".join(sanitize_frame(f) for f in frames)


class StackResolver(Protocol):
    def user_frames(self, stack_id: int, pid: int) -> List[str]:
        """Frames leaf-first, as returned by the kernel stack walk."""

    def kernel_frames(self, stack_id: int) -> List[str]:
        """Frames leaf-first."""

    def symbol(self, address: int, pid: int) -> str:
        ...


def build_folded_stack(event: StallEvent, cause: str, resolver: StackResolver) -> str:
    """`comm;[cause];user root..leaf;kernel root..leaf_[k]` for one stall."""
    ustack, kstack = stacks_for_cause(event, cause)
    frames: List[str] = [event.comm or str(event.pid), f"[{cause.replace('_', '-')}]"]

    if ustack >= 0:
        user = resolver.user_frames(ustack, event.pid)
        frames.extend(reversed(user))
    elif cause != CAUSE_UNKNOWN:
        frames.append("[missing user stack]")

    if cause == CAUSE_SUSPECT and event.suspect_ip:
        # The stack is taken at the suspect's entry, so its leaf is the caller
        # of the suspect; append the suspect itself so it shows on top.
        name = resolver.symbol(event.suspect_ip, event.pid)
        if not frames or frames[-1] != name:
            frames.append(name)

    if kstack >= 0:
        frames.extend(f"{f}_[k]" for f in reversed(resolver.kernel_frames(kstack)))
    return fold(frames)


# --------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------


@dataclass
class StallRecord:
    """What the collector remembers about a recent stall (for logs/tests)."""

    event: StallEvent
    cause: str
    folded: str
    culprit: str


@dataclass
class StallAggregator:
    """Thread-safe state shared by the ring-buffer thread and the exporter."""

    buckets: Tuple[float, ...] = STALL_BUCKETS
    max_folded: int = MAX_FOLDED_STACKS
    recent_size: int = 256

    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _bucket_counts: Dict[str, List[int]] = field(default_factory=dict)
    _sums: Dict[str, float] = field(default_factory=dict)
    _counts: Dict[str, int] = field(default_factory=dict)
    _culprits: Dict[str, int] = field(default_factory=dict)
    _folded: Dict[str, int] = field(default_factory=dict)
    _recent: deque = field(default_factory=deque)

    def observe(self, event: StallEvent, cause: str, folded: str, culprit: str = "") -> StallRecord:
        seconds = event.duration_seconds
        weight_us = max(1, event.duration_ns // 1000)
        record = StallRecord(event=event, cause=cause, folded=folded, culprit=culprit)
        with self._lock:
            counts = self._bucket_counts.setdefault(cause, [0] * len(self.buckets))
            for i, bound in enumerate(self.buckets):
                if seconds <= bound:
                    counts[i] += 1
            self._sums[cause] = self._sums.get(cause, 0.0) + seconds
            self._counts[cause] = self._counts.get(cause, 0) + 1
            if culprit:
                self._culprits[culprit] = self._culprits.get(culprit, 0) + 1

            key = folded
            if key not in self._folded and len(self._folded) >= self.max_folded:
                key = OTHER_STACK
            self._folded[key] = self._folded.get(key, 0) + weight_us

            self._recent.append(record)
            while len(self._recent) > self.recent_size:
                self._recent.popleft()
        return record

    def histogram(self) -> Dict[str, Tuple[List[Tuple[str, int]], float]]:
        with self._lock:
            out = {}
            for cause, counts in self._bucket_counts.items():
                buckets = [(repr(float(b)), c) for b, c in zip(self.buckets, counts)]
                buckets.append(("+Inf", self._counts[cause]))
                out[cause] = (buckets, self._sums[cause])
            return out

    def culprits(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._culprits)

    def folded_lines(self) -> List[str]:
        """Folded stacks weighted by stalled microseconds, heaviest first."""
        with self._lock:
            items = sorted(self._folded.items(), key=lambda kv: (-kv[1], kv[0]))
        return [f"{stack} {weight}" for stack, weight in items]

    def recent(self) -> List[StallRecord]:
        with self._lock:
            return list(self._recent)

    def write_folded(self, path: str) -> None:
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for line in self.folded_lines():
                fh.write(line + "\n")
        os.replace(tmp, path)


def process_event(
    raw: Any,
    aggregator: StallAggregator,
    resolver: StackResolver,
    on_stall: Optional[Callable[[StallRecord], None]] = None,
) -> StallRecord:
    event = coerce_event(raw)
    cause = classify_cause(event)
    folded = build_folded_stack(event, cause, resolver)
    culprit = resolver.symbol(event.suspect_ip, event.pid) if event.suspect_ip else ""
    record = aggregator.observe(event, cause, folded, culprit)
    if on_stall is not None:
        on_stall(record)
    return record


class TokioStallCollector:
    """prometheus_client custom collector; never touches BPF maps except counters."""

    def __init__(self, aggregator: StallAggregator, counter_source: Optional[Callable[[], Dict[str, int]]] = None):
        self.aggregator = aggregator
        self.counter_source = counter_source

    def describe(self):
        return []

    def collect(self):
        from prometheus_client.core import CounterMetricFamily, HistogramMetricFamily

        hist = HistogramMetricFamily(
            "tessera_tokio_poll_stall_seconds",
            "Duration of Tokio task polls that blocked a worker thread for at least "
            "the profiler threshold, by the evidence that explains the stall.",
            labels=["cause"],
        )
        for cause, (buckets, total) in sorted(self.aggregator.histogram().items()):
            hist.add_metric([cause], buckets, sum_value=total)
        yield hist

        culprits = CounterMetricFamily(
            "tessera_tokio_poll_stall_culprit_total",
            "Stalled polls during which a probed blocking symbol ran.",
            labels=["symbol"],
        )
        for symbol, count in sorted(self.aggregator.culprits().items()):
            culprits.add_metric([symbol], count)
        yield culprits

        if self.counter_source is not None:
            try:
                counters = self.counter_source()
            except Exception as exc:  # map read failures must not break scrapes
                print(f"[tokio-poll-profiler] counter read failed: {exc}", file=sys.stderr)
                counters = {}
            polls = CounterMetricFamily(
                "tessera_tokio_polls",
                "Outermost Tokio task polls observed by the uprobe.",
            )
            polls.add_metric([], counters.get("polls", 0))
            yield polls
            drops = CounterMetricFamily(
                "tessera_tokio_poll_stall_events_dropped",
                "Stall events lost because the BPF ring buffer was full.",
            )
            drops.add_metric([], counters.get("ringbuf_drops", 0))
            yield drops


# --------------------------------------------------------------------------
# BCC glue (not exercised by unit tests)
# --------------------------------------------------------------------------


def _decode(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class BccStackResolver:
    def __init__(self, bpf):
        self.bpf = bpf
        self.table = bpf["stack_traces"]

    def _walk(self, stack_id: int) -> List[int]:
        try:
            return list(self.table.walk(stack_id))
        except KeyError:
            return []

    def user_frames(self, stack_id: int, pid: int) -> List[str]:
        return [self.symbol(addr, pid) for addr in self._walk(stack_id)]

    def kernel_frames(self, stack_id: int) -> List[str]:
        return [_decode(self.bpf.ksym(addr)) for addr in self._walk(stack_id)]

    def symbol(self, address: int, pid: int) -> str:
        return _decode(self.bpf.sym(address, pid, show_module=False, show_offset=False, demangle=True))


def resolve_binary(pid: Optional[int], binary: Optional[str]) -> str:
    if binary:
        return binary
    if pid is None:
        raise ValueError("either --pid or --binary is required")
    # Works across mount namespaces (containers): the kernel resolves the link.
    return f"/proc/{pid}/exe"


def find_symbols(bcc_module, binary: str, pattern: str) -> List[Tuple[str, int]]:
    """Unique (name, address) pairs for symbols matching `pattern`."""
    try:
        found = bcc_module.BPF.get_user_functions_and_addresses(binary, pattern)
    except Exception:
        return []
    seen = set()
    out = []
    for name, addr in found:
        if addr in seen:
            continue  # identical-code-folded monomorphisations share an address
        seen.add(addr)
        out.append((_decode(name), addr))
    return out


def attach_uprobe_pair(bpf, binary: str, symbols: Sequence[Tuple[str, int]], pid: int,
                       enter_fn: str, return_fn: str) -> int:
    for _name, addr in symbols:
        bpf.attach_uprobe(name=binary, addr=addr, fn_name=enter_fn, pid=pid)
        bpf.attach_uretprobe(name=binary, addr=addr, fn_name=return_fn, pid=pid)
    return len(symbols)


def raise_fd_limit(needed: int) -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = min(hard, max(soft, needed + 256)) if hard != resource.RLIM_INFINITY else max(soft, needed + 256)
    if want > soft:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))


class TokioPollProfiler:
    """Owns the BPF object, the probes and the ring-buffer polling thread."""

    def __init__(
        self,
        *,
        pid: Optional[int] = None,
        binary: Optional[str] = None,
        min_stall_ms: float = 10.0,
        poll_symbol_re: str = DEFAULT_POLL_SYMBOL_RE,
        run_task_symbol_re: str = DEFAULT_RUN_TASK_SYMBOL_RE,
        suspect_symbol_res: Sequence[str] = DEFAULT_SUSPECT_SYMBOL_RES,
        sample_freq: int = 49,
        max_probes: int = 8192,
        aggregator: Optional[StallAggregator] = None,
        on_stall: Optional[Callable[[StallRecord], None]] = None,
        bcc_module=None,
    ):
        if bcc_module is None:
            import bcc as bcc_module  # type: ignore[import-not-found,no-redef]
        self.bcc = bcc_module
        self.pid = pid
        self.binary = resolve_binary(pid, binary)
        self.min_stall_ns = int(min_stall_ms * 1_000_000)
        self.poll_symbol_re = poll_symbol_re
        self.run_task_symbol_re = run_task_symbol_re
        self.run_task_symbols: List[Tuple[str, int]] = []
        self.suspect_symbol_res = tuple(suspect_symbol_res)
        self.sample_freq = sample_freq
        self.max_probes = max_probes
        self.aggregator = aggregator or StallAggregator()
        self.on_stall = on_stall
        self.stop_event = threading.Event()
        self.bpf = None
        self.poll_symbols: List[Tuple[str, int]] = []
        self.suspect_symbols: List[Tuple[str, int]] = []
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "TokioPollProfiler":
        self.poll_symbols = find_symbols(self.bcc, self.binary, self.poll_symbol_re)
        if not self.poll_symbols:
            raise RuntimeError(
                f"no symbol in {self.binary} matches {self.poll_symbol_re!r}; is the binary "
                "stripped of .symtab? (uprobes need symbols, not debug info)"
            )
        self.run_task_symbols = find_symbols(self.bcc, self.binary, self.run_task_symbol_re)
        if not self.run_task_symbols:
            print(
                "[tokio-poll-profiler] warning: Context::run_task not found (inlined?); "
                "timing every raw::poll, so long spawn_blocking jobs will show up as stalls",
                file=sys.stderr,
            )
        for pattern in self.suspect_symbol_res:
            self.suspect_symbols.extend(find_symbols(self.bcc, self.binary, pattern))

        probes = 2 * (len(self.poll_symbols) + len(self.run_task_symbols) + len(self.suspect_symbols))
        if probes > self.max_probes:
            raise RuntimeError(f"{probes} probes needed, above --max-probes={self.max_probes}")
        # BCC refuses more than 1000 open probes by default; every probe is an fd.
        self.bcc.BPF._probe_limit = max(getattr(self.bcc.BPF, "_probe_limit", 1000), probes + 64)
        raise_fd_limit(probes + 64)

        source = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tokio_poll_profiler.c")
        cflags = [
            f"-DMIN_STALL_NS={self.min_stall_ns}ULL",
            f"-DTARGET_TGID={self.pid or 0}",
            f"-DTASK_CONTEXT_GATE={1 if self.run_task_symbols else 0}",
        ]
        self.bpf = self.bcc.BPF(src_file=source, cflags=cflags)

        attach_pid = self.pid if self.pid else -1
        attach_uprobe_pair(self.bpf, self.binary, self.run_task_symbols, attach_pid,
                           "sched_task_enter", "sched_task_return")
        attach_uprobe_pair(self.bpf, self.binary, self.poll_symbols, attach_pid, "poll_enter", "poll_return")
        attach_uprobe_pair(self.bpf, self.binary, self.suspect_symbols, attach_pid,
                           "suspect_enter", "suspect_return")
        if self.sample_freq > 0:
            # System-wide per CPU (a pid-scoped perf event would only follow
            # the main thread); TARGET_TGID filters in the kernel.
            self.bpf.attach_perf_event(
                ev_type=self.bcc.PerfType.SOFTWARE,
                ev_config=self.bcc.PerfSWConfig.CPU_CLOCK,
                fn_name="on_cpu_sample",
                sample_freq=self.sample_freq,
            )

        resolver = BccStackResolver(self.bpf)
        ring = self.bpf["stall_events"]

        def on_event(_ctx: Any, data: Any, _size: int) -> None:
            try:
                raw = ct.cast(data, ct.POINTER(StallEventStruct)).contents
                process_event(raw, self.aggregator, resolver, self.on_stall)
            except Exception as exc:  # never let a bad record kill the poller
                print(f"[tokio-poll-profiler] dropping event: {exc}", file=sys.stderr)

        ring.open_ring_buffer(on_event)
        self._thread = threading.Thread(target=self._poll_loop, name="tokio-stall-ringbuf", daemon=True)
        self._thread.start()
        return self

    def _poll_loop(self) -> None:
        while not self.stop_event.is_set():
            self.bpf.ring_buffer_poll(timeout=200)

    def counters(self) -> Dict[str, int]:
        if self.bpf is None:
            return {}
        table = self.bpf["counters"]
        out = {}
        for idx, name in enumerate(COUNTER_NAMES):
            values = table[ct.c_int(idx)]
            out[name] = int(sum(values))
        return out

    def stop(self) -> None:
        self.stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self.bpf is not None:
            self.bpf.ring_buffer_consume()
            self.bpf.cleanup()
            self.bpf = None


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--pid", type=int, help="tessera-api process id to trace")
    target.add_argument("--binary", help="trace every process running this executable")
    parser.add_argument("--min-stall-ms", type=float, default=10.0,
                        help="report polls at least this long (default 10ms)")
    parser.add_argument("--poll-symbol-re", default=DEFAULT_POLL_SYMBOL_RE,
                        help="regex over mangled symbols for the per-task poll entry")
    parser.add_argument("--run-task-symbol-re", default=DEFAULT_RUN_TASK_SYMBOL_RE,
                        help="regex for the scheduler frame that polls async tasks")
    parser.add_argument("--suspect-symbol-re", action="append", default=None,
                        help="extra blocking-symbol regex (repeatable); replaces the defaults")
    parser.add_argument("--no-default-suspects", action="store_true",
                        help="do not probe ark_groth16 / rocksdb / stellar-xdr symbols")
    parser.add_argument("--sample-freq", type=int, default=49,
                        help="CPU-clock sampling frequency in Hz for on-CPU stalls (0 disables)")
    parser.add_argument("--max-probes", type=int, default=8192,
                        help="refuse to attach more uprobes than this")
    parser.add_argument("--folded-output", help="write folded stacks to this file")
    parser.add_argument("--folded-interval", type=float, default=30.0,
                        help="seconds between folded-stack snapshots")
    parser.add_argument("--addr", default="0.0.0.0", help="metrics listen address")
    parser.add_argument("--port", type=int, default=9438, help="metrics listen port")
    parser.add_argument("--verbose", "-v", action="store_true", help="log every stall")
    args = parser.parse_args(argv)

    if args.pid is not None and args.pid <= 0:
        parser.error("--pid must be positive")
    if not 0.1 <= args.min_stall_ms <= 60_000:
        parser.error("--min-stall-ms must be between 0.1 and 60000")
    if not 0 <= args.sample_freq <= 999:
        parser.error("--sample-freq must be between 0 and 999")
    if args.folded_interval <= 0:
        parser.error("--folded-interval must be positive")
    for pattern in [args.poll_symbol_re, args.run_task_symbol_re] + (args.suspect_symbol_re or []):
        try:
            re.compile(pattern)
        except re.error as exc:
            parser.error(f"invalid regex {pattern!r}: {exc}")

    if args.suspect_symbol_re is not None:
        args.suspects = tuple(args.suspect_symbol_re)
    elif args.no_default_suspects:
        args.suspects = ()
    else:
        args.suspects = DEFAULT_SUSPECT_SYMBOL_RES
    return args


def format_stall(record: StallRecord) -> str:
    ev = record.event
    culprit = f" culprit={record.culprit}" if record.culprit else ""
    return (f"[tokio-poll-profiler] stall {ev.duration_ns / 1e6:.1f}ms tid={ev.tid} "
            f"cause={record.cause}{culprit} stack={record.folded}")


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.pid is not None and not os.path.exists(f"/proc/{args.pid}"):
        print(f"[tokio-poll-profiler] no such process {args.pid}", file=sys.stderr)
        return 2

    from prometheus_client import REGISTRY, start_http_server

    on_stall = (lambda rec: print(format_stall(rec), file=sys.stderr, flush=True)) if args.verbose else None
    profiler = TokioPollProfiler(
        pid=args.pid,
        binary=args.binary,
        min_stall_ms=args.min_stall_ms,
        poll_symbol_re=args.poll_symbol_re,
        run_task_symbol_re=args.run_task_symbol_re,
        suspect_symbol_res=args.suspects,
        sample_freq=args.sample_freq,
        max_probes=args.max_probes,
        on_stall=on_stall,
    )
    try:
        profiler.start()
    except RuntimeError as exc:
        print(f"[tokio-poll-profiler] {exc}", file=sys.stderr)
        return 2

    print(
        f"[tokio-poll-profiler] attached to {len(profiler.poll_symbols)} poll, "
        f"{len(profiler.run_task_symbols)} run_task and "
        f"{len(profiler.suspect_symbols)} suspect symbols in {profiler.binary}",
        file=sys.stderr, flush=True,
    )
    REGISTRY.register(TokioStallCollector(profiler.aggregator, profiler.counters))
    start_http_server(args.port, addr=args.addr)

    stop = threading.Event()
    dump_now = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    signal.signal(signal.SIGUSR1, lambda *_: dump_now.set())

    def dump() -> None:
        if args.folded_output:
            profiler.aggregator.write_folded(args.folded_output)

    next_dump = time.monotonic() + args.folded_interval
    try:
        while not stop.wait(0.5):
            if dump_now.is_set() or time.monotonic() >= next_dump:
                dump_now.clear()
                dump()
                next_dump = time.monotonic() + args.folded_interval
    finally:
        profiler.stop()
        dump()
        print("[tokio-poll-profiler] detached", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
