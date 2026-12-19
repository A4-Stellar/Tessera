#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Tokio executor poll-stall profiler (issue #96).

Loads ``tokio_stall_profiler.c`` with BCC and attaches it to a running
``tessera-api`` without recompiling it:

* uprobe/uretprobe on every ``tokio::runtime::task::raw::poll`` instance;
* a CPU-clock perf event and the ``sched:sched_switch`` tracepoint, which
  record the on-CPU and off-CPU user stacks of a poll that has run too long;
* uprobes on ``ark_groth16`` proving and RocksDB entry points, timing the
  longest such call inside each poll.

Every poll longer than ``--threshold-ms`` (default 10ms) arrives through a
BPF ring buffer. The collector resolves its stacks and:

* exports ``tessera_tokio_poll_stall_seconds{kind,blocking_call}`` (Prometheus
  histogram) plus poll/stall/drop counters on ``--port`` (default 9438);
* keeps folded stacks (``comm;[kind];root;...;leaf <stall ms>``), the input
  format of ``flamegraph.pl`` and ``inferno-flamegraph``, and with
  ``--flamegraph-dir`` writes a ``.folded`` file, and an SVG when one of those
  tools is on PATH, every ``--flamegraph-interval`` seconds that saw a stall.

Requires root (or CAP_BPF + CAP_PERFMON), BCC (python3-bpfcc), a kernel with
BPF ring buffers (>= 5.8) and prometheus-client. The target needs symbols
(not stripped) and frame pointers (``RUSTFLAGS="-C force-frame-pointers=yes"``)
for readable stacks.

    sudo ./tokio_stall_profiler.py --pid "$(pgrep -f tessera-api)" \\
        --flamegraph-dir /var/lib/tessera/stalls
    curl -s localhost:9438/metrics | grep tessera_tokio_poll_stall
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

EBPF_DIR = Path(__file__).resolve().parent
BPF_SOURCE_PATH = EBPF_DIR / "tokio_stall_profiler.c"

# --- symbols ---------------------------------------------------------------

# tokio::runtime::task::raw::poll::<T, S> — legacy (``_ZN...17h<hash>E``) and
# v0 (``_RNv...``) Rust mangling. Every monomorphised instance matches.
TOKIO_POLL_SYMBOL_RE = (
    r"^(_ZN5tokio7runtime4task3raw4poll17h[0-9a-f]{16}E"
    r"|_RN.*5tokio7runtime4task3raw4poll.*)$"
)

# Blocking calls timed inside a poll. Each class maps to a probe function in
# the BPF program; unmatched classes are skipped with a notice.
DEFAULT_BLOCKING_SYMBOLS = {
    # ark_groth16 proving and verification (Groth16::prove, create_random_proof,
    # create_proof_with_reduction, verify_proof...).
    "ark_groth16": r"^_ZN11ark_groth16.*(prove|create_random_proof|create_proof|verify_proof).*",
    # RocksDB: the C API rust-rocksdb calls, and the C++ DBImpl read/write paths.
    "rocksdb": (
        r"^(rocksdb_(get|get_cf|put|put_cf|write|delete|delete_cf|multi_get|multi_get_cf"
        r"|flush|compact_range)|_ZN7rocksdb6DBImpl(3Get|5Write|7GetImpl|8MultiGet)).*"
    ),
}

BLOCKING_CLASS_NAMES = {0: "none", 1: "ark_groth16", 2: "rocksdb", 3: "custom"}
BLOCKING_PROBES = {
    "ark_groth16": "ark_groth16_enter",
    "rocksdb": "rocksdb_enter",
    "custom": "custom_blocking_enter",
}

_LEGACY_ESCAPES = [
    ("$SP$", "@"), ("$BP$", "*"), ("$RF$", "&"), ("$LT$", "<"), ("$GT$", ">"),
    ("$LP$", "("), ("$RP$", ")"), ("$C$", ","), ("$u7e$", "~"), ("$u20$", " "),
    ("$u27$", "'"), ("$u5b$", "["), ("$u5d$", "]"), ("$u7b$", "{"), ("$u7d$", "}"),
    ("$u3b$", ";"), ("$u2b$", "+"), ("$u22$", '"'), ("..", "::"),
]
_HASH_SEGMENT = re.compile(r"^h[0-9a-f]{16}$")


def demangle_rust_legacy(symbol: str) -> str:
    """Demangle a legacy Rust symbol (``_ZN...E``); other names are returned as is.

    >>> demangle_rust_legacy("_ZN5tokio7runtime4task3raw4poll17h0123456789abcdefE")
    'tokio::runtime::task::raw::poll'
    """
    if not (symbol.startswith("_ZN") and "E" in symbol[3:]):
        return symbol
    rest, parts = symbol[3:], []
    while rest and rest[0] != "E":
        match = re.match(r"(\d+)", rest)
        if not match:
            return symbol
        length = int(match.group(1))
        start = len(match.group(1))
        ident = rest[start:start + length]
        if len(ident) != length:
            return symbol
        parts.append(ident)
        rest = rest[start + length:]
    if not rest.startswith("E"):
        return symbol
    if parts and _HASH_SEGMENT.match(parts[-1]):
        parts.pop()
    demangled = []
    for part in parts:
        if part.startswith("_$"):
            part = part[1:]
        for escape, char in _LEGACY_ESCAPES:
            part = part.replace(escape, char)
        demangled.append(part)
    return "::".join(demangled)


def matching_symbols(symbols: Iterable[str], pattern: str) -> list[str]:
    """Symbols matching an attach regex, in a stable order."""
    regex = re.compile(pattern)
    return sorted({s for s in symbols if regex.match(s)})


# --- events ----------------------------------------------------------------

EVENT_STRUCT = struct.Struct("<4Q2I3i2I16s4x")  # struct stall_event, 80 bytes


@dataclass(frozen=True)
class StallEvent:
    timestamp_ns: int
    duration_ns: int
    off_cpu_ns: int
    blocking_ns: int
    pid: int
    tid: int
    entry_stack_id: int
    on_cpu_stack_id: int
    off_cpu_stack_id: int
    blocking_class: int
    on_cpu_samples: int
    comm: str

    @property
    def blocking_call(self) -> str:
        return BLOCKING_CLASS_NAMES.get(self.blocking_class, "unknown")

    def classify(self) -> tuple[str, int]:
        """``(kind, stack id)`` of the best evidence of what stalled the poll.

        Off-CPU when the thread spent at least half the poll switched out
        (sleep, blocking I/O, lock waits), otherwise on-CPU (busy work). Falls
        back to whichever stack exists, then to poll's caller.
        """
        if self.off_cpu_stack_id >= 0 and self.off_cpu_ns * 2 >= self.duration_ns:
            return "off_cpu", self.off_cpu_stack_id
        if self.on_cpu_stack_id >= 0:
            return "on_cpu", self.on_cpu_stack_id
        if self.off_cpu_stack_id >= 0:
            return "off_cpu", self.off_cpu_stack_id
        return "unknown", self.entry_stack_id


def decode_event(raw: bytes) -> StallEvent:
    fields = EVENT_STRUCT.unpack_from(raw)
    comm = fields[11].split(b"\0", 1)[0].decode("utf-8", "replace")
    return StallEvent(*fields[:11], comm=comm)


def fold_stack(frames_leaf_first: list[str], comm: str, kind: str) -> str:
    """One folded-stack line key: ``comm;[kind];root;...;leaf``."""
    clean = [f.replace(";", ":").replace(" ", "_") or "[unknown]" for f in reversed(frames_leaf_first)]
    return ";".join([comm.replace(";", ":") or "[unknown]", f"[{kind}]", *clean])


# --- aggregation -----------------------------------------------------------

STALL_BUCKETS_SECONDS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


@dataclass
class StallAggregator:
    """Folded stacks and histogram state, shared by the ring-buffer thread,
    the Prometheus collector and the flamegraph capturer."""

    buckets: tuple[float, ...] = STALL_BUCKETS_SECONDS
    histograms: dict[tuple[str, str], list[int]] = field(default_factory=dict)
    sums: dict[tuple[str, str], float] = field(default_factory=lambda: defaultdict(float))
    counts: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))
    folded: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    # Folded stacks since the last flamegraph capture.
    pending: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    bpf_counters: dict[str, int] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, event: StallEvent, frames_leaf_first: list[str]) -> str:
        kind, _ = event.classify()
        seconds = event.duration_ns / 1e9
        key = (kind, event.blocking_call)
        line = fold_stack(frames_leaf_first, event.comm, kind)
        weight = max(1, round(event.duration_ns / 1e6))  # flamegraph width = stall ms
        with self.lock:
            counts = self.histograms.setdefault(key, [0] * len(self.buckets))
            for i, bound in enumerate(self.buckets):
                if seconds <= bound:
                    counts[i] += 1
            self.sums[key] += seconds
            self.counts[key] += 1
            self.folded[line] += weight
            self.pending[line] += weight
        return line

    def folded_text(self, pending_only: bool = False, reset_pending: bool = False) -> str:
        with self.lock:
            source = self.pending if pending_only else self.folded
            text = "".join(f"{line} {count}\n" for line, count in sorted(source.items()))
            if reset_pending:
                self.pending = defaultdict(int)
        return text

    def cumulative(self, key: tuple[str, str]) -> list[tuple[str, int]]:
        counts = self.histograms.get(key, [0] * len(self.buckets))
        out = [(_go_float(bound), count) for bound, count in zip(self.buckets, counts)]
        out.append(("+Inf", self.counts.get(key, 0)))
        return out


def _go_float(value: float) -> str:
    text = repr(float(value))
    return text[:-2] if text.endswith(".0") else text


class StallCollector:
    """prometheus_client custom collector reading only the aggregator."""

    def __init__(self, aggregator: StallAggregator):
        self.aggregator = aggregator

    def collect(self):
        from prometheus_client.core import CounterMetricFamily, HistogramMetricFamily

        agg = self.aggregator
        hist = HistogramMetricFamily(
            "tessera_tokio_poll_stall_seconds",
            "Tokio task polls that ran longer than the stall threshold, measured "
            "with eBPF uprobes on tokio::runtime::task::raw::poll. kind is on_cpu "
            "(busy) or off_cpu (blocked); blocking_call is the longest probed "
            "ark_groth16/RocksDB call inside the poll.",
            labels=["kind", "blocking_call"],
        )
        with agg.lock:
            keys = sorted(agg.histograms)
            for key in keys:
                hist.add_metric(list(key), agg.cumulative(key), sum_value=agg.sums[key])
            counters = dict(agg.bpf_counters)
        yield hist

        for name, help_text, value in (
            ("tessera_tokio_polls_total", "Task polls observed by the profiler.", counters.get("polls", 0)),
            ("tessera_tokio_poll_stalls_total", "Task polls over the stall threshold.", counters.get("stalls", 0)),
            ("tessera_tokio_poll_stall_events_dropped_total",
             "Stall events dropped because the BPF ring buffer was full.", counters.get("dropped", 0)),
        ):
            metric = CounterMetricFamily(name, help_text)
            metric.add_metric([], value)
            yield metric


# --- flamegraphs -----------------------------------------------------------

def flamegraph_tool() -> Optional[str]:
    for tool in ("inferno-flamegraph", "flamegraph.pl"):
        found = shutil.which(tool)
        if found:
            return found
    return None


def render_command(tool: str, folded: Path, title: str) -> list[str]:
    return [tool, "--title", title, "--countname", "ms", str(folded)]


class FlamegraphCapturer:
    """Writes the folded stacks of every interval that saw a stall."""

    def __init__(self, aggregator: StallAggregator, directory: Path,
                 tool: Optional[str] = None,
                 run: Callable[..., subprocess.CompletedProcess] = subprocess.run):
        self.aggregator = aggregator
        self.directory = directory
        self.tool = tool
        self.run = run

    def capture(self, now: Optional[_dt.datetime] = None) -> Optional[Path]:
        text = self.aggregator.folded_text(pending_only=True, reset_pending=True)
        if not text:
            return None
        now = now or _dt.datetime.now(_dt.timezone.utc)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        self.directory.mkdir(parents=True, exist_ok=True)
        folded = self.directory / f"tokio-stalls-{stamp}.folded"
        folded.write_text(text, encoding="utf-8")
        if self.tool:
            svg = folded.with_suffix(".svg")
            with svg.open("wb") as out:
                self.run(render_command(self.tool, folded, f"Tokio poll stalls {stamp}"),
                         stdout=out, check=False)
        return folded


def cpu_overhead_percent(baseline_cpu_per_op: float, profiled_cpu_per_op: float) -> float:
    """Extra CPU per operation the profiler costs, in percent of the baseline."""
    if baseline_cpu_per_op <= 0:
        raise ValueError("baseline CPU per operation must be positive")
    return (profiled_cpu_per_op - baseline_cpu_per_op) / baseline_cpu_per_op * 100.0


# --- live profiling (BCC) --------------------------------------------------

def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pid", type=int, required=True, help="tessera-api process id")
    parser.add_argument("--binary", help="binary to probe (default: /proc/<pid>/exe)")
    parser.add_argument("--threshold-ms", type=float, default=10.0, help="stall threshold (default 10)")
    parser.add_argument("--sample-hz", type=int, default=99, help="on-CPU sampling frequency")
    parser.add_argument("--port", type=int, default=9438, help="Prometheus port (0 disables)")
    parser.add_argument("--flamegraph-dir", type=Path, help="write folded stacks / SVGs here")
    parser.add_argument("--flamegraph-interval", type=float, default=60.0)
    parser.add_argument("--folded-out", type=Path, help="write all folded stacks here on exit")
    parser.add_argument("--duration", type=float, default=0.0, help="stop after N seconds (0 = run until signalled)")
    parser.add_argument("--blocking-symbol-re", default="", help="extra blocking-call symbol regex (class custom)")
    parser.add_argument("--no-default-blocking-probes", action="store_true",
                        help="do not probe ark_groth16 / RocksDB symbols")
    args = parser.parse_args(argv)
    if args.threshold_ms <= 0:
        parser.error("--threshold-ms must be positive")
    return args


def _resolve_frames(bpf, stack_id: int, pid: int) -> list[str]:
    if stack_id < 0:
        return ["[no stack]"]
    stacks = bpf["stack_traces"]
    frames = []
    try:
        for addr in stacks.walk(stack_id):
            name = bpf.sym(addr, pid, show_module=False, show_offset=False, demangle=True)
            frames.append(demangle_rust_legacy(name.decode("utf-8", "replace")))
    except KeyError:
        return ["[stack evicted]"]
    return frames or ["[empty stack]"]


def main(argv: Optional[list[str]] = None) -> int:  # pragma: no cover - needs root + BCC
    args = parse_args(argv)
    from bcc import BPF, PerfSWConfig, PerfType  # deferred: not on PyPI
    from prometheus_client import REGISTRY, start_http_server

    binary = args.binary or os.path.realpath(f"/proc/{args.pid}/exe")
    threshold_ns = int(args.threshold_ms * 1e6)
    bpf = BPF(src_file=str(BPF_SOURCE_PATH),
              cflags=[f"-DSTALL_THRESHOLD_NS={threshold_ns}ULL", f"-DTARGET_TGID={args.pid}"])

    bpf.attach_uprobe(name=binary, sym_re=TOKIO_POLL_SYMBOL_RE, fn_name="poll_enter", pid=args.pid)
    bpf.attach_uretprobe(name=binary, sym_re=TOKIO_POLL_SYMBOL_RE, fn_name="poll_return", pid=args.pid)
    print(f"[tokio-stall] probing tokio::runtime::task::raw::poll in {binary}", file=sys.stderr)

    classes = {} if args.no_default_blocking_probes else dict(DEFAULT_BLOCKING_SYMBOLS)
    if args.blocking_symbol_re:
        classes["custom"] = args.blocking_symbol_re
    for cls, pattern in classes.items():
        try:
            bpf.attach_uprobe(name=binary, sym_re=pattern, fn_name=BLOCKING_PROBES[cls], pid=args.pid)
            bpf.attach_uretprobe(name=binary, sym_re=pattern, fn_name="blocking_return", pid=args.pid)
            print(f"[tokio-stall] timing {cls} calls ({pattern})", file=sys.stderr)
        except Exception as exc:  # no matching symbol in this build
            print(f"[tokio-stall] {cls}: not probed ({exc})", file=sys.stderr)

    bpf.attach_perf_event(ev_type=PerfType.SOFTWARE, ev_config=PerfSWConfig.CPU_CLOCK,
                          fn_name="on_cpu_sample", sample_freq=args.sample_hz)

    aggregator = StallAggregator()
    stacks = bpf["stack_traces"]

    def on_event(_ctx, data, size):
        event = decode_event(ctypes.string_at(data, size))
        _, stack_id = event.classify()
        frames = _resolve_frames(bpf, stack_id, event.pid)
        line = aggregator.record(event, frames)
        print(f"[tokio-stall] {event.duration_ns / 1e6:.1f}ms poll on {event.comm}/{event.tid}: "
              f"{line.rsplit(';', 3)[-3:]}", file=sys.stderr)
        for sid in {event.entry_stack_id, event.on_cpu_stack_id, event.off_cpu_stack_id}:
            if sid >= 0:
                try:
                    del stacks[stacks.Key(sid)]
                except KeyError:
                    pass

    bpf["stall_events"].open_ring_buffer(on_event)
    if args.port:
        REGISTRY.register(StallCollector(aggregator))
        start_http_server(args.port)

    capturer = (FlamegraphCapturer(aggregator, args.flamegraph_dir, flamegraph_tool())
                if args.flamegraph_dir else None)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())

    counters = bpf["counters"]
    started = last_capture = time.monotonic()
    while not stop.is_set():
        bpf.ring_buffer_poll(timeout=200)
        values = [counters[ctypes.c_int(i)].value for i in range(4)]
        with aggregator.lock:
            aggregator.bpf_counters = dict(zip(("polls", "stalls", "dropped", "samples"), values))
        now = time.monotonic()
        if capturer and now - last_capture >= args.flamegraph_interval:
            capturer.capture()
            last_capture = now
        if args.duration and now - started >= args.duration:
            break

    bpf.ring_buffer_consume()
    if capturer:
        capturer.capture()
    if args.folded_out:
        args.folded_out.write_text(aggregator.folded_text(), encoding="utf-8")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
