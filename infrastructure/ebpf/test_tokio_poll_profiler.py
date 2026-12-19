# SPDX-License-Identifier: GPL-2.0
"""Tests for the Tokio poll-stall eBPF profiler (issue #648).

Unit tests cover the userspace collector (event decoding, cause
classification, folded stacks, the Prometheus histogram), the symbol regexes
(checked against real legacy and v0 mangled names from a tokio 1.x build) and
the structure of tokio_poll_profiler.c. They need no root, kernel or BCC.

`TokioPollProfilerEndToEndTest` is the acceptance test. It builds
tokio_stall_demo, which injects a 50ms synchronous call inside an async
handler, attaches the real BPF program, and checks that:
  * the stall is reported with `blocking_xdr_decode` in its folded stack;
  * CPU time per request with the profiler attached (workload plus collector)
    is within 2% of the untraced run.
It runs only on Linux as root with BCC installed and either cargo on PATH or
TOKIO_STALL_DEMO_BIN pointing at a release build of the demo.
"""

from __future__ import annotations

import ctypes as ct
import importlib.util
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
import unittest
from pathlib import Path

EBPF_DIR = Path(__file__).resolve().parent
BPF_SOURCE_FILE = EBPF_DIR / "tokio_poll_profiler.c"
DEMO_DIR = EBPF_DIR / "tokio_stall_demo"

_spec = importlib.util.spec_from_file_location("tokio_poll_profiler", EBPF_DIR / "tokio_poll_profiler.py")
tpp = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules["tokio_poll_profiler"] = tpp  # dataclasses resolve annotations via sys.modules
_spec.loader.exec_module(tpp)

try:
    import prometheus_client  # noqa: F401

    HAVE_PROMETHEUS = True
except ImportError:  # pragma: no cover - depends on the environment
    HAVE_PROMETHEUS = False

# Real symbols from `nm` on a tokio 1.54 release build of tokio_stall_demo.
LEGACY_POLL = [
    "_ZN5tokio7runtime4task3raw4poll17h08248cdd6983c708E",
    "_ZN5tokio7runtime4task3raw4poll17h4ad2355f0eeb61e6E",
]
V0_POLL = [
    "_RINvNtNtNtCsgAp6GAIsXCs_5tokio7runtime4task3raw4pollINtNtNtB6_8blocking4task12BlockingTask"
    "NCNvMNtNtNtB6_9scheduler12multi_thread6workerNtB1v_6Launch6launch0ENtNtBT_8schedule16BlockingScheduleEB8_",
    "_RINvNtNtNtCsgAp6GAIsXCs_5tokio7runtime4task3raw4pollNCNvCsjXZsYG5sgS0_16tokio_stall_demo14handle_request0"
    "INtNtNtCsaN5olPmZngs_5alloc3rcs3arc3ArcNtNtNtB6_9scheduler14current_thread6HandleEEBS_",
]
LEGACY_RUN_TASK = [
    "_ZN5tokio7runtime9scheduler12multi_thread6worker7Context8run_task17hd94bedae5d765113E",
    "_ZN5tokio7runtime9scheduler14current_thread7Context8run_task17h4fe34a62a0209e5dE",
]
V0_RUN_TASK = [
    "_RNvMs1_NtNtNtCsgAp6GAIsXCs_5tokio7runtime9scheduler14current_threadNtB5_7Context8run_task",
    "_RNvMs_NtNtNtNtCsgAp6GAIsXCs_5tokio7runtime9scheduler12multi_thread6workerNtB4_7Context8run_task",
]
NOT_POLL_OR_RUN_TASK = [
    "_ZN5tokio7runtime9scheduler12multi_thread6worker3run17h7fa5c062907e472eE",
    "_ZN5tokio7runtime8blocking4pool5Inner3run17h3327328e7263be3aE",
    "_ZN5tokio7runtime9scheduler12multi_thread6worker6Launch6launch17h282df2e3ab914e48E",
    "_ZN4core3ptr76drop_in_place$LT$tokio..runtime..scheduler..multi_thread..worker..Launch$GT$17h9d71639d1c65d150E",
    "_RNvNtNtNtNtCsgAp6GAIsXCs_5tokio7runtime9scheduler12multi_thread6worker3run",
    "_ZN16tokio_stall_demo19blocking_xdr_decode17h71aa4df4fdca966fE",
]


class FakeResolver:
    """Stack ids → frames (leaf first, as the kernel returns them)."""

    def __init__(self, user=None, kernel=None, symbols=None):
        self.user = user or {}
        self.kernel = kernel or {}
        self.symbols = symbols or {}

    def user_frames(self, stack_id, pid):
        return list(self.user.get(stack_id, []))

    def kernel_frames(self, stack_id):
        return list(self.kernel.get(stack_id, []))

    def symbol(self, address, pid):
        return self.symbols.get(address, f"0x{address:x}")


SLEEP_USER_STACK = [  # leaf first
    "__GI___clock_nanosleep",
    "std::thread::sleep",
    "tokio_stall_demo::blocking_xdr_decode",
    "tokio_stall_demo::handle_request::{{closure}}",
    "tokio::runtime::task::raw::poll",
    "tokio::runtime::scheduler::multi_thread::worker::Context::run_task",
]
SLEEP_KERNEL_STACK = ["schedule", "do_nanosleep", "hrtimer_nanosleep", "__x64_sys_clock_nanosleep"]


def stall(**overrides):
    base = dict(start_ns=1_000, duration_ns=50_400_000, pid=4242, tid=4243, comm="tokio-runtime-w")
    base.update(overrides)
    return tpp.coerce_event(base)


class SourceStructureTests(unittest.TestCase):
    def setUp(self):
        self.src = BPF_SOURCE_FILE.read_text(encoding="utf-8")

    def test_programs_and_maps_exist(self):
        for needle in (
            "int poll_enter(struct pt_regs *ctx)",
            "int poll_return(struct pt_regs *ctx)",
            "int sched_task_enter(struct pt_regs *ctx)",
            "int sched_task_return(struct pt_regs *ctx)",
            "int suspect_enter(struct pt_regs *ctx)",
            "int suspect_return(struct pt_regs *ctx)",
            "TRACEPOINT_PROBE(sched, sched_switch)",
            "int on_cpu_sample(struct bpf_perf_event_data *ctx)",
            "BPF_RINGBUF_OUTPUT(stall_events",
            "BPF_STACK_TRACE(stack_traces",
            "BPF_PERCPU_ARRAY(counters",
            "ringbuf_reserve",
            "ringbuf_submit",
            "BPF_F_USER_STACK",
        ):
            self.assertIn(needle, self.src)

    def test_threshold_and_gate_are_compile_time_knobs(self):
        self.assertRegex(self.src, r"#define MIN_STALL_NS 10000000ULL")
        self.assertIn("#if TASK_CONTEXT_GATE", self.src)
        self.assertIn("#if TARGET_TGID", self.src)
        self.assertIn("duration < MIN_STALL_NS", self.src)

    def test_stall_event_layout_matches_ctypes_mirror(self):
        body = re.search(r"struct stall_event \{(.*?)\};", self.src, re.S).group(1)
        c_fields = re.findall(r"^\s*\w+\s+(\w+)(?:\[[^\]]+\])?;", body, re.M)
        py_fields = [name for name, _ in tpp.StallEventStruct._fields_]
        self.assertEqual(c_fields, py_fields)
        self.assertEqual(ct.sizeof(tpp.StallEventStruct), 96)

    def test_counter_indices_match_loader(self):
        enum = re.search(r"enum counter_idx \{(.*?)\};", self.src, re.S).group(1)
        names = re.findall(r"CNT_(\w+) = \d+", enum)
        self.assertEqual([n.lower() for n in names if n != "MAX"], list(tpp.COUNTER_NAMES))


class SymbolRegexTests(unittest.TestCase):
    def test_poll_regex_matches_legacy_and_v0_monomorphisations(self):
        pattern = re.compile(tpp.DEFAULT_POLL_SYMBOL_RE)
        for name in LEGACY_POLL + V0_POLL:
            self.assertRegex(name, pattern)
        for name in NOT_POLL_OR_RUN_TASK + LEGACY_RUN_TASK + V0_RUN_TASK:
            self.assertNotRegex(name, pattern)

    def test_run_task_regex_matches_both_schedulers_only(self):
        pattern = re.compile(tpp.DEFAULT_RUN_TASK_SYMBOL_RE)
        for name in LEGACY_RUN_TASK + V0_RUN_TASK:
            self.assertRegex(name, pattern)
        for name in NOT_POLL_OR_RUN_TASK + LEGACY_POLL + V0_POLL:
            self.assertNotRegex(name, pattern)
        # Closures defined inside run_task are not the scheduler frame.
        self.assertNotRegex(
            "_RNCNvMs_NtNtNtNtCsgAp6GAIsXCs_5tokio7runtime9scheduler12multi_thread6workerNtB6_7Context8run_task0B8_",
            pattern,
        )

    def test_default_suspects_cover_groth16_rocksdb_and_xdr(self):
        patterns = [re.compile(p) for p in tpp.DEFAULT_SUSPECT_SYMBOL_RES]

        def matched(name):
            return any(p.search(name) for p in patterns)

        self.assertTrue(matched("_ZN11ark_groth166prover19create_random_proof17h0011223344556677E"))
        self.assertTrue(matched("_ZN11ark_groth168verifier12verify_proof17h0011223344556677E"))
        self.assertTrue(matched("rocksdb_get"))
        self.assertTrue(matched("rocksdb_write"))
        self.assertTrue(matched("rocksdb_multi_get_cf"))
        self.assertTrue(matched("_ZN11stellar_xdr4curr9generated8ReadXdr8read_xdr17h0011223344556677E"))
        self.assertFalse(matched("rocksdb_options_create"))
        self.assertFalse(matched("rocksdb_get_pinned_extra"))
        self.assertFalse(matched("_ZN5tokio7runtime4task3raw4poll17h08248cdd6983c708E"))


class ClassificationTests(unittest.TestCase):
    def test_suspect_covering_most_of_the_poll_wins(self):
        ev = stall(suspect_ip=0x1000, suspect_ns=48_000_000, suspect_ustack=3,
                   best_off_ns=49_000_000, off_ustack=1)
        self.assertEqual(tpp.classify_cause(ev), tpp.CAUSE_SUSPECT)

    def test_long_off_cpu_interval_without_suspect(self):
        ev = stall(best_off_ns=50_100_000, total_off_ns=50_200_000, off_ustack=1, off_kstack=2)
        self.assertEqual(tpp.classify_cause(ev), tpp.CAUSE_OFF_CPU)
        self.assertEqual(tpp.stacks_for_cause(ev, tpp.CAUSE_OFF_CPU), (1, 2))

    def test_cpu_bound_stall_uses_samples(self):
        ev = stall(cpu_samples=3, cpu_ustack=7, cpu_kstack=-1, best_off_ns=200_000, off_ustack=1)
        self.assertEqual(tpp.classify_cause(ev), tpp.CAUSE_ON_CPU)

    def test_partial_evidence_and_unknown(self):
        self.assertEqual(tpp.classify_cause(stall(best_off_ns=5_000_000, off_ustack=1)), tpp.CAUSE_OFF_CPU)
        self.assertEqual(tpp.classify_cause(stall(suspect_ip=0x10, suspect_ns=1_000)), tpp.CAUSE_SUSPECT)
        self.assertEqual(tpp.classify_cause(stall()), tpp.CAUSE_UNKNOWN)
        # An off-CPU interval whose stack walk failed is not usable evidence.
        self.assertEqual(tpp.classify_cause(stall(best_off_ns=50_000_000, off_ustack=-14)), tpp.CAUSE_UNKNOWN)


class FoldedStackTests(unittest.TestCase):
    def test_off_cpu_stack_is_root_first_with_kernel_suffix(self):
        resolver = FakeResolver(user={1: SLEEP_USER_STACK}, kernel={2: SLEEP_KERNEL_STACK})
        ev = stall(best_off_ns=50_100_000, off_ustack=1, off_kstack=2)
        folded = tpp.build_folded_stack(ev, tpp.CAUSE_OFF_CPU, resolver)
        frames = folded.split(";")
        self.assertEqual(frames[:2], ["tokio-runtime-w", "[off-cpu]"])
        self.assertEqual(frames[2], "tokio::runtime::scheduler::multi_thread::worker::Context::run_task")
        self.assertLess(frames.index("tokio_stall_demo::handle_request::{{closure}}"),
                        frames.index("tokio_stall_demo::blocking_xdr_decode"))
        self.assertEqual(frames[-1], "schedule_[k]")
        self.assertIn("__x64_sys_clock_nanosleep_[k]", frames)

    def test_suspect_symbol_is_appended_as_leaf(self):
        caller_stack = SLEEP_USER_STACK[3:]  # captured at entry: leaf is the caller
        resolver = FakeResolver(user={5: caller_stack}, symbols={0xBEEF: "rocksdb_get"})
        ev = stall(suspect_ip=0xBEEF, suspect_ns=50_000_000, suspect_ustack=5)
        folded = tpp.build_folded_stack(ev, tpp.CAUSE_SUSPECT, resolver)
        self.assertTrue(folded.endswith("tokio_stall_demo::handle_request::{{closure}};rocksdb_get"))
        self.assertIn("[suspect]", folded)

    def test_missing_stack_is_marked_and_separators_are_escaped(self):
        resolver = FakeResolver(user={1: ["a;b", "root"]})
        self.assertIn("[missing user stack]",
                      tpp.build_folded_stack(stall(best_off_ns=50_000_000, off_ustack=-1, cpu_samples=1, cpu_ustack=-1),
                                             tpp.CAUSE_OFF_CPU, resolver))
        folded = tpp.build_folded_stack(stall(best_off_ns=50_000_000, off_ustack=1), tpp.CAUSE_OFF_CPU, resolver)
        self.assertTrue(folded.endswith("root;a:b"))


class AggregationTests(unittest.TestCase):
    def _record_sleep_stall(self, aggregator, duration_ns=50_400_000):
        resolver = FakeResolver(user={1: SLEEP_USER_STACK}, kernel={2: SLEEP_KERNEL_STACK})
        return tpp.process_event(
            {"start_ns": 1, "duration_ns": duration_ns, "pid": 7, "tid": 8, "comm": b"tokio-runtime-w\0\0",
             "best_off_ns": duration_ns - 100_000, "off_ustack": 1, "off_kstack": 2},
            aggregator, resolver,
        )

    def test_injected_50ms_stall_lands_in_the_100ms_bucket(self):
        agg = tpp.StallAggregator()
        record = self._record_sleep_stall(agg)
        self.assertEqual(record.cause, tpp.CAUSE_OFF_CPU)
        self.assertIn("tokio_stall_demo::blocking_xdr_decode", record.folded)
        buckets, total = agg.histogram()[tpp.CAUSE_OFF_CPU]
        as_dict = dict(buckets)
        self.assertEqual(as_dict["0.05"], 0)
        self.assertEqual(as_dict["0.1"], 1)
        self.assertEqual(as_dict["+Inf"], 1)
        self.assertAlmostEqual(total, 0.0504)

    def test_folded_lines_are_weighted_by_stalled_microseconds(self):
        agg = tpp.StallAggregator()
        self._record_sleep_stall(agg, 50_000_000)
        self._record_sleep_stall(agg, 30_000_000)
        lines = agg.folded_lines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith(" 80000"))
        self.assertTrue(lines[0].startswith("tokio-runtime-w;[off-cpu];"))

    def test_folded_map_is_bounded(self):
        agg = tpp.StallAggregator(max_folded=2, recent_size=3)
        for i in range(5):
            agg.observe(stall(), tpp.CAUSE_UNKNOWN, f"p;frame{i}")
        stacks = [line.rsplit(" ", 1)[0] for line in agg.folded_lines()]
        self.assertEqual(len(stacks), 3)
        self.assertIn(tpp.OTHER_STACK, stacks)
        self.assertEqual(len(agg.recent()), 3)

    def test_ctypes_struct_decodes_through_process_event(self):
        raw = tpp.StallEventStruct(
            start_ns=10, duration_ns=50_000_000, pid=99, tid=100, cpu_samples=0,
            best_off_ns=49_000_000, total_off_ns=49_500_000, suspect_ip=0, suspect_ns=0,
            off_ustack=1, off_kstack=2, cpu_ustack=-1, cpu_kstack=-1, suspect_ustack=-1,
            comm=b"tessera-api",
        )
        copy = tpp.StallEventStruct.from_buffer_copy(bytes(raw))
        agg = tpp.StallAggregator()
        record = tpp.process_event(copy, agg, FakeResolver(user={1: SLEEP_USER_STACK}, kernel={2: SLEEP_KERNEL_STACK}))
        self.assertEqual(record.event.comm, "tessera-api")
        self.assertEqual(record.event.tid, 100)
        self.assertTrue(record.folded.startswith("tessera-api;[off-cpu];"))

    def test_write_folded_is_atomic(self):
        import tempfile

        agg = tpp.StallAggregator()
        self._record_sleep_stall(agg)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stalls.folded")
            agg.write_folded(path)
            content = Path(path).read_text(encoding="utf-8")
            self.assertEqual(content.count("\n"), 1)
            self.assertFalse(os.path.exists(path + ".tmp"))


@unittest.skipUnless(HAVE_PROMETHEUS, "prometheus-client not installed")
class ExpositionTests(unittest.TestCase):
    def test_histogram_and_counters_are_exported(self):
        from prometheus_client import CollectorRegistry, generate_latest

        agg = tpp.StallAggregator()
        agg.observe(stall(duration_ns=50_400_000), tpp.CAUSE_SUSPECT, "x;y", culprit="rocksdb_get")
        registry = CollectorRegistry()
        registry.register(tpp.TokioStallCollector(agg, lambda: {"polls": 1234, "ringbuf_drops": 2}))
        text = generate_latest(registry).decode()
        self.assertIn('tessera_tokio_poll_stall_seconds_bucket{cause="suspect",le="0.05"} 0.0', text)
        self.assertIn('tessera_tokio_poll_stall_seconds_bucket{cause="suspect",le="0.1"} 1.0', text)
        self.assertIn('tessera_tokio_poll_stall_seconds_count{cause="suspect"} 1.0', text)
        self.assertIn('tessera_tokio_poll_stall_culprit_total{symbol="rocksdb_get"} 1.0', text)
        self.assertIn("tessera_tokio_polls_total 1234.0", text)
        self.assertIn("tessera_tokio_poll_stall_events_dropped_total 2.0", text)


class ArgumentTests(unittest.TestCase):
    def test_defaults(self):
        args = tpp.parse_args(["--pid", "123"])
        self.assertEqual(args.min_stall_ms, 10.0)
        self.assertEqual(args.suspects, tpp.DEFAULT_SUSPECT_SYMBOL_RES)
        self.assertEqual(args.port, 9438)

    def test_suspect_overrides(self):
        self.assertEqual(tpp.parse_args(["--pid", "1", "--no-default-suspects"]).suspects, ())
        args = tpp.parse_args(["--binary", "/bin/x", "--suspect-symbol-re", "foo", "--suspect-symbol-re", "bar"])
        self.assertEqual(args.suspects, ("foo", "bar"))

    def test_rejects_invalid_input(self):
        for argv in (
            [],
            ["--pid", "1", "--binary", "/bin/x"],
            ["--pid", "0"],
            ["--pid", "1", "--min-stall-ms", "0"],
            ["--pid", "1", "--sample-freq", "5000"],
            ["--pid", "1", "--suspect-symbol-re", "("],
        ):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                with open(os.devnull, "w") as devnull:
                    stderr, sys.stderr = sys.stderr, devnull
                    try:
                        tpp.parse_args(argv)
                    finally:
                        sys.stderr = stderr

    def test_resolve_binary(self):
        self.assertEqual(tpp.resolve_binary(42, None), "/proc/42/exe")
        self.assertEqual(tpp.resolve_binary(None, "/usr/bin/tessera-api"), "/usr/bin/tessera-api")
        with self.assertRaises(ValueError):
            tpp.resolve_binary(None, None)


# ---------------------------------------------------------------------------
# Acceptance test: real kernel, real binary
# ---------------------------------------------------------------------------


def _e2e_skip_reason():
    if not sys.platform.startswith("linux"):
        return "needs Linux"
    if os.geteuid() != 0:
        return "needs root (uprobes, perf events)"
    try:
        import bcc  # noqa: F401
    except ImportError:
        return "needs BCC (python3-bpfcc)"
    if not HAVE_PROMETHEUS:
        return "needs prometheus-client"
    if not os.environ.get("TOKIO_STALL_DEMO_BIN") and not shutil.which("cargo"):
        return "needs cargo or TOKIO_STALL_DEMO_BIN"
    return None


def _demo_binary():
    prebuilt = os.environ.get("TOKIO_STALL_DEMO_BIN")
    if prebuilt:
        return prebuilt
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=DEMO_DIR, check=True)
    return str(DEMO_DIR / "target" / "release" / "tokio-stall-demo")


@unittest.skipIf(_e2e_skip_reason() is not None, _e2e_skip_reason() or "")
class TokioPollProfilerEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo = _demo_binary()

    def _profiler(self, **kwargs):
        # Binary mode attaches to the executable's inode before the process
        # starts, so no poll is missed and nothing races process start-up.
        return tpp.TokioPollProfiler(binary=self.demo, **kwargs).start()

    def test_catches_injected_50ms_blocking_call(self):
        profiler = self._profiler(min_stall_ms=10, suspect_symbol_res=())
        try:
            proc = subprocess.run(
                [self.demo, "stall", "--duration-s", "6", "--interval-ms", "400", "--block-ms", "50",
                 "--concurrency", "32"],
                check=True, capture_output=True, text=True, timeout=60,
            )
            time.sleep(0.5)  # let the ring-buffer thread drain the last events
        finally:
            profiler.stop()

        injected = proc.stdout.count("injected stall")
        self.assertGreater(injected, 5)
        caught = [r for r in profiler.aggregator.recent()
                  if "blocking_xdr_decode" in r.folded and r.event.duration_ns >= 45_000_000]
        self.assertTrue(caught, "no stall with blocking_xdr_decode in its stack was reported:\n"
                        + "\n".join(r.folded for r in profiler.aggregator.recent()[:10]))
        # Each injected call is caught, and the background traffic (500us
        # sleeps between 20k-iteration hashes) never trips the 10ms threshold.
        self.assertGreaterEqual(len(caught), injected - 1)
        self.assertTrue(all(r.cause == tpp.CAUSE_OFF_CPU for r in caught))
        self.assertTrue(all(r.event.duration_ns < 200_000_000 for r in caught))
        hist = profiler.aggregator.histogram()[tpp.CAUSE_OFF_CPU][0]
        self.assertGreaterEqual(dict(hist)["0.1"], len(caught))

    def test_suspect_probe_attributes_the_blocking_symbol(self):
        profiler = self._profiler(min_stall_ms=10, suspect_symbol_res=(r"blocking_xdr_decode",))
        try:
            subprocess.run([self.demo, "stall", "--duration-s", "3", "--interval-ms", "300"],
                           check=True, capture_output=True, timeout=60)
            time.sleep(0.5)
        finally:
            profiler.stop()
        culprits = profiler.aggregator.culprits()
        self.assertTrue(any("blocking_xdr_decode" in name for name in culprits), culprits)
        self.assertTrue(any(r.cause == tpp.CAUSE_SUSPECT for r in profiler.aggregator.recent()))

    def _bench(self, traced: bool):
        profiler = self._profiler(min_stall_ms=10) if traced else None
        collector_cpu_start = time.process_time()
        try:
            proc = subprocess.Popen(
                [self.demo, "bench", "--duration-s", "10", "--concurrency", "64", "--work-iters", "20000"],
                stdout=subprocess.PIPE, text=True,
            )
            stdout = proc.stdout.read()
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        finally:
            if profiler is not None:
                profiler.stop()
        collector_cpu = time.process_time() - collector_cpu_start if traced else 0.0
        self.assertEqual(proc.returncode, 0)
        requests = int(re.search(r'"requests":(\d+)', stdout).group(1))
        return (usage.ru_utime + usage.ru_stime + collector_cpu) / requests

    def test_cpu_overhead_below_two_percent(self):
        base, traced = [], []
        for _ in range(3):  # interleave to cancel thermal / frequency drift
            base.append(self._bench(traced=False))
            traced.append(self._bench(traced=True))
        overhead = statistics.median(traced) / statistics.median(base) - 1.0
        print(f"\n[tokio-poll-profiler] CPU per request: base={statistics.median(base) * 1e6:.2f}us "
              f"traced={statistics.median(traced) * 1e6:.2f}us overhead={overhead * 100:.2f}%")
        self.assertLess(overhead, 0.02)


if __name__ == "__main__":
    unittest.main()
