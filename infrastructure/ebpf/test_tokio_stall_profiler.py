# SPDX-License-Identifier: GPL-2.0
"""Tests for the Tokio poll-stall profiler (issue #96).

The unit tests need neither BCC nor root. ``LiveTokioStallTest`` runs the real
probes against ``stall_fixture`` (an async workload that injects 50ms blocking
calls) and checks the offending stacks and the <2% CPU overhead. It runs only
on Linux as root with BCC, prometheus-client and cargo available.

    python3 -m unittest infrastructure/ebpf/test_tokio_stall_profiler.py
    sudo -E python3 -m unittest infrastructure/ebpf/test_tokio_stall_profiler.py  # + live test
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

EBPF_DIR = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("tokio_stall_profiler", EBPF_DIR / "tokio_stall_profiler.py")
tsp = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = tsp  # dataclasses resolve annotations through sys.modules
_spec.loader.exec_module(tsp)

C_SOURCE = (EBPF_DIR / "tokio_stall_profiler.c").read_text(encoding="utf-8")


def _module_available(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def event(**overrides) -> "tsp.StallEvent":
    base = dict(
        timestamp_ns=1, duration_ns=52_000_000, off_cpu_ns=0, blocking_ns=0, pid=42, tid=43,
        entry_stack_id=1, on_cpu_stack_id=-1, off_cpu_stack_id=-1, blocking_class=0,
        on_cpu_samples=0, comm="tokio-runtime-w",
    )
    base.update(overrides)
    return tsp.StallEvent(**base)


class BpfSourceTests(unittest.TestCase):
    def test_probes_and_maps_exist(self):
        for needle in (
            "int poll_enter(struct pt_regs *ctx)",
            "int poll_return(struct pt_regs *ctx)",
            "int on_cpu_sample(struct bpf_perf_event_data *ctx)",
            "TRACEPOINT_PROBE(sched, sched_switch)",
            "BPF_RINGBUF_OUTPUT(stall_events",
            "BPF_STACK_TRACE(stack_traces",
            "BPF_F_USER_STACK",
            "ark_groth16_enter",
            "rocksdb_enter",
            "custom_blocking_enter",
            "int blocking_return(struct pt_regs *ctx)",
        ):
            self.assertIn(needle, C_SOURCE)

    def test_threshold_defaults_to_10ms_and_is_overridable(self):
        self.assertIn("#ifndef STALL_THRESHOLD_NS", C_SOURCE)
        self.assertIn("#define STALL_THRESHOLD_NS 10000000ULL", C_SOURCE)

    def test_python_probe_names_exist_in_c(self):
        for fn in tsp.BLOCKING_PROBES.values():
            self.assertIn(f"int {fn}(struct pt_regs *ctx)", C_SOURCE)

    def test_event_struct_layout_matches_c(self):
        body = C_SOURCE.split("struct stall_event {", 1)[1].split("};", 1)[0]
        fields = [line.split()[0] for line in body.strip().splitlines() if line.strip() and not line.strip().startswith("/*")]
        self.assertEqual(
            fields,
            ["u64", "u64", "u64", "u64", "u32", "u32", "s32", "s32", "s32", "u32", "u32", "char"],
        )
        self.assertEqual(tsp.EVENT_STRUCT.size, 80)


class SymbolTests(unittest.TestCase):
    def test_poll_regex_matches_every_monomorphised_instance(self):
        symbols = [
            "_ZN5tokio7runtime4task3raw4poll17h2501210abffed1e3E",
            "_ZN5tokio7runtime4task3raw4poll17hfb94d473918c8810E",
            "_ZN5tokio7runtime4task3raw7RawTask4poll17h0000000000000000E",
            "_ZN5tokio7runtime4task7harness20Harness$LT$T$C$S$GT$4poll17h1111111111111111E",
            "_RNvNtNtNtCs1234_5tokio7runtime4task3raw4poll",
        ]
        self.assertEqual(
            tsp.matching_symbols(symbols, tsp.TOKIO_POLL_SYMBOL_RE),
            [
                "_RNvNtNtNtCs1234_5tokio7runtime4task3raw4poll",
                "_ZN5tokio7runtime4task3raw4poll17h2501210abffed1e3E",
                "_ZN5tokio7runtime4task3raw4poll17hfb94d473918c8810E",
            ],
        )

    def test_blocking_regexes(self):
        ark = tsp.DEFAULT_BLOCKING_SYMBOLS["ark_groth16"]
        rocks = tsp.DEFAULT_BLOCKING_SYMBOLS["rocksdb"]
        self.assertTrue(tsp.matching_symbols(
            ["_ZN11ark_groth166prover53_$LT$impl$u20$ark_groth16..Groth16$LT$E$C$QAP$GT$$GT$27create_proof_with_reduction17h0123456789abcdefE"], ark))
        self.assertEqual(tsp.matching_symbols(["rocksdb_get_cf", "rocksdb_options_create", "_ZN7rocksdb6DBImpl3GetERKNS_11ReadOptionsE"], rocks),
                         ["_ZN7rocksdb6DBImpl3GetERKNS_11ReadOptionsE", "rocksdb_get_cf"])

    def test_demangles_legacy_rust_names(self):
        self.assertEqual(
            tsp.demangle_rust_legacy("_ZN5tokio7runtime4task3raw4poll17h2501210abffed1e3E"),
            "tokio::runtime::task::raw::poll",
        )
        self.assertEqual(
            tsp.demangle_rust_legacy("_ZN11ark_groth166prover53_$LT$impl$u20$ark_groth16..Groth16$LT$E$C$QAP$GT$$GT$27create_proof_with_reduction17h0123456789abcdefE"),
            "ark_groth16::prover::<impl ark_groth16::Groth16<E,QAP>>::create_proof_with_reduction",
        )
        self.assertEqual(tsp.demangle_rust_legacy("blocking_xdr_decode"), "blocking_xdr_decode")
        self.assertEqual(tsp.demangle_rust_legacy("_ZN3foo"), "_ZN3foo")


class EventTests(unittest.TestCase):
    def test_decode_roundtrip(self):
        raw = tsp.EVENT_STRUCT.pack(10, 52_000_000, 50_000_000, 0, 42, 43, 7, -1, 9, 2, 0, b"tokio-runtime-w\0")
        decoded = tsp.decode_event(raw)
        self.assertEqual(decoded.duration_ns, 52_000_000)
        self.assertEqual(decoded.comm, "tokio-runtime-w")
        self.assertEqual(decoded.blocking_call, "rocksdb")
        self.assertEqual(decoded.on_cpu_stack_id, -1)

    def test_classification(self):
        self.assertEqual(event(off_cpu_ns=50_000_000, off_cpu_stack_id=9).classify(), ("off_cpu", 9))
        self.assertEqual(event(off_cpu_ns=1_000_000, off_cpu_stack_id=9, on_cpu_stack_id=5).classify(), ("on_cpu", 5))
        self.assertEqual(event(off_cpu_ns=1_000_000, off_cpu_stack_id=9).classify(), ("off_cpu", 9))
        self.assertEqual(event().classify(), ("unknown", 1))

    def test_fold_stack_is_root_first(self):
        line = tsp.fold_stack(["nanosleep", "std::thread::sleep", "blocking_xdr_decode", "tokio::runtime::task::raw::poll"],
                              "tokio-runtime-w", "off_cpu")
        self.assertEqual(line, "tokio-runtime-w;[off_cpu];tokio::runtime::task::raw::poll;blocking_xdr_decode;std::thread::sleep;nanosleep")
        self.assertNotIn(" ", tsp.fold_stack(["a b;c"], "w", "on_cpu"))


class AggregationTests(unittest.TestCase):
    def test_histogram_and_folded_output(self):
        agg = tsp.StallAggregator()
        agg.record(event(off_cpu_ns=50_000_000, off_cpu_stack_id=3), ["blocking_xdr_decode", "poll"])
        agg.record(event(duration_ns=12_000_000, on_cpu_stack_id=4, blocking_class=1), ["busy_groth16_prove", "poll"])
        agg.record(event(duration_ns=55_000_000, off_cpu_ns=54_000_000, off_cpu_stack_id=3), ["blocking_xdr_decode", "poll"])

        off = agg.cumulative(("off_cpu", "none"))
        self.assertEqual(dict(off)["0.05"], 0)   # 52ms and 55ms are above 50ms
        self.assertEqual(dict(off)["0.1"], 2)
        self.assertEqual(off[-1], ("+Inf", 2))
        self.assertEqual(dict(agg.cumulative(("on_cpu", "ark_groth16")))["0.025"], 1)

        folded = agg.folded_text()
        self.assertIn("tokio-runtime-w;[off_cpu];poll;blocking_xdr_decode 107\n", folded)
        self.assertIn("tokio-runtime-w;[on_cpu];poll;busy_groth16_prove 12\n", folded)

    @unittest.skipUnless(_module_available("prometheus_client"), "prometheus-client not installed")
    def test_prometheus_exposition(self):
        from prometheus_client import CollectorRegistry, generate_latest

        agg = tsp.StallAggregator()
        agg.record(event(off_cpu_ns=50_000_000, off_cpu_stack_id=3), ["blocking_xdr_decode"])
        agg.bpf_counters = {"polls": 1000, "stalls": 1, "dropped": 0}
        registry = CollectorRegistry()
        registry.register(tsp.StallCollector(agg))
        text = generate_latest(registry).decode()
        self.assertIn("# TYPE tessera_tokio_poll_stall_seconds histogram", text)
        self.assertIn('tessera_tokio_poll_stall_seconds_bucket{blocking_call="none",kind="off_cpu",le="0.1"} 1.0', text)
        self.assertIn('tessera_tokio_poll_stall_seconds_count{blocking_call="none",kind="off_cpu"} 1.0', text)
        self.assertIn("tessera_tokio_polls_total 1000.0", text)
        self.assertIn("tessera_tokio_poll_stall_events_dropped_total 0.0", text)


class FlamegraphTests(unittest.TestCase):
    def test_capture_writes_pending_stacks_once(self):
        agg = tsp.StallAggregator()
        calls = []

        def fake_run(cmd, stdout=None, check=False):
            calls.append(cmd)
            stdout.write(b"<svg/>")

        with tempfile.TemporaryDirectory() as tmp:
            capturer = tsp.FlamegraphCapturer(agg, Path(tmp), tool="inferno-flamegraph", run=fake_run)
            self.assertIsNone(capturer.capture(), "nothing to capture without stalls")
            agg.record(event(on_cpu_stack_id=2), ["busy_groth16_prove"])
            when = dt.datetime(2026, 12, 18, 12, 0, 0, tzinfo=dt.timezone.utc)
            folded = capturer.capture(now=when)
            self.assertEqual(folded.name, "tokio-stalls-20261218T120000Z.folded")
            self.assertIn("busy_groth16_prove 52", folded.read_text())
            self.assertEqual(folded.with_suffix(".svg").read_bytes(), b"<svg/>")
            self.assertEqual(calls[0][:2], ["inferno-flamegraph", "--title"])
            self.assertIsNone(capturer.capture(), "pending stacks are reset after a capture")


class OverheadAndArgsTests(unittest.TestCase):
    def test_overhead_percent(self):
        self.assertAlmostEqual(tsp.cpu_overhead_percent(1.0, 1.015), 1.5)
        self.assertLess(tsp.cpu_overhead_percent(1.0, 0.99), 0)
        with self.assertRaises(ValueError):
            tsp.cpu_overhead_percent(0, 1)

    def test_args(self):
        args = tsp.parse_args(["--pid", "123"])
        self.assertEqual((args.threshold_ms, args.port, args.sample_hz), (10.0, 9438, 99))
        with self.assertRaises(SystemExit):
            tsp.parse_args(["--pid", "1", "--threshold-ms", "0"])


def _live_prerequisites() -> str:
    if not sys.platform.startswith("linux"):
        return "Linux only"
    if os.geteuid() != 0:
        return "needs root"
    for module in ("bcc", "prometheus_client"):
        if not _module_available(module):
            return f"{module} not installed"
    if not shutil.which("cargo"):
        return "cargo not installed"
    return ""


@unittest.skipIf(_live_prerequisites(), _live_prerequisites() or "ok")
class LiveTokioStallTest(unittest.TestCase):
    """Attach to a real Tokio process with an injected 50ms blocking call."""

    fixture: Path

    @classmethod
    def setUpClass(cls):
        crate = EBPF_DIR / "stall_fixture"
        env = dict(os.environ, RUSTFLAGS="-C force-frame-pointers=yes")
        subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=crate, env=env, check=True)
        cls.fixture = crate / "target" / "release" / "stall_fixture"

    def _start_fixture(self, *args: str) -> subprocess.Popen:
        proc = subprocess.Popen([str(self.fixture), *args], stdout=subprocess.PIPE, text=True)
        ready = proc.stdout.readline()
        self.assertTrue(ready.startswith("ready "), ready)
        return proc

    def _profile(self, pid: int, *extra: str) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, str(EBPF_DIR / "tokio_stall_profiler.py"), "--pid", str(pid), "--port", "0", *extra],
            stderr=subprocess.PIPE, text=True,
        )

    def test_catches_the_offending_stack_of_a_50ms_blocking_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            folded_path = Path(tmp) / "stalls.folded"
            app = self._start_fixture("stall", "--seconds", "6", "--start-delay-ms", "4000")
            profiler = self._profile(app.pid, "--duration", "9", "--folded-out", str(folded_path))
            app.wait(timeout=30)
            profiler.wait(timeout=30)
            self.assertEqual(profiler.returncode, 0, profiler.stderr.read())
            folded = folded_path.read_text()

        lines = [line.rsplit(" ", 1) for line in folded.splitlines()]
        off_cpu = [(stack, int(ms)) for stack, ms in lines if "[off_cpu]" in stack and "blocking_xdr_decode" in stack]
        on_cpu = [(stack, int(ms)) for stack, ms in lines if "[on_cpu]" in stack and "busy_groth16_prove" in stack]
        self.assertTrue(off_cpu, f"sleeping handler not caught:\n{folded}")
        self.assertTrue(on_cpu, f"spinning handler not caught:\n{folded}")
        # Every injected stall is >= 50ms; folded weights are stall milliseconds.
        self.assertGreaterEqual(min(ms for _, ms in off_cpu), 50)

    def test_cpu_overhead_is_below_two_percent(self):
        def cpu_per_op(profiled: bool) -> float:
            app = self._start_fixture("bench", "--ops", "64000", "--start-delay-ms", "4000")
            profiler = self._profile(app.pid, "--duration", "60") if profiled else None
            out, _ = app.communicate(timeout=120)
            if profiler:
                profiler.terminate()
                profiler.wait(timeout=30)
            result = json.loads(out.strip().splitlines()[-1])
            return result["cpu_seconds"] / result["ops"]

        baseline = min(cpu_per_op(False) for _ in range(3))
        profiled = min(cpu_per_op(True) for _ in range(3))
        overhead = tsp.cpu_overhead_percent(baseline, profiled)
        self.assertLess(overhead, 2.0, f"profiler overhead {overhead:.2f}% (baseline {baseline * 1e6:.1f}us/op)")


if __name__ == "__main__":
    unittest.main()
