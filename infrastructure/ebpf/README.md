# eBPF-Powered Kernel Socket Latency Profiler

Non-intrusive Linux eBPF kernel probes measuring socket read/write execution latencies and kernel-to-userspace context switch overhead (Issue #307).

## Architecture

- **eBPF Kernel Probes (`socket_profiler.c`)**:
  - Attached via tracepoints / kprobes to Linux network syscalls:
    - `sys_enter_sendto` and `sys_exit_sendto`
    - `sys_enter_recvfrom` and `sys_exit_recvfrom`
  - High-precision kernel nanosecond timestamps via `bpf_ktime_get_ns()`.
  - Log2 power-of-2 logarithmic latency histogram buckets (1us .. 1s+).
  - Measures execution duration and kernel-to-userspace context switch transitions without application-layer overhead.

- **Userspace Exporter (`socket_profiler_loader.py`)**:
  - Reads eBPF maps and publishes metrics at `:9102/metrics` in standard Prometheus exposition format.

## HTTP/2 XDP profiler (issue #392)

`http2_profiler.c` + `http2_profiler.py` add a second, HTTP/2-aware profiler
that attaches at the pod veth's XDP hook and needs **no code instrumentation**:

- Parses Ethernet → IPv4 → TCP from raw packets with `bpf_skb_load_bytes`;
  recognises the HTTP/2 client preface and walks `HEADERS`, `DATA` and
  `RST_STREAM` frames by their 9-byte frame header.
- Decodes the HPACK static-table subset for `:method`, `:path`, `:status` and
  `content-length`; paths are hashed with FNV-1a so no raw URL leaves the kernel.
- Emits `(timestamp_ns, pid, path_hash, status, latency_ns)` tuples through a
  `perf_event_array` (`BPF_PERF_OUTPUT`) and raw frame summaries through a BPF
  **ring buffer**. A `tcp_connect` kprobe maps the XDP socket cookie to a pid.
- The Python loader uses `BPF.attach_xdp` on the Kubernetes pod veth, drains
  both maps off the scrape path, and exports
  `tessera_http2_request_duration_seconds{method,status}` plus frame/event
  counters as Prometheus histograms/counters.

```bash
sudo ./http2_profiler.py --interface cali1234abcd --listen-port 8080 --port 9437
curl http://localhost:9437/metrics | grep tessera_http2
```

For a load test, generate cleartext h2 traffic through the pod veth (`h2load
-n1000 -c10 -m100 http://<pod-ip>:8080/stats`) and compare the exported p50/p99
with `strace -ttt -T -f -e trace=read,write` samples; both are measured at the
socket boundary and should agree within the 2 % measurement tolerance.

## Network-Level XDP DDoS Mitigation & GeoIP Blocker (Issue #44 / #425)

`xdp_ddos_mitigator.c` + `xdp_ddos_loader.py` provide kernel line-rate defense-in-depth against volumetric DDoS:

1. **SYN Flood Rate Limiting**:
   - Uses a 1,000,000-entry BPF `LRU_HASH` map (`syn_rate_limit`) with a token bucket algorithm.
   - Drops SYN packets when an IP's token bucket is exhausted, passing legitimate connections.
2. **GeoIP Embargo Enforcement**:
   - Parses MaxMind GeoIP subnet datasets into BPF lookup tables to reject incoming packets from embargoed jurisdictions (`CU`, `IR`, `KP`, `SY`, `RU`).
3. **gRPC Control Plane**:
   - Exposes dynamic block/unblock RPCs (`BlockIp`, `UnblockIp`, `ListBlocked`, `GetStats`) allowing backend services to mitigate threats in real time.
4. **Telemetry & Prometheus**:
   - Drop events are streamed via `perf_event_array` (`drop_events`) and exposed as `tessera_xdp_dropped_packets_total{reason}` and `tessera_xdp_passed_packets_total{protocol}`.
5. **Native Cloud Driver Execution**:
   - Runs in `XDP_DRV` native driver mode on cloud NICs for line-rate forwarding.

### Run it

```bash
sudo ./xdp_ddos_loader.py --interface eth0 --mode drv --control-port 50051 --metrics-port 9104
```

### 10 Gbps SYN Flood Load Test

```bash
python3 infrastructure/ebpf/load_test_syn_flood.py
```

## Tokio executor poll-stall profiler (issue #648)

The network profilers above cannot see a Tokio worker thread that is stuck
inside one task poll, for example a synchronous Groth16 proof, RocksDB read or
XDR decode on an async handler. While that poll runs, every other task queued
on the worker waits. `tokio_poll_profiler.c` + `tokio_poll_profiler.py` find
those polls and their call stacks in a running `tessera-api`, with **no
recompilation or restart**.

| Probe | Attached to | Purpose |
|---|---|---|
| uprobe + uretprobe | every monomorphisation of `tokio::runtime::task::raw::poll` | time each task poll per thread |
| uprobe + uretprobe | `scheduler::{multi_thread::worker,current_thread}::Context::run_task` | only time polls that run on an async worker (see below) |
| uprobe + uretprobe | `ark_groth16` prove/verify, `rocksdb_*` C API, `stellar_xdr` codecs | attribute the stall to a known blocking symbol, with the stack at its entry |
| tracepoint `sched:sched_switch` | all threads, filtered by poll state | user + kernel stack of the longest off-CPU interval in a poll (`thread::sleep`, blocking syscalls, mutexes) |
| perf event, CPU clock (49 Hz) | all CPUs, filtered by pid | sampled stack for CPU-bound stalls; it walks the stack only once a poll is already past the threshold |

Each poll of at least `--min-stall-ms` (default 10 ms) is sent as one record
through a BPF ring buffer. The collector picks the best evidence, in this
order: a suspect symbol or an off-CPU interval covering at least half the
poll, then CPU samples. From that it produces:

- `tessera_tokio_poll_stall_seconds{cause="suspect|off_cpu|on_cpu|unknown"}`:
  a histogram with buckets from 10 ms to 10 s;
- `tessera_tokio_poll_stall_culprit_total{symbol}`, `tessera_tokio_polls_total`
  and `tessera_tokio_poll_stall_events_dropped_total`;
- folded stacks (`comm;[cause];root;…;leaf;kernel_[k] <stalled µs>`) for
  `flamegraph.pl`, inferno or speedscope. They are written every
  `--folded-interval` seconds, on `SIGUSR1` and on exit.

```bash
sudo ./tokio_poll_profiler.py --pid "$(pgrep -f tessera-api)" \
    --folded-output /tmp/tokio-stalls.folded --port 9438 -v
curl -s localhost:9438/metrics | grep tessera_tokio_poll_stall
flamegraph.pl /tmp/tokio-stalls.folded > tokio-stalls.svg
```

Use `--suspect-symbol-re` (repeatable) to probe other symbols, and
`--no-default-suspects` to turn the built-in ones off. `--binary PATH` traces
every process running that executable, including ones started after the
profiler attaches.

**Why it gates on `run_task`.** `raw::poll` is also how the blocking pool runs
work. Every multi-thread worker lives inside a `BlockingTask<Launch>` poll
that never returns. `spawn_blocking` closures, which `routes/export.rs` and
`indexer/dlq.rs` use, are supposed to block. A poll is therefore timed only
when it is nested in `Context::run_task`. If `run_task` has been inlined away,
the loader warns and times every poll instead.

**Requirements and caveats**

- Linux ≥ 5.8 (ring buffer), BCC (`python3-bpfcc`), `prometheus-client`, and
  root or `CAP_BPF` + `CAP_PERFMON`.
- The binary needs its symbol table, because uprobes resolve symbols from
  `.symtab`; a `strip`ped build has nothing to attach to. Debug info is not
  needed.
- BPF unwinds user stacks through frame pointers. Without
  `-C force-frame-pointers=yes`, stall timing and suspect attribution still
  work, but the folded stacks are shallow.
- Cost is per poll: each poll triggers one uprobe and one uretprobe. The
  acceptance test measures CPU per request; check the overhead at your real
  poll rate before leaving the profiler attached in production.

**Acceptance test.** `tokio_stall_demo/` is a small Tokio workload built with
frame pointers. Its `stall` mode calls a synchronous 50 ms
`blocking_xdr_decode` inside an async handler; its `bench` mode runs fixed
request work. `TokioPollProfilerEndToEndTest` builds the demo, attaches the
real BPF program, and asserts two things:

- every injected call is reported with `blocking_xdr_decode` in its stack;
- CPU time per request (workload plus collector) stays within 2% of an
  untraced run.

```bash
sudo python3 -m unittest -v infrastructure/ebpf/test_tokio_poll_profiler.py
```

## Running Tests

```bash
python3 -m unittest infrastructure/ebpf/test_socket_profiler.py
python3 -m unittest infrastructure/ebpf/test_xdp_ddos.py
python3 -m unittest infrastructure/ebpf/test_tokio_poll_profiler.py  # e2e part needs Linux + root + BCC
```
