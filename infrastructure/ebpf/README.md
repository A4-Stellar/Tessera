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

## Network-Level XDP DDoS Mitigation & GeoIP Blocker (Issue #44 / #425 / #97)

`xdp_ddos_mitigator.c` + `xdp_ddos_loader.py` + `upstream_sync.py` provide kernel line-rate defense-in-depth against volumetric DDoS:

1. **Dual-stack CIDR blocklists (IPv4 + IPv6)**:
   - `blocklist_v4_lpm` and `blocklist_v6_lpm` are `BPF_MAP_TYPE_LPM_TRIE` maps. A blocked CIDR such as `198.51.100.0/24` or `2001:db8:bad::/48` is **one** trie entry matched by longest prefix (previously every host of a range was a separate hash entry).
   - IPv6 packets are parsed (skipping up to 4 hop-by-hop / routing / destination-options headers) and SYN-limited per source in `syn_rate_limit_v6`.
2. **SYN Flood Rate Limiting**:
   - 1,000,000-entry BPF `LRU_HASH` maps (`syn_rate_limit`, `syn_rate_limit_v6`) with a token bucket algorithm.
   - Drops SYN packets when an IP's token bucket is exhausted, passing legitimate connections.
3. **SYN-cookie stateless challenge fallback**:
   - A spoofed-source flood sends each SYN from a new address, so per-IP buckets never fill, but every new source costs an LRU slot and evicts existing buckets (including those of sources currently being rate-limited).
   - When more than `NEW_SOURCE_SATURATION_THRESHOLD` new buckets are created in one second (`--syn-saturation-threshold`, default 50,000), the program enters **challenge mode**: SYNs from unseen sources are passed **without allocating state** and counted as `STAT_SYN_CHALLENGED`. Known sources keep their buckets.
   - While challenge mode is active the loader sets `net.ipv4.tcp_syncookies=2` (applies to IPv4 and IPv6), so those SYNs are answered with stateless SYN cookies and only completed handshakes consume kernel state. The previous value is restored 30 s after challenge mode ends (`--no-syncookie-control` disables this).
4. **GeoIP Embargo Enforcement** (IPv4):
   - Parses MaxMind GeoIP subnet datasets into BPF lookup tables to reject incoming packets from embargoed jurisdictions (`CU`, `IR`, `KP`, `SY`, `RU`).
5. **gRPC Control Plane**:
   - `BlockIp`, `UnblockIp`, `ListBlocked`, `GetStats` accept IPv4 and IPv6 addresses/CIDRs. `BlockIp.push_upstream` also pushes the rule upstream.
   - `SyncUpstream` and `GetUpstreamSyncStatus` push a CIDR to the edges and report per-sink totals, latency and deadline misses. The HTTP fallback exposes `POST /v1/control/sync-upstream` and `GET /v1/control/upstream-status`.
6. **Upstream edge sync (Cloudflare / BGP FlowSpec)**:
   - Drop events (both families) feed `SustainedAttackDetector`. A source prefix (/24 for IPv4, /64 for IPv6) with at least `--attack-drops-per-sec` drops (default 1000) in `--attack-sustain-sec` consecutive seconds (default 2) is blocked locally for an hour and pushed upstream once per 5-minute cooldown.
   - `UpstreamSyncWorker` batches rules for 250 ms and delivers each within `--upstream-deadline` (default **5 s**), retrying 429/5xx/network errors with backoff. A rule not acknowledged by the deadline is counted in `tessera_xdp_upstream_deadline_misses_total`, and its `upstream_state` is `failed`.
   - **Cloudflare IP Lists** (`--cloudflare`): adds/removes items on an account IP List through the Lists API. Configure with `CLOUDFLARE_API_TOKEN` (permission *Account Filter Lists: Edit*), `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_IP_LIST_ID`. Reference the list from a WAF custom rule, or for **Magic Transit** from a Magic Firewall rule (`ip.src in $<list name>`), so edge PoPs drop the traffic. Cloudflare accepts IPv4 /8–/32 and IPv6 /12–/64: longer IPv6 prefixes are widened to /64, and broader prefixes are not sent (reported as failed).
   - **BGP FlowSpec** (`--flowspec-pipe <path|->`): writes ExaBGP API `announce` / `withdraw flow route` commands that discard TCP SYNs from the prefix (RFC 8955 / 8956; IPv6 uses `prefix/offset`).
7. **Telemetry & Prometheus**:
   - Drop events are streamed via `perf_event_array` (`drop_events`, now carrying the IPv6 source) and exposed as `tessera_xdp_dropped_packets_total{reason}` and `tessera_xdp_passed_packets_total{protocol}`.
   - New: `tessera_xdp_blocked_prefixes{family}`, `tessera_xdp_syn_challenged_total`, `tessera_xdp_syn_challenge_mode`, `tessera_xdp_upstream_synced_total{sink}`, `tessera_xdp_upstream_failed_total{sink}`, `tessera_xdp_upstream_max_sync_latency_seconds{sink}`, `tessera_xdp_upstream_deadline_misses_total`.
8. **Native Cloud Driver Execution**:
   - Runs in `XDP_DRV` native driver mode on cloud NICs for line-rate forwarding.

### Run it

```bash
sudo ./xdp_ddos_loader.py --interface eth0 --mode drv --control-port 50051 --metrics-port 9104

# With upstream sync to Cloudflare and an ExaBGP FlowSpec pipe
export CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_IP_LIST_ID=...
sudo -E ./xdp_ddos_loader.py --interface eth0 --cloudflare --flowspec-pipe /run/exabgp/api.in
```

Regenerate the gRPC stubs after changing `ddos_control.proto`:

```bash
python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. ddos_control.proto
```

### SYN Flood Load Tests

```bash
python3 infrastructure/ebpf/load_test_syn_flood.py                       # all scenarios
python3 infrastructure/ebpf/load_test_syn_flood.py --scenario spoofed-v6 # IPv6 spoofed sources, challenge off vs on
python3 infrastructure/ebpf/load_test_syn_flood.py --scenario dual-stack # IPv6 /64 flood -> LPM block -> mock Cloudflare sync
```

All scenarios run against userspace mirrors of the kernel logic and an in-memory Cloudflare API mock. No root, no network access and no credentials are needed.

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
