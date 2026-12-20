#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Userspace loader, gRPC control plane, and Prometheus exporter for xdp_ddos_mitigator.c (Issue #44 / #425 / #97).

Features:
- Compiles and attaches the eBPF XDP program in XDP_DRV mode (native driver mode).
- Loads MaxMind GeoIP embargoed IP ranges into BPF maps.
- Exposes a gRPC control plane enabling the API to dynamically block/unblock
  IPv4 and IPv6 ranges, stored as single entries in BPF LPM tries.
- Consumes drop_events from BPF perf_event_array, exports Prometheus metrics and
  feeds a sustained-attack detector that pushes rules to upstream edges
  (Cloudflare IP Lists / BGP FlowSpec) within a 5 s deadline.
- Switches kernel SYN cookies to "always" while the XDP program reports
  spoofed-source saturation (SYN-cookie challenge mode).
"""

from __future__ import annotations

import argparse
import ctypes
import csv
import ipaddress
import json
import logging
import os
import signal
import socket
import struct
import sys
import threading
import time
from collections import OrderedDict
from concurrent import futures
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from upstream_sync import (
    DEFAULT_SYNC_DEADLINE_SECONDS,
    CloudflareIpListSink,
    ExaBgpFlowSpecSink,
    SustainedAttackDetector,
    UpstreamSyncWorker,
)

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

try:
    from prometheus_client import REGISTRY, start_http_server
    from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
    HAS_PROMETHEUS = True
except ImportError:
    HAS_PROMETHEUS = False

try:
    import grpc
    from concurrent import futures as grpc_futures
    HAS_GRPC = True
except ImportError:
    HAS_GRPC = False

# Default Embargoed Country ISO-3166 Codes
DEFAULT_EMBARGOED_COUNTRIES = {"CU", "IR", "KP", "SY", "RU"}

DROP_REASONS = {
    1: "syn_flood",
    2: "geoip_embargo",
    3: "dynamic_block",
}


def ip_to_u32(ip_str: str) -> int:
    """Convert IPv4 string to 32-bit unsigned integer (network byte order)."""
    return struct.unpack("!I", socket.inet_aton(ip_str))[0]


def u32_to_ip(ip_u32: int) -> str:
    """Convert 32-bit integer to IPv4 string."""
    return socket.inet_ntoa(struct.pack("!I", ip_u32))


# ── Dual-stack LPM helpers ────────────────────────────────────────────────────

#: Leaf value stored in the LPM tries (non-zero means "blocked").
LPM_LEAF_BLOCKED = 1


def lpm_key_bytes(net: IPNetwork) -> bytes:
    """Raw key for ``struct lpm_v4_key`` / ``struct lpm_v6_key``.

    Layout: host-order ``__u32 prefixlen`` followed by the address bytes in
    network order, exactly as the kernel trie compares them.
    """
    return struct.pack("=I", net.prefixlen) + net.network_address.packed


def lpm_table_name(net: IPNetwork) -> str:
    return "blocklist_v4_lpm" if net.version == 4 else "blocklist_v6_lpm"


# struct drop_event_t in xdp_ddos_mitigator.c: 36 bytes of fields (offsets 0/8/12/14/16/20),
# padded to 40 by the compiler. Only the first 36 bytes are decoded.
# u64 timestamp_ns, u32 src_ip, u16 drop_reason, u16 dst_port, u8 family, u8 pad[3], u8 src_ip6[16]
DROP_EVENT_FORMAT = "=QIHHB3x16s"
DROP_EVENT_SIZE = struct.calcsize(DROP_EVENT_FORMAT)


def decode_drop_event(raw: bytes) -> Dict[str, Any]:
    """Decodes a perf event from ``drop_events`` into a dict (both families)."""
    ts, src_ip, reason, dst_port, family, src6 = struct.unpack_from(DROP_EVENT_FORMAT, raw)
    if family == 6:
        src = str(ipaddress.IPv6Address(src6))
    else:
        # src_ip holds the raw network-order bytes of the IPv4 address.
        src = socket.inet_ntoa(struct.pack("=I", src_ip))
    return {
        "timestamp_ns": ts,
        "src": src,
        "family": 6 if family == 6 else 4,
        "reason": DROP_REASONS.get(reason, f"unknown_{reason}"),
        "dst_port": dst_port,
    }


class DualStackLpmBlocklist:
    """Userspace mirror of the kernel LPM tries (longest-prefix match, v4 + v6)."""

    def __init__(self) -> None:
        self.entries: Dict[IPNetwork, Any] = {}

    def insert(self, net: IPNetwork, value: Any = LPM_LEAF_BLOCKED) -> None:
        self.entries[net] = value

    def delete(self, net: IPNetwork) -> bool:
        return self.entries.pop(net, None) is not None

    def lookup(self, ip_str: str) -> Optional[Tuple[IPNetwork, Any]]:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        best: Optional[Tuple[IPNetwork, Any]] = None
        for net, value in self.entries.items():
            if net.version == ip.version and ip in net:
                if best is None or net.prefixlen > best[0].prefixlen:
                    best = (net, value)
        return best

    def count(self, version: int) -> int:
        return sum(1 for n in self.entries if n.version == version)


@dataclass
class SynChallengeSimulator:
    """Userspace mirror of the kernel SYN path: per-IP buckets in a bounded LRU
    plus the SYN-cookie challenge fallback for spoofed-source floods.

    Returns "pass", "drop" or "challenge" (passed to kernel SYN cookies without
    allocating per-IP state).
    """

    capacity: int = 200
    refill_rate_per_sec: int = 100
    lru_capacity: int = 1_000_000
    saturation_threshold: int = 50_000
    challenge_enabled: bool = True
    buckets: "OrderedDict[str, Tuple[float, float]]" = field(default_factory=lambda: OrderedDict())
    window_start: float = float("-inf")
    window_new_sources: int = 0
    challenge_active: bool = False
    activations: int = 0
    evictions: int = 0

    def _note_new_source(self, now: float) -> bool:
        if not self.challenge_enabled:
            return False
        if now - self.window_start >= 1.0:
            self.challenge_active = self.window_new_sources > self.saturation_threshold
            if self.challenge_active:
                self.activations += 1
            self.window_start = now
            self.window_new_sources = 0
        self.window_new_sources += 1
        if not self.challenge_active and self.window_new_sources > self.saturation_threshold:
            self.challenge_active = True
            self.activations += 1
        return self.challenge_active

    def handle_syn(self, src: str, now: float) -> str:
        bucket = self.buckets.get(src)
        if bucket is None:
            if self._note_new_source(now):
                return "challenge"
            if len(self.buckets) >= self.lru_capacity:
                self.buckets.popitem(last=False)
                self.evictions += 1
            self.buckets[src] = (now, max(0.0, float(self.capacity - 1)))
            return "pass"
        self.buckets.move_to_end(src)
        last, tokens = bucket
        refreshed = min(float(self.capacity), tokens + max(0.0, now - last) * self.refill_rate_per_sec)
        if refreshed < 1.0:
            self.buckets[src] = (now, 0.0)
            return "drop"
        self.buckets[src] = (now, refreshed - 1.0)
        return "pass"


class SynCookieChallengeController:
    """Forces net.ipv4.tcp_syncookies=2 while XDP challenge mode is active.

    Linux tcp_syncookies applies to both IPv4 and IPv6. The previous value is
    restored once challenge mode has been off for ``release_after`` seconds.
    """

    def __init__(
        self,
        sysctl_path: str = "/proc/sys/net/ipv4/tcp_syncookies",
        release_after: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.sysctl_path = sysctl_path
        self.release_after = release_after
        self.clock = clock
        self.saved_value: Optional[str] = None
        self.inactive_since: Optional[float] = None

    def _read(self) -> Optional[str]:
        try:
            with open(self.sysctl_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return None

    def _write(self, value: str) -> bool:
        try:
            with open(self.sysctl_path, "w", encoding="utf-8") as f:
                f.write(value)
            return True
        except OSError as e:
            logging.warning("Could not set %s=%s: %s", self.sysctl_path, value, e)
            return False

    @property
    def engaged(self) -> bool:
        return self.saved_value is not None

    def release(self) -> None:
        """Restores the saved sysctl value immediately (e.g. on shutdown)."""
        if self.engaged and self._write(self.saved_value or "1"):
            logging.info("SYN-cookie challenge mode released (tcp_syncookies=%s)", self.saved_value)
            self.saved_value = None
            self.inactive_since = None

    def update(self, challenge_active: bool) -> None:
        now = self.clock()
        if challenge_active:
            self.inactive_since = None
            if not self.engaged:
                current = self._read()
                if current is not None and self._write("2"):
                    self.saved_value = current
                    logging.warning("SYN-cookie challenge mode engaged (tcp_syncookies=2, was %s)", current)
            return
        if not self.engaged:
            return
        if self.inactive_since is None:
            self.inactive_since = now
        elif now - self.inactive_since >= self.release_after:
            self.release()


@dataclass
class TokenBucketSimulator:
    """Userspace mirror of kernel token bucket algorithm for validation and testing."""
    capacity: int = 200
    refill_rate_per_sec: int = 100
    buckets: Dict[int, Tuple[float, float]] = field(default_factory=dict)

    def allow_packet(self, ip_u32: int, current_time: Optional[float] = None) -> bool:
        now = time.time() if current_time is None else current_time
        if ip_u32 not in self.buckets:
            self.buckets[ip_u32] = (now, max(0.0, float(self.capacity - 1)))
            return True

        last_time, tokens = self.buckets[ip_u32]
        elapsed = max(0.0, now - last_time)
        refreshed = min(float(self.capacity), tokens + (elapsed * self.refill_rate_per_sec))

        if refreshed < 1.0:
            self.buckets[ip_u32] = (now, 0.0)
            return False

        self.buckets[ip_u32] = (now, refreshed - 1.0)
        return True


class GeoIpResolver:
    """Parses MaxMind GeoIP database or IP-to-country mapping files."""

    def __init__(self, embargoed_countries: Optional[Set[str]] = None):
        self.embargoed_countries = embargoed_countries or set(DEFAULT_EMBARGOED_COUNTRIES)
        self.embargoed_networks: List[ipaddress.IPv4Network] = []
        self.exact_blocked_ips: Set[int] = set()

    def load_from_csv(self, csv_path: str) -> int:
        """Loads GeoIP CIDR / country mapping from CSV (format: network,country_iso_code)."""
        loaded = 0
        if not os.path.exists(csv_path):
            return 0

        with open(csv_path, mode="r", encoding="utf-8") as f:
            reader = csv.reader(f)
            for row in reader:
                if len(row) < 2 or row[0].startswith("#"):
                    continue
                net_str, country = row[0].strip(), row[1].strip().upper()
                if country in self.embargoed_countries:
                    try:
                        net = ipaddress.IPv4Network(net_str, strict=False)
                        self.embargoed_networks.append(net)
                        loaded += 1
                    except ValueError:
                        continue
        return loaded

    def add_embargoed_network(self, cidr: str) -> None:
        net = ipaddress.IPv4Network(cidr, strict=False)
        self.embargoed_networks.append(net)

    def is_embargoed(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
            for net in self.embargoed_networks:
                if ip_obj in net:
                    return True
        except ValueError:
            pass
        return False


class DdosMetricsCollector:
    """Prometheus metrics collector for XDP DDoS mitigation telemetry."""

    def __init__(self):
        self.lock = threading.Lock()
        self.drops_by_reason: Dict[str, int] = {
            "syn_flood": 0,
            "geoip_embargo": 0,
            "dynamic_block": 0,
        }
        self.passes_by_protocol: Dict[str, int] = {
            "tcp_syn": 0,
            "other": 0,
        }
        self.active_rate_limit_entries = 0
        self.dynamic_blocked_count = 0
        self.blocked_ipv4_prefixes = 0
        self.blocked_ipv6_prefixes = 0
        self.syn_challenged = 0
        self.ipv6_packets = 0
        self.challenge_mode_active = False
        self.upstream_status: Dict[str, Any] = {}

    def record_drop(self, reason: str, count: int = 1):
        with self.lock:
            self.drops_by_reason[reason] = self.drops_by_reason.get(reason, 0) + count

    def record_pass(self, protocol: str, count: int = 1):
        with self.lock:
            self.passes_by_protocol[protocol] = self.passes_by_protocol.get(protocol, 0) + count

    def collect(self):
        with self.lock:
            drop_metric = CounterMetricFamily(
                "tessera_xdp_dropped_packets_total",
                "Total number of dropped packets at XDP ingress layer",
                labels=["reason"],
            )
            for reason, val in self.drops_by_reason.items():
                drop_metric.add_metric([reason], val)
            yield drop_metric

            pass_metric = CounterMetricFamily(
                "tessera_xdp_passed_packets_total",
                "Total number of passed packets at XDP ingress layer",
                labels=["protocol"],
            )
            for proto, val in self.passes_by_protocol.items():
                pass_metric.add_metric([proto], val)
            yield pass_metric

            gauge = GaugeMetricFamily(
                "tessera_xdp_active_rate_limit_entries",
                "Active LRU entries tracking SYN token buckets",
            )
            gauge.add_metric([], self.active_rate_limit_entries)
            yield gauge

            blocked_gauge = GaugeMetricFamily(
                "tessera_xdp_blocked_ips_total",
                "Total active IP ranges blocked dynamically",
            )
            blocked_gauge.add_metric([], self.dynamic_blocked_count)
            yield blocked_gauge

            prefixes = GaugeMetricFamily(
                "tessera_xdp_blocked_prefixes",
                "Blocked CIDR prefixes in the XDP LPM tries",
                labels=["family"],
            )
            prefixes.add_metric(["ipv4"], self.blocked_ipv4_prefixes)
            prefixes.add_metric(["ipv6"], self.blocked_ipv6_prefixes)
            yield prefixes

            challenged = CounterMetricFamily(
                "tessera_xdp_syn_challenged_total",
                "SYNs passed to kernel SYN cookies without per-IP state (challenge mode)",
            )
            challenged.add_metric([], self.syn_challenged)
            yield challenged

            challenge_gauge = GaugeMetricFamily(
                "tessera_xdp_syn_challenge_mode",
                "1 while SYN-cookie challenge mode is active",
            )
            challenge_gauge.add_metric([], 1 if self.challenge_mode_active else 0)
            yield challenge_gauge

            sinks = self.upstream_status.get("sinks", {})
            if sinks:
                synced = CounterMetricFamily(
                    "tessera_xdp_upstream_synced_total", "Rules acknowledged by upstream edges", labels=["sink"]
                )
                failed = CounterMetricFamily(
                    "tessera_xdp_upstream_failed_total", "Rules upstream edges did not accept", labels=["sink"]
                )
                latency = GaugeMetricFamily(
                    "tessera_xdp_upstream_max_sync_latency_seconds",
                    "Slowest enqueue-to-ack latency per upstream sink",
                    labels=["sink"],
                )
                for name, st in sinks.items():
                    synced.add_metric([name], st.get("synced_total", 0))
                    failed.add_metric([name], st.get("failed_total", 0))
                    latency.add_metric([name], st.get("max_sync_latency_seconds", 0.0))
                yield synced
                yield failed
                yield latency
                misses = CounterMetricFamily(
                    "tessera_xdp_upstream_deadline_misses_total",
                    "Upstream rules not acknowledged within the delivery deadline",
                )
                misses.add_metric([], self.upstream_status.get("deadline_misses", 0))
                yield misses


class ControlPlaneManager:
    """Manages the runtime dual-stack blocklist and exposes both gRPC and HTTP interfaces.

    Each blocked CIDR is one entry in the matching kernel LPM trie
    (``blocklist_v4_lpm`` / ``blocklist_v6_lpm``), mirrored in userspace for
    lookups and listing. Optionally pushes rules to upstream edges.
    """

    def __init__(
        self,
        bpf_instance: Any = None,
        metrics: Optional["DdosMetricsCollector"] = None,
        upstream: Optional[UpstreamSyncWorker] = None,
    ):
        self.bpf = bpf_instance
        self.metrics = metrics or DdosMetricsCollector()
        self.upstream = upstream
        self.lock = threading.Lock()
        self.blocked_ips: Dict[str, Dict[str, Any]] = {}
        self.lpm = DualStackLpmBlocklist()

    # ── kernel map sync ──────────────────────────────────────────────────────

    def _bpf_table(self, net: IPNetwork) -> Any:
        if self.bpf is None or not hasattr(self.bpf, "get_table"):
            return None
        try:
            return self.bpf.get_table(lpm_table_name(net))
        except Exception as e:  # pragma: no cover - depends on BCC
            logging.warning("BPF table %s unavailable: %s", lpm_table_name(net), e)
            return None

    def _bpf_insert(self, net: IPNetwork) -> None:
        table = self._bpf_table(net)
        if table is None:
            return
        try:
            table[table.Key.from_buffer_copy(lpm_key_bytes(net))] = table.Leaf(LPM_LEAF_BLOCKED)
        except Exception as e:
            logging.warning("Failed to sync %s into %s: %s", net, lpm_table_name(net), e)

    def _bpf_delete(self, net: IPNetwork) -> None:
        table = self._bpf_table(net)
        if table is None:
            return
        try:
            del table[table.Key.from_buffer_copy(lpm_key_bytes(net))]
        except Exception:
            pass

    def _refresh_counts(self) -> None:
        self.metrics.dynamic_blocked_count = len(self.blocked_ips)
        self.metrics.blocked_ipv4_prefixes = self.lpm.count(4)
        self.metrics.blocked_ipv6_prefixes = self.lpm.count(6)

    def _expire_locked(self, now: float) -> None:
        for key, meta in list(self.blocked_ips.items()):
            if meta["expires_at"] > 0 and now > meta["expires_at"]:
                net = ipaddress.ip_network(key)
                del self.blocked_ips[key]
                self.lpm.delete(net)
                self._bpf_delete(net)
                if self.upstream is not None and meta.get("upstream_state"):
                    self.upstream.enqueue("remove", key, "ttl_expired")
        self._refresh_counts()

    # ── public API ───────────────────────────────────────────────────────────

    def block_ip(
        self, ip_or_cidr: str, reason: str = "manual_api", ttl_sec: int = 0, push_upstream: bool = False
    ) -> Tuple[bool, str]:
        with self.lock:
            try:
                net = ipaddress.ip_network(ip_or_cidr, strict=False)
            except ValueError as e:
                return False, f"Invalid IP/CIDR: {e}"
            now = time.time()
            entry = {
                "ip_or_cidr": str(net),
                "ip_version": net.version,
                "reason": reason,
                "blocked_at": now,
                "expires_at": now + ttl_sec if ttl_sec > 0 else 0,
                "upstream_state": "",
            }
            self.blocked_ips[str(net)] = entry
            self.lpm.insert(net)
            self._bpf_insert(net)
            self._refresh_counts()
        msg = f"Blocked {net}"
        if push_upstream:
            ok, detail = self.sync_upstream(str(net), reason)
            msg += f"; upstream: {detail}" if ok else f"; upstream not queued: {detail}"
        return True, msg

    def unblock_ip(self, ip_or_cidr: str) -> Tuple[bool, str]:
        with self.lock:
            try:
                net = ipaddress.ip_network(ip_or_cidr, strict=False)
            except ValueError as e:
                return False, f"Invalid IP/CIDR: {e}"
            key = str(net)
            meta = self.blocked_ips.pop(key, None)
            if meta is None:
                return False, f"{key} was not blocked"
            self.lpm.delete(net)
            self._bpf_delete(net)
            self._refresh_counts()
        if self.upstream is not None and meta.get("upstream_state"):
            self.upstream.enqueue("remove", key, "unblocked")
        return True, f"Unblocked {key}"

    def sync_upstream(self, ip_or_cidr: str, reason: str = "manual_api") -> Tuple[bool, str]:
        """Queues an upstream push (Cloudflare / FlowSpec) for a CIDR."""
        if self.upstream is None or not self.upstream.enabled:
            return False, "No upstream sinks configured"
        try:
            key = str(ipaddress.ip_network(ip_or_cidr, strict=False))
        except ValueError as e:
            return False, f"Invalid IP/CIDR: {e}"

        def on_done(_sink: str, ok: bool) -> None:
            with self.lock:
                if key in self.blocked_ips:
                    current = self.blocked_ips[key].get("upstream_state")
                    # Any failed sink marks the entry failed; never downgrade failed to synced.
                    if not ok:
                        self.blocked_ips[key]["upstream_state"] = "failed"
                    elif current != "failed":
                        self.blocked_ips[key]["upstream_state"] = "synced"

        with self.lock:
            if key in self.blocked_ips:
                self.blocked_ips[key]["upstream_state"] = "queued"
        return self.upstream.enqueue("add", key, reason, on_done)

    def on_sustained_attack(self, prefix: IPNetwork, drops_last_second: int, ttl_sec: int = 3600) -> None:
        """Detector callback: block locally (if not covered) and push upstream."""
        covered = self.lpm.lookup(str(prefix.network_address))
        if covered is None or covered[0].prefixlen > prefix.prefixlen:
            self.block_ip(str(prefix), reason="sustained_xdp_attack", ttl_sec=ttl_sec)
        logging.warning("Sustained attack from %s (%d drops/s); pushing upstream", prefix, drops_last_second)
        self.sync_upstream(str(prefix), "sustained_xdp_attack")

    def list_blocked(self) -> List[Dict[str, Any]]:
        with self.lock:
            self._expire_locked(time.time())
            return [dict(v) for v in self.blocked_ips.values()]

    def is_blocked(self, ip_str: str) -> bool:
        with self.lock:
            self._expire_locked(time.time())
            return self.lpm.lookup(ip_str) is not None


class HttpControlPlaneHandler(BaseHTTPRequestHandler):
    """Lightweight REST / JSON control plane fallback for runtime IP block management."""

    manager: ControlPlaneManager = None  # type: ignore

    def do_POST(self):
        if self.path == "/v1/control/block":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body) if body else {}
            ip = data.get("ip_or_cidr", "")
            reason = data.get("reason", "manual")
            ttl = int(data.get("ttl_seconds", 0))
            ok, msg = self.manager.block_ip(ip, reason, ttl, push_upstream=bool(data.get("push_upstream", False)))
            self.send_response(200 if ok else 400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"success": ok, "message": msg, "total": len(self.manager.list_blocked())}).encode())
        elif self.path == "/v1/control/unblock":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body) if body else {}
            ip = data.get("ip_or_cidr", "")
            ok, msg = self.manager.unblock_ip(ip)
            self.send_response(200 if ok else 400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"success": ok, "message": msg, "total": len(self.manager.list_blocked())}).encode())
        elif self.path == "/v1/control/sync-upstream":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body) if body else {}
            ok, msg = self.manager.sync_upstream(data.get("ip_or_cidr", ""), data.get("reason", "manual"))
            self.send_response(202 if ok else 400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"accepted": ok, "message": msg}).encode())
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == "/v1/control/blocked":
            blocked = self.manager.list_blocked()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"entries": blocked, "total_count": len(blocked)}).encode())
        elif self.path == "/v1/control/stats":
            stats = {
                "active_rate_limit_entries": self.manager.metrics.active_rate_limit_entries,
                "dynamic_blocked_count": self.manager.metrics.dynamic_blocked_count,
                "drops_by_reason": self.manager.metrics.drops_by_reason,
                "passes_by_protocol": self.manager.metrics.passes_by_protocol,
                "blocked_ipv4_prefixes": self.manager.metrics.blocked_ipv4_prefixes,
                "blocked_ipv6_prefixes": self.manager.metrics.blocked_ipv6_prefixes,
                "syn_challenged": self.manager.metrics.syn_challenged,
                "challenge_mode_active": self.manager.metrics.challenge_mode_active,
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(stats).encode())
        elif self.path == "/v1/control/upstream-status":
            upstream = self.manager.upstream
            status = upstream.status() if upstream is not None else {"enabled": False}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(status).encode())
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # Silence verbose request logs
        return


class GrpcDdosControlServicer:
    """gRPC implementation of the DdosControlService defined in ddos_control.proto.

    Uses the same ControlPlaneManager as the HTTP fallback so both interfaces
    share identical runtime state.  The generated stubs are imported lazily
    because ``grpc_tools.protoc`` may not have been run yet on every machine.
    """

    def __init__(self, manager: ControlPlaneManager):
        self.manager = manager

    def BlockIp(self, request, context):
        ok, msg = self.manager.block_ip(
            request.ip_or_cidr,
            reason=request.reason or "grpc_api",
            ttl_sec=request.ttl_seconds,
            push_upstream=bool(getattr(request, "push_upstream", False)),
        )
        return _grpc_block_response(ok, msg, len(self.manager.list_blocked()))

    def UnblockIp(self, request, context):
        ok, msg = self.manager.unblock_ip(request.ip_or_cidr)
        return _grpc_unblock_response(ok, msg, len(self.manager.list_blocked()))

    def ListBlocked(self, request, context):
        entries = self.manager.list_blocked()
        limit = request.limit or len(entries)
        offset = request.offset or 0
        page = entries[offset : offset + limit]
        return _grpc_list_response(page, len(entries))

    def GetStats(self, request, context):
        m = self.manager.metrics
        return _grpc_stats_response(m)

    def SyncUpstream(self, request, context):
        ok, msg = self.manager.sync_upstream(request.ip_or_cidr, request.reason or "grpc_api")
        return _grpc_build(
            "SyncUpstreamResponse", accepted=ok, message=msg, upstream_prefix=msg if ok else ""
        )

    def GetUpstreamSyncStatus(self, request, context):
        upstream = self.manager.upstream
        status = upstream.status() if upstream is not None else {
            "enabled": False, "queue_depth": 0, "deadline_seconds": DEFAULT_SYNC_DEADLINE_SECONDS,
            "deadline_misses": 0, "sinks": {},
        }
        sinks = [
            _grpc_build(
                "UpstreamSinkStatus",
                name=name,
                synced_total=st.get("synced_total", 0),
                failed_total=st.get("failed_total", 0),
                last_sync_latency_seconds=st.get("last_sync_latency_seconds", 0.0),
                max_sync_latency_seconds=st.get("max_sync_latency_seconds", 0.0),
                last_error=st.get("last_error", ""),
            )
            for name, st in status["sinks"].items()
        ]
        return _grpc_build(
            "GetUpstreamSyncStatusResponse",
            enabled=status["enabled"],
            queue_depth=status["queue_depth"],
            deadline_seconds=status["deadline_seconds"],
            deadline_misses=status["deadline_misses"],
            sinks=sinks,
        )


def _try_import_pb2(name):
    try:
        import ddos_control_pb2  # type: ignore[import-not-found]
        return getattr(ddos_control_pb2, name)
    except (ImportError, AttributeError):
        return None


class _SimpleResponse:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def _grpc_build(_message_name, **kwargs):
    """Builds a generated proto message, or a plain object when stubs are absent."""
    cls = _try_import_pb2(_message_name)
    return cls(**kwargs) if cls else _SimpleResponse(**kwargs)


def _grpc_block_response(ok, msg, total):
    """Build a BlockIpResponse using generated stubs or a plain fallback."""
    cls = _try_import_pb2("BlockIpResponse")
    if cls:
        return cls(success=ok, message=msg, total_blocked=total)
    return _SimpleResponse(success=ok, message=msg, total_blocked=total)


def _grpc_unblock_response(ok, msg, total):
    cls = _try_import_pb2("UnblockIpResponse")
    if cls:
        return cls(success=ok, message=msg, total_blocked=total)
    return _SimpleResponse(success=ok, message=msg, total_blocked=total)


def _grpc_list_response(entries, total):
    cls_entry = _try_import_pb2("BlockedEntry")
    cls_resp = _try_import_pb2("ListBlockedResponse")
    items = []
    for e in entries:
        kw = dict(
            ip_or_cidr=e.get("ip_or_cidr", ""),
            reason=e.get("reason", ""),
            blocked_at_ns=int(e.get("blocked_at", 0) * 1e9),
            expires_at_ns=int(e.get("expires_at", 0) * 1e9),
            ip_version=int(e.get("ip_version", 4)),
            upstream_state=e.get("upstream_state", ""),
        )
        items.append(cls_entry(**kw) if cls_entry else _SimpleResponse(**kw))
    if cls_resp:
        return cls_resp(entries=items, total_count=total)
    return _SimpleResponse(entries=items, total_count=total)


def _grpc_stats_response(m):
    cls = _try_import_pb2("GetStatsResponse")
    kw = dict(
        total_packets=0,
        syn_passed=m.passes_by_protocol.get("tcp_syn", 0),
        syn_dropped=m.drops_by_reason.get("syn_flood", 0),
        geoip_dropped=m.drops_by_reason.get("geoip_embargo", 0),
        dynamic_dropped=m.drops_by_reason.get("dynamic_block", 0),
        other_passed=m.passes_by_protocol.get("other", 0),
        active_rate_limit_entries=m.active_rate_limit_entries,
        syn_challenged=m.syn_challenged,
        ipv6_packets=m.ipv6_packets,
        challenge_mode_active=m.challenge_mode_active,
        blocked_ipv4_prefixes=m.blocked_ipv4_prefixes,
        blocked_ipv6_prefixes=m.blocked_ipv6_prefixes,
    )
    if cls:
        return cls(**kw)
    return _SimpleResponse(**kw)


def start_grpc_control_plane(manager: ControlPlaneManager, host: str = "0.0.0.0", port: int = 50052) -> Optional[Any]:
    """Start the gRPC control plane server in a background thread.

    Returns the grpc.Server instance, or None if grpc is unavailable.
    """
    if not HAS_GRPC:
        logging.warning("grpcio not installed; gRPC control plane disabled.")
        return None

    try:
        import ddos_control_pb2_grpc  # type: ignore[import-not-found]
    except ImportError:
        logging.warning(
            "Generated gRPC stubs not found (run: python -m grpc_tools.protoc "
            "-I. --python_out=. --grpc_python_out=. ddos_control.proto). "
            "gRPC control plane disabled."
        )
        return None

    server = grpc.server(grpc_futures.ThreadPoolExecutor(max_workers=4))
    servicer = GrpcDdosControlServicer(manager)
    ddos_control_pb2_grpc.add_DdosControlServiceServicer_to_server(servicer, server)
    bind_addr = f"{host}:{port}"
    server.add_insecure_port(bind_addr)
    server.start()
    logging.info("gRPC control plane listening on %s", bind_addr)
    return server


def start_control_plane_server(manager: ControlPlaneManager, host: str = "0.0.0.0", port: int = 50051) -> HTTPServer:
    """Spawns background control plane server thread."""
    handler = type("ConfiguredHandler", (HttpControlPlaneHandler,), {"manager": manager})
    server = HTTPServer((host, port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    logging.info("Control plane server listening on %s:%d", host, port)
    return server


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Tessera XDP DDoS Mitigator & GeoIP Blocker")
    parser.add_argument("--interface", "-i", default="eth0", help="Network interface to attach XDP (e.g. eth0, ens3)")
    parser.add_argument("--mode", default="drv", choices=["drv", "skb", "hw"], help="XDP attach mode (default: drv)")
    parser.add_argument("--geoip-file", default="", help="Path to MaxMind GeoIP CIDR CSV file")
    parser.add_argument("--control-port", type=int, default=50051, help="HTTP control plane port")
    parser.add_argument("--grpc-port", type=int, default=50052, help="gRPC control plane port")
    parser.add_argument("--metrics-port", type=int, default=9104, help="Prometheus exporter port")
    parser.add_argument("--syn-rate", type=int, default=100, help="SYN token bucket refill rate/sec per IP")
    parser.add_argument("--bucket-capacity", type=int, default=200, help="SYN token bucket max burst capacity")
    parser.add_argument(
        "--syn-saturation-threshold", type=int, default=50000,
        help="New per-IP buckets per second that switch on SYN-cookie challenge mode",
    )
    parser.add_argument(
        "--no-syncookie-control", action="store_true",
        help="Do not toggle net.ipv4.tcp_syncookies when challenge mode changes",
    )
    # Upstream edge sync (Cloudflare IP Lists / BGP FlowSpec)
    parser.add_argument(
        "--cloudflare", action="store_true",
        help="Push sustained attacks to a Cloudflare IP List (needs CLOUDFLARE_API_TOKEN, "
             "CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_IP_LIST_ID)",
    )
    parser.add_argument(
        "--flowspec-pipe", default="",
        help="Write BGP FlowSpec announce/withdraw lines to this ExaBGP API pipe ('-' for stdout)",
    )
    parser.add_argument("--upstream-deadline", type=float, default=DEFAULT_SYNC_DEADLINE_SECONDS,
                        help="Upstream delivery deadline in seconds (default: 5)")
    parser.add_argument("--attack-drops-per-sec", type=int, default=1000,
                        help="Drops/s per /24 (IPv4) or /64 (IPv6) that count as attack seconds")
    parser.add_argument("--attack-sustain-sec", type=int, default=2,
                        help="Consecutive attack seconds before pushing upstream")
    return parser.parse_args()


def build_upstream_worker(args: argparse.Namespace) -> Optional[UpstreamSyncWorker]:
    """Creates the upstream sync worker from CLI flags and environment variables."""
    sinks: List[Any] = []
    if args.cloudflare:
        token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
        account = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
        list_id = os.environ.get("CLOUDFLARE_IP_LIST_ID", "")
        if token and account and list_id:
            sinks.append(CloudflareIpListSink(account, list_id, token))
        else:
            logging.error("--cloudflare needs CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_IP_LIST_ID")
    if args.flowspec_pipe:
        if args.flowspec_pipe == "-":
            def write(line: str) -> None:
                sys.stdout.write(line)
                sys.stdout.flush()
        else:
            pipe = open(args.flowspec_pipe, "a", buffering=1, encoding="utf-8")

            def write(line: str) -> None:
                pipe.write(line)
        sinks.append(ExaBgpFlowSpecSink(write))
    if not sinks:
        return None
    return UpstreamSyncWorker(sinks, deadline_seconds=args.upstream_deadline)


def read_challenge_state(bpf: Any) -> Tuple[bool, int]:
    """Returns (challenge_active, activations) from the challenge_state map."""
    try:
        table = bpf.get_table("challenge_state")
        value = table[table.Key(0)]
        return bool(value.active), int(value.activations)
    except Exception:
        return False, 0


def read_counter(bpf: Any, index: int) -> int:
    try:
        table = bpf.get_table("packet_counters")
        return int(table[table.Key(index)].value)
    except Exception:
        return 0


# Indices into packet_counters (keep in sync with xdp_ddos_mitigator.c)
STAT_SYN_CHALLENGED = 6
STAT_IPV6_PACKETS = 7


def main():
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    # Initialize metrics
    metrics = DdosMetricsCollector()
    if HAS_PROMETHEUS:
        REGISTRY.register(metrics)
        start_http_server(args.metrics_port)
        logging.info("Prometheus metrics listening on :%d/metrics", args.metrics_port)

    # MaxMind GeoIP setup
    geoip_resolver = GeoIpResolver()
    if args.geoip_file and os.path.exists(args.geoip_file):
        count = geoip_resolver.load_from_csv(args.geoip_file)
        logging.info("Loaded %d embargoed GeoIP networks from %s", count, args.geoip_file)

    # Try BCC import if running on Linux with root
    bpf = None
    try:
        from bcc import BPF  # type: ignore

        c_file = os.path.join(os.path.dirname(__file__), "xdp_ddos_mitigator.c")
        with open(c_file, "r") as f:
            src = f.read()

        cflags = [
            f"-DTOKEN_BUCKET_CAPACITY={args.bucket_capacity}ULL",
            f"-DTOKEN_REFILL_RATE_PER_SEC={args.syn_rate}ULL",
            f"-DNEW_SOURCE_SATURATION_THRESHOLD={args.syn_saturation_threshold}ULL",
        ]

        logging.info("Compiling eBPF XDP program...")
        bpf = BPF(text=src, cflags=cflags)
        fn = bpf.load_func("xdp_ddos_mitigator", BPF.XDP)

        # Attach in XDP_DRV mode (or user specified)
        mode_flag = BPF.XDP_FLAGS_DRV_MODE if args.mode == "drv" else BPF.XDP_FLAGS_SKB_MODE
        logging.info("Attaching XDP program to %s in mode=%s...", args.interface, args.mode)
        bpf.attach_xdp(args.interface, fn, mode_flag)

    except ImportError:
        logging.warning("BCC not installed or unsupported platform; running userspace simulation mode.")
    except Exception as e:
        logging.error("Failed to compile/attach XDP program: %s. Continuing in simulation mode.", e)

    # Upstream edge sync + Control Plane Servers (HTTP + gRPC)
    upstream = build_upstream_worker(args)
    if upstream is not None:
        upstream.start()
        logging.info("Upstream sync enabled (%s), deadline %.1fs",
                     ", ".join(s.name for s in upstream.sinks), upstream.deadline_seconds)
    control_mgr = ControlPlaneManager(bpf_instance=bpf, metrics=metrics, upstream=upstream)
    server = start_control_plane_server(control_mgr, port=args.control_port)
    grpc_server = start_grpc_control_plane(control_mgr, port=args.grpc_port)

    detector = SustainedAttackDetector(
        on_sustained=control_mgr.on_sustained_attack,
        drops_per_second=args.attack_drops_per_sec,
        sustain_seconds=args.attack_sustain_sec,
    ) if upstream is not None else None

    if bpf is not None and hasattr(bpf, "__getitem__"):
        def on_drop_event(_cpu, data, size):
            try:
                event = decode_drop_event(ctypes.string_at(data, min(size, DROP_EVENT_SIZE)))
            except (struct.error, ValueError):
                return
            metrics.record_drop(event["reason"])
            if detector is not None and event["reason"] in ("syn_flood", "dynamic_block"):
                detector.observe(event["src"], time.time())
        try:
            bpf["drop_events"].open_perf_buffer(on_drop_event, page_cnt=64)
        except Exception as e:
            logging.warning("Could not open drop_events perf buffer: %s", e)

    syncookies = None if args.no_syncookie_control else SynCookieChallengeController()

    # Graceful shutdown handler
    running = True

    def sig_handler(sig, frame):
        nonlocal running
        logging.info("Shutting down XDP DDoS mitigator...")
        running = False
        if bpf and hasattr(bpf, "remove_xdp"):
            try:
                bpf.remove_xdp(args.interface, 0)
                logging.info("Detached XDP program from %s", args.interface)
            except Exception:
                pass
        server.shutdown()
        if grpc_server is not None:
            grpc_server.stop(grace=2)
        if upstream is not None:
            upstream.stop()
        if syncookies is not None:
            syncookies.release()
        sys.exit(0)

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    logging.info("XDP DDoS mitigation engine running. Press Ctrl+C to terminate.")
    last_state_poll = 0.0
    while running:
        if bpf is not None and hasattr(bpf, "perf_buffer_poll"):
            try:
                bpf.perf_buffer_poll(timeout=200)
            except Exception:
                time.sleep(0.2)
        else:
            time.sleep(1)
        now = time.monotonic()
        if now - last_state_poll >= 1.0:
            last_state_poll = now
            if bpf is not None:
                active, _activations = read_challenge_state(bpf)
                metrics.challenge_mode_active = active
                metrics.syn_challenged = read_counter(bpf, STAT_SYN_CHALLENGED)
                metrics.ipv6_packets = read_counter(bpf, STAT_IPV6_PACKETS)
                if syncookies is not None:
                    syncookies.update(active)
            if upstream is not None:
                metrics.upstream_status = upstream.status()
            if detector is not None:
                detector.prune(time.time())


if __name__ == "__main__":
    main()
