#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Upstream edge synchronisation for the XDP DDoS mitigator (Issue #97).

Sustained attacks detected at XDP are pushed to upstream edges so they are
filtered at the provider's PoPs instead of on our links:

- ``CloudflareIpListSink``: adds/removes CIDRs on a Cloudflare account-level IP
  List through the Lists API. The list can be referenced from WAF custom rules
  and, for Magic Transit customers, from Magic Firewall rules
  (``ip.src in $tessera_xdp_blocklist``), so one list covers both products.
- ``ExaBgpFlowSpecSink``: renders BGP FlowSpec (RFC 8955 / 8956) announce and
  withdraw commands for an ExaBGP ``process`` API pipe, for networks that
  signal discards to their transit providers over BGP.

``UpstreamSyncWorker`` batches requests and delivers each one within a
deadline (5 s by default), retrying transient failures with backoff and
recording latency, so operators can see whether the SLA is met.

``SustainedAttackDetector`` turns XDP drop events into upstream rules: a
source prefix (/24 for IPv4, /64 for IPv6) that keeps exceeding a drop rate for
several consecutive seconds is reported once per cooldown.

Only the standard library is used; network I/O goes through an injectable
transport so everything is testable without credentials or network access.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

#: Default end-to-end delivery deadline (detection/enqueue -> upstream ack).
DEFAULT_SYNC_DEADLINE_SECONDS = 5.0

# Cloudflare IP Lists accept IPv4 CIDRs /8–/32 and IPv6 CIDRs /12–/64.
CLOUDFLARE_IPV4_MIN_PREFIX = 8
CLOUDFLARE_IPV6_MIN_PREFIX = 12
CLOUDFLARE_IPV6_MAX_PREFIX = 64

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"

# transport(method, url, headers, body_bytes_or_None, timeout) -> (status, parsed_json_or_None)
Transport = Callable[[str, str, Dict[str, str], Optional[bytes], float], Tuple[int, Any]]


class UpstreamSyncError(Exception):
    """Raised by sinks. ``retryable`` marks transient failures (429, 5xx, network)."""

    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


def urllib_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes], timeout: float) -> Tuple[int, Any]:
    """Default HTTPS transport built on urllib (no third-party dependency)."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https endpoint
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read() if hasattr(e, "read") else b""
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:
            parsed = None
        return e.code, parsed
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise UpstreamSyncError(f"network error: {e}", retryable=True) from e


def _check_response(status: int, body: Any, action: str) -> Any:
    if status == 429 or status >= 500:
        raise UpstreamSyncError(f"{action}: HTTP {status}", retryable=True)
    if status >= 400 or (isinstance(body, dict) and body.get("success") is False):
        errors = body.get("errors") if isinstance(body, dict) else None
        raise UpstreamSyncError(f"{action}: HTTP {status} {errors or ''}".strip(), retryable=False)
    return body


class CloudflareIpListSink:
    """Pushes CIDRs to a Cloudflare account IP List via the Lists API.

    Credentials come from the caller (typically ``CLOUDFLARE_API_TOKEN`` /
    ``CLOUDFLARE_ACCOUNT_ID`` / ``CLOUDFLARE_IP_LIST_ID`` environment variables)
    and are never logged. The token needs the "Account Filter Lists: Edit"
    permission.
    """

    name = "cloudflare"

    def __init__(
        self,
        account_id: str,
        list_id: str,
        api_token: str,
        transport: Transport = urllib_transport,
        api_base: str = CLOUDFLARE_API_BASE,
        request_timeout: float = 2.0,
    ):
        if not account_id or not list_id or not api_token:
            raise ValueError("Cloudflare account_id, list_id and api_token are required")
        self.account_id = account_id
        self.list_id = list_id
        self._token = api_token
        self.transport = transport
        self.api_base = api_base.rstrip("/")
        self.request_timeout = request_timeout

    @property
    def _items_url(self) -> str:
        return (
            f"{self.api_base}/accounts/{urllib.parse.quote(self.account_id)}"
            f"/rules/lists/{urllib.parse.quote(self.list_id)}/items"
        )

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"}

    @staticmethod
    def normalize(net: IPNetwork) -> Optional[IPNetwork]:
        """Returns the prefix Cloudflare will accept, or None if it is too broad.

        IPv6 prefixes longer than /64 are widened to /64 (Cloudflare's limit,
        and the usual allocation an attacker controls).
        """
        if net.version == 4:
            return net if net.prefixlen >= CLOUDFLARE_IPV4_MIN_PREFIX else None
        if net.prefixlen < CLOUDFLARE_IPV6_MIN_PREFIX:
            return None
        if net.prefixlen > CLOUDFLARE_IPV6_MAX_PREFIX:
            return net.supernet(new_prefix=CLOUDFLARE_IPV6_MAX_PREFIX)
        return net

    def add(self, nets: List[IPNetwork], comment: str) -> List[str]:
        items = [{"ip": str(n), "comment": comment[:500]} for n in nets]
        status, body = self.transport(
            "POST", self._items_url, self._headers(), json.dumps(items).encode("utf-8"), self.request_timeout
        )
        _check_response(status, body, "cloudflare add")
        return [str(n) for n in nets]

    def remove(self, nets: List[IPNetwork]) -> List[str]:
        ids: List[Dict[str, str]] = []
        for n in nets:
            url = f"{self._items_url}?{urllib.parse.urlencode({'search': str(n)})}"
            status, body = self.transport("GET", url, self._headers(), None, self.request_timeout)
            body = _check_response(status, body, "cloudflare lookup")
            for item in (body or {}).get("result", []) or []:
                if item.get("ip") == str(n) and item.get("id"):
                    ids.append({"id": item["id"]})
        if not ids:
            return []
        status, body = self.transport(
            "DELETE", self._items_url, self._headers(), json.dumps({"items": ids}).encode("utf-8"), self.request_timeout
        )
        _check_response(status, body, "cloudflare remove")
        return [str(n) for n in nets]


class ExaBgpFlowSpecSink:
    """Writes BGP FlowSpec announce/withdraw commands to an ExaBGP API pipe.

    Each rule discards TCP SYNs from the source prefix (``tcp-flags [ syn ]``)
    so legitimate established flows are untouched. IPv6 sources use the
    RFC 8956 ``prefix/offset`` form.
    """

    name = "flowspec"

    def __init__(self, writer: Callable[[str], None], match_syn_only: bool = True):
        self.writer = writer
        self.match_syn_only = match_syn_only

    @staticmethod
    def normalize(net: IPNetwork) -> Optional[IPNetwork]:
        return net

    def render(self, action: str, net: IPNetwork) -> str:
        source = f"{net}/0" if net.version == 6 else str(net)
        match = [f"source {source};", "protocol tcp;" if net.version == 4 else "next-header tcp;"]
        if self.match_syn_only:
            match.append("tcp-flags [ syn ];")
        return f"{action} flow route {{ match {{ {' '.join(match)} }} then {{ discard; }} }}"

    def add(self, nets: List[IPNetwork], comment: str) -> List[str]:
        for n in nets:
            self.writer(self.render("announce", n) + "\n")
        return [str(n) for n in nets]

    def remove(self, nets: List[IPNetwork]) -> List[str]:
        for n in nets:
            self.writer(self.render("withdraw", n) + "\n")
        return [str(n) for n in nets]


@dataclass
class SinkStats:
    synced_total: int = 0
    failed_total: int = 0
    last_sync_latency_seconds: float = 0.0
    max_sync_latency_seconds: float = 0.0
    last_error: str = ""


@dataclass
class _SyncRequest:
    action: str  # "add" | "remove"
    net: IPNetwork
    reason: str
    enqueued_at: float
    on_done: Optional[Callable[[str, bool], None]] = None


class UpstreamSyncWorker:
    """Batches upstream add/remove requests and delivers them within a deadline.

    Requests are grouped for up to ``batch_window`` seconds (or ``batch_max``
    items) and sent to every sink. Retryable failures are retried with
    exponential backoff until the deadline; a request that is not acknowledged
    by then counts as a deadline miss and is reported as failed.
    """

    def __init__(
        self,
        sinks: List[Any],
        deadline_seconds: float = DEFAULT_SYNC_DEADLINE_SECONDS,
        batch_window: float = 0.25,
        batch_max: int = 100,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.sinks = list(sinks)
        self.deadline_seconds = deadline_seconds
        self.batch_window = batch_window
        self.batch_max = batch_max
        self.clock = clock
        self.sleep = sleep
        self.queue: "queue.Queue[_SyncRequest]" = queue.Queue()
        self.stats: Dict[str, SinkStats] = {getattr(s, "name", type(s).__name__): SinkStats() for s in self.sinks}
        self.deadline_misses = 0
        self.lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    @property
    def enabled(self) -> bool:
        return bool(self.sinks)

    def enqueue(self, action: str, cidr: str, reason: str = "", on_done: Optional[Callable[[str, bool], None]] = None) -> Tuple[bool, str]:
        if action not in ("add", "remove"):
            raise ValueError("action must be 'add' or 'remove'")
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as e:
            return False, f"Invalid IP/CIDR: {e}"
        if not self.enabled:
            return False, "No upstream sinks configured"
        self.queue.put(_SyncRequest(action, net, reason, self.clock(), on_done))
        return True, str(net)

    def start(self) -> None:
        if self._thread is None and self.enabled:
            self._thread = threading.Thread(target=self._run, name="upstream-sync", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.flush_once(block=True)

    def _collect_batch(self, block: bool) -> List[_SyncRequest]:
        batch: List[_SyncRequest] = []
        try:
            first = self.queue.get(timeout=0.2) if block else self.queue.get_nowait()
        except queue.Empty:
            return batch
        batch.append(first)
        window_end = self.clock() + self.batch_window
        while len(batch) < self.batch_max:
            remaining = window_end - self.clock()
            try:
                batch.append(self.queue.get(timeout=remaining) if (block and remaining > 0) else self.queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def flush_once(self, block: bool = False) -> int:
        """Sends one batch. Returns the number of requests processed."""
        batch = self._collect_batch(block)
        if not batch:
            return 0
        for sink in self.sinks:
            for action in ("add", "remove"):
                reqs = [r for r in batch if r.action == action]
                if reqs:
                    self._deliver(sink, action, reqs)
        return len(batch)

    def _deliver(self, sink: Any, action: str, reqs: List[_SyncRequest]) -> None:
        name = getattr(sink, "name", type(sink).__name__)
        stats = self.stats[name]
        nets: List[IPNetwork] = []
        accepted: List[_SyncRequest] = []
        for r in reqs:
            normalized = sink.normalize(r.net)
            if normalized is None:
                with self.lock:
                    stats.failed_total += 1
                    stats.last_error = f"{r.net} is broader than {name} accepts"
                if r.on_done:
                    r.on_done(name, False)
                continue
            if normalized not in nets:
                nets.append(normalized)
            accepted.append(r)
        if not nets:
            return

        deadline = min(r.enqueued_at for r in accepted) + self.deadline_seconds
        backoff = 0.1
        comment = ", ".join(sorted({r.reason for r in accepted if r.reason}))[:200] or "tessera xdp"
        while True:
            try:
                if action == "add":
                    sink.add(nets, f"tessera-xdp: {comment}")
                else:
                    sink.remove(nets)
                done = self.clock()
                with self.lock:
                    for r in accepted:
                        latency = done - r.enqueued_at
                        stats.synced_total += 1
                        stats.last_sync_latency_seconds = latency
                        stats.max_sync_latency_seconds = max(stats.max_sync_latency_seconds, latency)
                        if latency > self.deadline_seconds:
                            self.deadline_misses += 1
                if any(done - r.enqueued_at > self.deadline_seconds for r in accepted):
                    logging.warning("Upstream %s %s exceeded the %.1fs deadline", name, action, self.deadline_seconds)
                for r in accepted:
                    if r.on_done:
                        r.on_done(name, True)
                return
            except UpstreamSyncError as e:
                now = self.clock()
                if e.retryable and now + backoff < deadline:
                    self.sleep(backoff)
                    backoff = min(backoff * 2, 1.0)
                    continue
                with self.lock:
                    stats.failed_total += len(accepted)
                    stats.last_error = str(e)
                    if now >= deadline or e.retryable:
                        self.deadline_misses += len(accepted)
                logging.error("Upstream %s %s failed: %s", name, action, e)
                for r in accepted:
                    if r.on_done:
                        r.on_done(name, False)
                return

    def status(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "enabled": self.enabled,
                "queue_depth": self.queue.qsize(),
                "deadline_seconds": self.deadline_seconds,
                "deadline_misses": self.deadline_misses,
                "sinks": {name: vars(s).copy() for name, s in self.stats.items()},
            }


def attack_prefix(ip_str: str) -> IPNetwork:
    """Aggregation prefix for detection: /24 for IPv4, /64 for IPv6.

    IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are treated as IPv4.
    """
    ip = ipaddress.ip_address(ip_str)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    prefix = 24 if ip.version == 4 else 64
    return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)


@dataclass
class _PrefixWindow:
    second: int = -1
    count: int = 0
    consecutive: int = 0
    last_trigger: float = float("-inf")


@dataclass
class SustainedAttackDetector:
    """Flags source prefixes whose XDP drop rate stays high.

    A prefix triggers when it records at least ``drops_per_second`` drops in
    each of ``sustain_seconds`` consecutive seconds. It then stays quiet for
    ``cooldown_seconds`` so one attack produces one upstream rule.
    """

    on_sustained: Callable[[IPNetwork, int], None]
    drops_per_second: int = 1000
    sustain_seconds: int = 2
    cooldown_seconds: float = 300.0
    windows: Dict[IPNetwork, _PrefixWindow] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def observe(self, src_ip: str, timestamp: float, count: int = 1) -> Optional[IPNetwork]:
        try:
            prefix = attack_prefix(src_ip)
        except ValueError:
            return None
        second = int(timestamp)
        triggered: Optional[IPNetwork] = None
        with self.lock:
            w = self.windows.setdefault(prefix, _PrefixWindow())
            if second != w.second:
                if w.second >= 0:
                    # Close the previous second; any idle second breaks the run.
                    if second == w.second + 1 and w.count >= self.drops_per_second:
                        w.consecutive += 1
                    else:
                        w.consecutive = 0
                w.second = second
                w.count = 0
            w.count += count
            # The current second counts once it crosses the threshold.
            running = w.consecutive + (1 if w.count >= self.drops_per_second else 0)
            if running >= self.sustain_seconds and timestamp - w.last_trigger >= self.cooldown_seconds:
                w.last_trigger = timestamp
                triggered = prefix
        if triggered is not None:
            self.on_sustained(triggered, w.count)
        return triggered

    def prune(self, now: float, idle_seconds: float = 60.0) -> int:
        with self.lock:
            stale = [p for p, w in self.windows.items() if now - w.second > idle_seconds and now - w.last_trigger > self.cooldown_seconds]
            for p in stale:
                del self.windows[p]
            return len(stale)
