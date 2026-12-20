#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""10 Gbps SYN Flood DDoS Load Test & Mitigation Validation (Issue #44 / #425 / #97).

Simulates network-level SYN floods against userspace mirrors of the eBPF XDP
mitigation engine and asserts that legitimate client traffic experiences < 1% drop rate.

Scenarios:
- ``run_load_test``: IPv4 botnet SYN flood against per-IP token buckets.
- ``run_spoofed_source_flood``: IPv6 spoofed-source flood (a new source per SYN)
  with and without the SYN-cookie challenge fallback.
- ``run_dual_stack_flood``: IPv4 + IPv6 legitimate clients with a sustained
  flood from an IPv6 /64. Drops feed the sustained-attack detector, which
  blocks the /64 in the LPM trie mirror and pushes it to a mocked Cloudflare
  IP List within the 5 s deadline.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(__file__))

from xdp_ddos_loader import (
    ControlPlaneManager,
    SynChallengeSimulator,
    TokenBucketSimulator,
    ip_to_u32,
    u32_to_ip,
)
from upstream_sync import CloudflareIpListSink, SustainedAttackDetector, UpstreamSyncWorker


def run_load_test(
    legitimate_clients_count: int = 500,
    legitimate_requests_per_client: int = 20,
    attacker_ips_count: int = 200,
    attack_packets: int = 100_000,
    bucket_capacity: int = 200,
    refill_rate_per_sec: int = 100,
) -> Dict[str, float]:
    """Simulates 10 Gbps line-rate SYN flood alongside legitimate traffic."""
    simulator = TokenBucketSimulator(capacity=bucket_capacity, refill_rate_per_sec=refill_rate_per_sec)

    # 1. Establish Legitimate Client Pool (e.g. 192.168.1.0/24, 10.0.0.0/16)
    legit_ips = [ip_to_u32(f"10.0.{i // 254}.{(i % 254) + 1}") for i in range(legitimate_clients_count)]

    # 2. Establish Distributed Attacker Pool (Random global IPs simulating botnet / SYN flood)
    attacker_ips = [random.randint(0x0B000001, 0xDF000001) for _ in range(attacker_ips_count)]

    start_sim_time = 1000.0
    current_time = start_sim_time

    legit_passed = 0
    legit_dropped = 0
    attack_passed = 0
    attack_dropped = 0

    print("=" * 70)
    print("🚀 Initiating 10 Gbps SYN Flood Mitigation Load Test")
    print(f"   Bucket Capacity: {bucket_capacity} tokens")
    print(f"   Refill Rate: {refill_rate_per_sec} tokens/sec")
    print(f"   Legitimate Clients: {legitimate_clients_count} (total requests: {legitimate_clients_count * legitimate_requests_per_client})")
    print(f"   Attacker IP Pool: {attacker_ips_count} (total flood packets: {attack_packets})")
    print("=" * 70)

    # Simulate a high-intensity 1-second burst in 10 slices of 100ms
    slices = 10
    flood_per_slice = attack_packets // slices
    legit_per_slice = (legitimate_clients_count * legitimate_requests_per_client) // slices

    wall_start = time.perf_counter()

    for s in range(slices):
        slice_time = current_time + (s * 0.1)

        # A. Process Legitimate User SYN packets (spaced normally across the slice)
        for i in range(legit_per_slice):
            client_ip = legit_ips[i % len(legit_ips)]
            pkt_time = slice_time + ((i / max(1, legit_per_slice)) * 0.1)
            allowed = simulator.allow_packet(client_ip, current_time=pkt_time)
            if allowed:
                legit_passed += 1
            else:
                legit_dropped += 1

        # B. Process Massive Volumetric SYN Flood (10 Gbps microsecond bursts)
        # Flood packets hit in rapid succession within the first few milliseconds
        for i in range(flood_per_slice):
            bot_ip = attacker_ips[i % len(attacker_ips)]
            # Microsecond burst interval
            pkt_time = slice_time + ((i % 1000) * 0.00001)
            allowed = simulator.allow_packet(bot_ip, current_time=pkt_time)
            if allowed:
                attack_passed += 1
            else:
                attack_dropped += 1

    wall_duration = time.perf_counter() - wall_start

    total_legit = legit_passed + legit_dropped
    legit_drop_pct = (legit_dropped / total_legit * 100.0) if total_legit > 0 else 0.0

    total_attack = attack_passed + attack_dropped
    attack_drop_pct = (attack_dropped / total_attack * 100.0) if total_attack > 0 else 0.0

    print(f"\n📊 Load Test Results (Completed in {wall_duration:.2f}s):")
    print(f"   Legitimate Traffic: {total_legit} packets")
    print(f"     ✅ Passed:  {legit_passed} ({(100.0 - legit_drop_pct):.2f}%)")
    print(f"     ❌ Dropped: {legit_dropped} ({legit_drop_pct:.2f}%)")
    print(f"   SYN Flood Attack Traffic: {total_attack} packets")
    print(f"     ✅ Allowed (Initial burst): {attack_passed} ({(100.0 - attack_drop_pct):.2f}%)")
    print(f"     🛡️ Dropped (Rate-limited): {attack_dropped} ({attack_drop_pct:.2f}%)")

    # Assert SLA Requirement: < 1% legitimate traffic dropped
    assert legit_drop_pct < 1.0, f"FAILED: Legitimate drop rate {legit_drop_pct:.2f}% exceeds 1.0% SLA threshold!"
    print(f"\n✨ SLA VERIFIED: Legitimate packet drop rate {legit_drop_pct:.3f}% is well below the 1.0% limit.")

    return {
        "legit_drop_pct": legit_drop_pct,
        "attack_drop_pct": attack_drop_pct,
        "total_packets": total_legit + total_attack,
        "duration_sec": wall_duration,
    }


def _random_ipv6_in(net: ipaddress.IPv6Network, rng: random.Random) -> str:
    host_bits = 128 - net.prefixlen
    return str(net.network_address + rng.getrandbits(host_bits))


def run_spoofed_source_flood(
    challenge_enabled: bool = True,
    legitimate_clients: int = 200,
    spoofed_packets: int = 60_000,
    lru_capacity: int = 20_000,
    saturation_threshold: int = 5_000,
    seed: int = 97,
    verbose: bool = True,
) -> Dict[str, Any]:
    """IPv6 spoofed-source SYN flood: every flood SYN uses a fresh random source.

    Per-IP buckets cannot rate-limit this (each source sends one SYN), but each
    new source costs an LRU slot. Without the challenge fallback the flood
    evicts existing buckets, including that of a heavy hitter currently being
    rate-limited, which then escapes its limit. With the fallback, unseen
    sources are passed to kernel SYN cookies without allocating state.
    """
    rng = random.Random(seed)
    sim = SynChallengeSimulator(
        capacity=20,
        refill_rate_per_sec=1,
        lru_capacity=lru_capacity,
        saturation_threshold=saturation_threshold,
        challenge_enabled=challenge_enabled,
    )
    legit_net = ipaddress.IPv6Network("2001:db8:100::/48")
    spoof_net = ipaddress.IPv6Network("2001:db8:dead::/48")
    legit = [_random_ipv6_in(legit_net, rng) for _ in range(legitimate_clients)]
    heavy_hitter = "2001:db8:bad:1::66"

    t = 2000.0
    # Warm-up: legit clients connect once; heavy hitter exhausts its bucket.
    for ip in legit:
        sim.handle_syn(ip, t)
    for _ in range(25):
        sim.handle_syn(heavy_hitter, t)
    assert sim.handle_syn(heavy_hitter, t) == "drop"

    counts = {"pass": 0, "drop": 0, "challenge": 0}
    legit_results = {"pass": 0, "drop": 0, "challenge": 0}
    allocations_before = len(sim.buckets) + sim.evictions
    # 1 second flood, legit traffic interleaved every 300 flood packets.
    for i in range(spoofed_packets):
        now = t + 0.5 + i / spoofed_packets
        counts[sim.handle_syn(_random_ipv6_in(spoof_net, rng), now)] += 1
        if i % 300 == 0:
            ip = legit[(i // 300) % len(legit)]
            legit_results[sim.handle_syn(ip, now)] += 1
    # Heavy hitter returns right after the flood: a retained bucket has refilled
    # only ~1.5 tokens; an evicted one restarts with a full bucket.
    heavy_retained = heavy_hitter in sim.buckets
    heavy_passes = sum(1 for _ in range(5) if sim.handle_syn(heavy_hitter, t + 1.5) == "pass")
    state_allocated = len(sim.buckets) + sim.evictions - allocations_before

    legit_total = sum(legit_results.values())
    result = {
        "challenge_enabled": challenge_enabled,
        "flood_passed_stateful": counts["pass"],
        "flood_challenged": counts["challenge"],
        "flood_challenged_pct": counts["challenge"] / spoofed_packets * 100.0,
        "state_allocated_during_flood": state_allocated,
        "evictions": sim.evictions,
        "challenge_activations": sim.activations,
        "legit_drop_pct": legit_results["drop"] / legit_total * 100.0 if legit_total else 0.0,
        "heavy_hitter_bucket_retained": heavy_retained,
        "heavy_hitter_passes_of_5": heavy_passes,
    }
    if verbose:
        mode = "ON" if challenge_enabled else "OFF"
        print("=" * 70)
        print(f"🌊 IPv6 spoofed-source SYN flood (challenge fallback {mode})")
        print(f"   Flood SYNs: {spoofed_packets}  LRU capacity: {lru_capacity}  threshold: {saturation_threshold}/s")
        print(f"   Challenged (kernel SYN cookies, no state): {counts['challenge']} ({result['flood_challenged_pct']:.1f}%)")
        print(f"   Per-IP state allocated during flood: {state_allocated}  LRU evictions: {sim.evictions}")
        print(f"   Legit drop rate: {result['legit_drop_pct']:.3f}%")
        print(f"   Rate-limited heavy hitter: bucket retained={heavy_retained}, {heavy_passes}/5 SYNs passed after flood")
    return result


class MockCloudflareApi:
    """In-memory stand-in for the Cloudflare Lists API (optional 429s and latency)."""

    def __init__(self, fail_first: int = 0, latency: float = 0.0, clock: Optional[List[float]] = None):
        self.items: Dict[str, Dict[str, str]] = {}
        self.requests: List[Tuple[str, str, Any]] = []
        self.fail_first = fail_first
        self.latency = latency
        self.clock = clock

    def __call__(self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes], timeout: float):
        payload = json.loads(body) if body else None
        self.requests.append((method, url, payload))
        if self.clock is not None:
            self.clock[0] += self.latency
        assert headers.get("Authorization", "").startswith("Bearer "), "missing bearer token"
        if self.fail_first > 0:
            self.fail_first -= 1
            return 429, {"success": False, "errors": [{"message": "rate limited"}]}
        if method == "POST":
            for item in payload:
                item_id = f"id-{len(self.items) + 1}"
                self.items[item_id] = {"id": item_id, "ip": item["ip"], "comment": item.get("comment", "")}
            return 200, {"success": True, "result": {"operation_id": "op-1"}}
        if method == "GET":
            search = url.split("search=", 1)[1] if "search=" in url else ""
            search = search.replace("%3A", ":").replace("%2F", "/")
            return 200, {"success": True, "result": [i for i in self.items.values() if i["ip"] == search]}
        if method == "DELETE":
            for item in payload["items"]:
                self.items.pop(item["id"], None)
            return 200, {"success": True, "result": {"operation_id": "op-2"}}
        return 405, {"success": False}


def run_dual_stack_flood(
    legitimate_v4: int = 200,
    legitimate_v6: int = 200,
    attack_seconds: int = 4,
    attack_sources: int = 32,
    attack_pps_per_source: int = 400,
    api_fail_first: int = 1,
    api_latency: float = 0.3,
    verbose: bool = True,
) -> Dict[str, Any]:
    """Dual-stack flood with detector -> LPM block -> mocked Cloudflare upstream sync."""
    rng = random.Random(425)
    clock = [5000.0]
    api = MockCloudflareApi(fail_first=api_fail_first, latency=api_latency, clock=clock)
    sink = CloudflareIpListSink("acct-test", "list-test", "test-token", transport=api)
    worker = UpstreamSyncWorker([sink], clock=lambda: clock[0], sleep=lambda d: clock.__setitem__(0, clock[0] + d))
    manager = ControlPlaneManager(upstream=worker)
    detected: List[Tuple[str, float]] = []

    def on_sustained(prefix, drops):
        detected.append((str(prefix), clock[0]))
        manager.on_sustained_attack(prefix, drops)

    detector = SustainedAttackDetector(on_sustained=on_sustained, drops_per_second=1000, sustain_seconds=2)
    buckets = TokenBucketSimulator(capacity=50, refill_rate_per_sec=20)

    legit_v4 = [f"10.1.{i // 250}.{(i % 250) + 1}" for i in range(legitimate_v4)]
    legit_v6 = [_random_ipv6_in(ipaddress.IPv6Network("2001:db8:1::/48"), rng) for _ in range(legitimate_v6)]
    attack_net = ipaddress.IPv6Network("2001:db8:bad:7::/64")
    attackers = [_random_ipv6_in(attack_net, rng) for _ in range(attack_sources)]

    def key(ip: str) -> int:
        return hash(ip) & 0xFFFFFFFFFFFF

    legit_pass = legit_drop = 0
    attack_counts = {"lpm_drop": 0, "rate_drop": 0, "pass": 0}
    first_lpm_drop_at: Optional[float] = None
    for sec in range(attack_seconds):
        base = clock[0]
        packets = attack_sources * attack_pps_per_source
        for i in range(packets):
            now = base + i / packets
            src = attackers[i % attack_sources]
            if manager.is_blocked(src):
                attack_counts["lpm_drop"] += 1
                if first_lpm_drop_at is None:
                    first_lpm_drop_at = now
                continue
            if buckets.allow_packet(key(src), current_time=now):
                attack_counts["pass"] += 1
            else:
                attack_counts["rate_drop"] += 1
                detector.observe(src, now)
            if i % 40 == 0:
                for pool in (legit_v4, legit_v6):
                    ip = pool[(i // 40) % len(pool)]
                    if manager.is_blocked(ip) or not buckets.allow_packet(key(ip), current_time=now):
                        legit_drop += 1
                    else:
                        legit_pass += 1
        clock[0] = base + 1.0
        worker.flush_once()

    status = worker.status()["sinks"]["cloudflare"]
    pushed = [i["ip"] for i in api.items.values()]
    legit_total = legit_pass + legit_drop
    total_attack = sum(attack_counts.values())
    result = {
        "detected_prefixes": [p for p, _ in detected],
        "upstream_items": pushed,
        "upstream_latency_seconds": status["max_sync_latency_seconds"],
        "upstream_retries": api_fail_first,
        "deadline_misses": worker.deadline_misses,
        "legit_drop_pct": legit_drop / legit_total * 100.0 if legit_total else 0.0,
        "attack_drop_pct": (attack_counts["lpm_drop"] + attack_counts["rate_drop"]) / total_attack * 100.0,
        "attack_lpm_drops": attack_counts["lpm_drop"],
        "ipv6_cidr_blocks_attacker": manager.is_blocked(_random_ipv6_in(attack_net, rng)),
        "ipv6_neighbour_unaffected": not manager.is_blocked("2001:db8:bad:8::1"),
    }
    if verbose:
        print("=" * 70)
        print("🌐 Dual-stack flood with upstream sync (mock Cloudflare IP List)")
        print(f"   Detected: {result['detected_prefixes']}  pushed upstream: {pushed}")
        print(f"   Upstream latency: {result['upstream_latency_seconds']:.2f}s (deadline 5s, {api_fail_first} retried 429)")
        print(f"   Attack drop: {result['attack_drop_pct']:.1f}% ({attack_counts['lpm_drop']} by IPv6 LPM)")
        print(f"   Legit drop rate: {result['legit_drop_pct']:.3f}%")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="10 Gbps SYN Flood Load Test")
    parser.add_argument("--capacity", type=int, default=200, help="Token bucket capacity")
    parser.add_argument("--rate", type=int, default=100, help="Refill rate per sec")
    parser.add_argument("--scenario", choices=["ipv4", "spoofed-v6", "dual-stack", "all"], default="all")
    args = parser.parse_args()
    if args.scenario in ("ipv4", "all"):
        run_load_test(bucket_capacity=args.capacity, refill_rate_per_sec=args.rate)
    if args.scenario in ("spoofed-v6", "all"):
        run_spoofed_source_flood(challenge_enabled=False)
        run_spoofed_source_flood(challenge_enabled=True)
    if args.scenario in ("dual-stack", "all"):
        run_dual_stack_flood()
