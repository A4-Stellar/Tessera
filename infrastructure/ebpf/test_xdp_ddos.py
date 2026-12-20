#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Unit and integration test suite for eBPF XDP DDoS mitigation and GeoIP blocking (Issue #44 / #425 / #97).

Can run on any machine without root or BCC kernel dependencies.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from xdp_ddos_loader import (
    ControlPlaneManager,
    DdosMetricsCollector,
    GeoIpResolver,
    TokenBucketSimulator,
    ip_to_u32,
    u32_to_ip,
)
from load_test_syn_flood import (
    MockCloudflareApi,
    run_dual_stack_flood,
    run_load_test,
    run_spoofed_source_flood,
)
from upstream_sync import (
    CloudflareIpListSink,
    ExaBgpFlowSpecSink,
    SustainedAttackDetector,
    UpstreamSyncError,
    UpstreamSyncWorker,
    attack_prefix,
)
from xdp_ddos_loader import (
    DROP_EVENT_FORMAT,
    DualStackLpmBlocklist,
    GrpcDdosControlServicer,
    SynChallengeSimulator,
    SynCookieChallengeController,
    decode_drop_event,
    lpm_key_bytes,
)

HERE = os.path.dirname(os.path.abspath(__file__))


class TokenBucketTests(unittest.TestCase):
    def test_ip_conversion(self):
        ip = "192.168.1.100"
        u32 = ip_to_u32(ip)
        self.assertEqual(u32_to_ip(u32), ip)

    def test_initial_burst_allowed(self):
        sim = TokenBucketSimulator(capacity=10, refill_rate_per_sec=10)
        ip = ip_to_u32("1.2.3.4")

        # Allow up to capacity
        for _ in range(10):
            self.assertTrue(sim.allow_packet(ip, current_time=100.0))

        # 11th packet in same millisecond must be dropped
        self.assertFalse(sim.allow_packet(ip, current_time=100.0))

    def test_token_refill_over_time(self):
        sim = TokenBucketSimulator(capacity=5, refill_rate_per_sec=10)
        ip = ip_to_u32("5.6.7.8")

        # Exhaust tokens at t = 10.0
        for _ in range(5):
            self.assertTrue(sim.allow_packet(ip, current_time=10.0))
        self.assertFalse(sim.allow_packet(ip, current_time=10.0))

        # After 0.5s, 5 tokens should have refilled (10 tokens/s * 0.5s = 5)
        self.assertTrue(sim.allow_packet(ip, current_time=10.5))
        self.assertTrue(sim.allow_packet(ip, current_time=10.5))


class GeoIpTests(unittest.TestCase):
    def test_embargoed_country_blocking(self):
        resolver = GeoIpResolver(embargoed_countries={"KP", "IR", "CU"})
        resolver.add_embargoed_network("175.45.176.0/22")  # North Korea allocated block
        resolver.add_embargoed_network("5.200.0.0/16")     # Iran block

        self.assertTrue(resolver.is_embargoed("175.45.176.1"))
        self.assertTrue(resolver.is_embargoed("5.200.12.34"))
        self.assertFalse(resolver.is_embargoed("8.8.8.8"))      # Legitimate US/Google DNS
        self.assertFalse(resolver.is_embargoed("1.1.1.1"))      # Cloudflare

    def test_csv_loading(self):
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".csv") as tmp:
            tmp.write("# network,country_iso_code\n")
            tmp.write("190.0.0.0/16,CU\n")
            tmp.write("8.8.8.0/24,US\n")
            tmp.flush()
            tmp_path = tmp.name

        try:
            resolver = GeoIpResolver(embargoed_countries={"CU"})
            loaded = resolver.load_from_csv(tmp_path)
            self.assertEqual(loaded, 1)
            self.assertTrue(resolver.is_embargoed("190.0.5.1"))
            self.assertFalse(resolver.is_embargoed("8.8.8.8"))
        finally:
            os.remove(tmp_path)


class ControlPlaneTests(unittest.TestCase):
    def test_dynamic_block_and_unblock(self):
        metrics = DdosMetricsCollector()
        manager = ControlPlaneManager(metrics=metrics)

        # Block single IP
        ok, msg = manager.block_ip("203.0.113.5", reason="malicious_syn_flood")
        self.assertTrue(ok)
        self.assertTrue(manager.is_blocked("203.0.113.5"))
        self.assertFalse(manager.is_blocked("203.0.113.6"))
        self.assertEqual(len(manager.list_blocked()), 1)

        # Block CIDR range
        ok, _ = manager.block_ip("198.51.100.0/24", reason="compromised_asn")
        self.assertTrue(ok)
        self.assertTrue(manager.is_blocked("198.51.100.42"))
        self.assertEqual(len(manager.list_blocked()), 2)

        # Unblock IP
        ok, _ = manager.unblock_ip("203.0.113.5")
        self.assertTrue(ok)
        self.assertFalse(manager.is_blocked("203.0.113.5"))
        self.assertEqual(len(manager.list_blocked()), 1)

    def test_ttl_expiry(self):
        manager = ControlPlaneManager()
        # Block with 1 second TTL
        manager.block_ip("10.99.99.1", reason="temp_ban", ttl_sec=1)
        self.assertTrue(manager.is_blocked("10.99.99.1"))

        # Advance time artificially
        manager.blocked_ips["10.99.99.1/32"]["expires_at"] = time.time() - 1.0
        self.assertFalse(manager.is_blocked("10.99.99.1"))
        self.assertEqual(len(manager.list_blocked()), 0)


class GrpcControlPlaneTests(unittest.TestCase):
    """Tests for the gRPC servicer logic (without a live gRPC server)."""

    def test_grpc_servicer_block_and_list(self):
        metrics = DdosMetricsCollector()
        manager = ControlPlaneManager(metrics=metrics)

        from xdp_ddos_loader import GrpcDdosControlServicer
        servicer = GrpcDdosControlServicer(manager)

        # Build a mock request object for BlockIp
        class MockBlockReq:
            ip_or_cidr = "198.51.100.0/24"
            reason = "grpc_test"
            ttl_seconds = 0

        class MockListReq:
            limit = 0
            offset = 0

        class MockStatsReq:
            pass

        # Block via servicer
        resp = servicer.BlockIp(MockBlockReq(), None)
        self.assertTrue(manager.is_blocked("198.51.100.1"))
        self.assertEqual(len(manager.list_blocked()), 1)

        # List via servicer
        list_resp = servicer.ListBlocked(MockListReq(), None)
        self.assertGreaterEqual(len(manager.list_blocked()), 1)

        # Stats via servicer
        stats_resp = servicer.GetStats(MockStatsReq(), None)

    def test_grpc_servicer_unblock(self):
        metrics = DdosMetricsCollector()
        manager = ControlPlaneManager(metrics=metrics)

        from xdp_ddos_loader import GrpcDdosControlServicer
        servicer = GrpcDdosControlServicer(manager)

        class MockBlockReq:
            ip_or_cidr = "10.0.0.1"
            reason = "test"
            ttl_seconds = 0

        class MockUnblockReq:
            ip_or_cidr = "10.0.0.1"

        servicer.BlockIp(MockBlockReq(), None)
        self.assertTrue(manager.is_blocked("10.0.0.1"))

        servicer.UnblockIp(MockUnblockReq(), None)
        self.assertFalse(manager.is_blocked("10.0.0.1"))


class SynFloodLoadTestVerification(unittest.TestCase):
    def test_10gbps_syn_flood_sla(self):
        res = run_load_test(
            legitimate_clients_count=100,
            legitimate_requests_per_client=10,
            attacker_ips_count=50,
            attack_packets=50000,
            bucket_capacity=200,
            refill_rate_per_sec=100,
        )
        self.assertLess(res["legit_drop_pct"], 1.0)
        self.assertGreater(res["attack_drop_pct"], 50.0)


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class FakeLpmTable:
    """Minimal stand-in for a BCC LPM trie table (keys are raw struct bytes)."""

    class Key:
        def __init__(self, raw: bytes):
            self.raw = raw

        @classmethod
        def from_buffer_copy(cls, raw: bytes):
            return cls(bytes(raw))

    class Leaf:
        def __init__(self, value: int):
            self.value = value

    def __init__(self):
        self.entries = {}

    def __setitem__(self, key, leaf):
        self.entries[key.raw] = leaf.value

    def __delitem__(self, key):
        del self.entries[key.raw]


class FakeBpf:
    def __init__(self):
        self.tables = {"blocklist_v4_lpm": FakeLpmTable(), "blocklist_v6_lpm": FakeLpmTable()}

    def get_table(self, name):
        return self.tables[name]


class DualStackLpmTests(unittest.TestCase):
    def test_ipv6_cidr_longest_prefix_match(self):
        lpm = DualStackLpmBlocklist()
        lpm.insert(ipaddress.ip_network("2001:db8::/32"), "wide")
        lpm.insert(ipaddress.ip_network("2001:db8:bad::/48"), "narrow")
        self.assertEqual(lpm.lookup("2001:db8:bad::1")[1], "narrow")
        self.assertEqual(lpm.lookup("2001:db8:1234::1")[1], "wide")
        self.assertIsNone(lpm.lookup("2001:db9::1"))
        self.assertIsNone(lpm.lookup("not-an-ip"))

    def test_families_do_not_cross_match(self):
        lpm = DualStackLpmBlocklist()
        lpm.insert(ipaddress.ip_network("0.0.0.0/0"))
        self.assertIsNotNone(lpm.lookup("203.0.113.9"))
        self.assertIsNone(lpm.lookup("2001:db8::1"))
        # IPv4-mapped IPv6 addresses are matched as IPv4
        self.assertIsNotNone(lpm.lookup("::ffff:203.0.113.9"))

    def test_control_plane_blocks_ipv6_cidrs(self):
        manager = ControlPlaneManager()
        ok, msg = manager.block_ip("2001:db8:bad::/48", reason="v6_flood")
        self.assertTrue(ok, msg)
        self.assertTrue(manager.is_blocked("2001:db8:bad:ffff::1"))
        self.assertFalse(manager.is_blocked("2001:db8:bae::1"))
        manager.block_ip("198.51.100.0/24")
        entries = {e["ip_or_cidr"]: e for e in manager.list_blocked()}
        self.assertEqual(entries["2001:db8:bad::/48"]["ip_version"], 6)
        self.assertEqual(entries["198.51.100.0/24"]["ip_version"], 4)
        self.assertEqual(manager.metrics.blocked_ipv4_prefixes, 1)
        self.assertEqual(manager.metrics.blocked_ipv6_prefixes, 1)
        ok, _ = manager.unblock_ip("2001:db8:bad::/48")
        self.assertTrue(ok)
        self.assertFalse(manager.is_blocked("2001:db8:bad::1"))
        self.assertFalse(manager.block_ip("2001:db8::/129")[0])

    def test_lpm_key_layout(self):
        v4 = lpm_key_bytes(ipaddress.ip_network("198.51.100.0/24"))
        self.assertEqual(struct.unpack("=I", v4[:4])[0], 24)
        self.assertEqual(v4[4:], socket.inet_aton("198.51.100.0"))
        v6 = lpm_key_bytes(ipaddress.ip_network("2001:db8::/48"))
        self.assertEqual(len(v6), 20)
        self.assertEqual(struct.unpack("=I", v6[:4])[0], 48)
        self.assertEqual(v6[4:], ipaddress.IPv6Address("2001:db8::").packed)

    def test_bpf_sync_uses_one_trie_entry_per_cidr(self):
        bpf = FakeBpf()
        manager = ControlPlaneManager(bpf_instance=bpf)
        manager.block_ip("10.20.0.0/16")
        manager.block_ip("2001:db8:bad::/48")
        self.assertEqual(len(bpf.tables["blocklist_v4_lpm"].entries), 1)  # not 65,534 host entries
        self.assertEqual(len(bpf.tables["blocklist_v6_lpm"].entries), 1)
        manager.unblock_ip("2001:db8:bad::/48")
        self.assertEqual(len(bpf.tables["blocklist_v6_lpm"].entries), 0)

    def test_ttl_expiry_removes_kernel_entry(self):
        bpf = FakeBpf()
        manager = ControlPlaneManager(bpf_instance=bpf)
        manager.block_ip("2001:db8:1::/64", ttl_sec=60)
        manager.blocked_ips["2001:db8:1::/64"]["expires_at"] = time.time() - 1
        self.assertFalse(manager.is_blocked("2001:db8:1::5"))
        self.assertEqual(len(bpf.tables["blocklist_v6_lpm"].entries), 0)


class DropEventDecodeTests(unittest.TestCase):
    def test_decodes_ipv4_and_ipv6_events(self):
        v4_raw = struct.unpack("=I", socket.inet_aton("203.0.113.7"))[0]
        mapped = b"\x00" * 10 + b"\xff\xff" + socket.inet_aton("203.0.113.7")
        ev4 = decode_drop_event(struct.pack(DROP_EVENT_FORMAT, 1, v4_raw, 1, 443, 4, mapped) + b"\x00" * 4)
        self.assertEqual((ev4["src"], ev4["family"], ev4["reason"], ev4["dst_port"]), ("203.0.113.7", 4, "syn_flood", 443))

        v6 = ipaddress.IPv6Address("2001:db8:bad::42")
        ev6 = decode_drop_event(struct.pack(DROP_EVENT_FORMAT, 2, 0, 3, 0, 6, v6.packed))
        self.assertEqual((ev6["src"], ev6["family"], ev6["reason"]), ("2001:db8:bad::42", 6, "dynamic_block"))


class XdpProgramSourceTests(unittest.TestCase):
    """Static checks on xdp_ddos_mitigator.c (it cannot be loaded without root/BCC)."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "xdp_ddos_mitigator.c"), encoding="utf-8") as f:
            cls.src = f.read()

    def test_dual_stack_lpm_tries_declared(self):
        self.assertRegex(self.src, r"BPF_LPM_TRIE\(blocklist_v4_lpm, struct lpm_v4_key, __u32,")
        self.assertRegex(self.src, r"BPF_LPM_TRIE\(blocklist_v6_lpm, struct lpm_v6_key, __u32,")
        self.assertIn("ETH_P_IPV6", self.src)
        self.assertIn("syn_rate_limit_v6", self.src)
        self.assertNotIn("dynamic_blocklist", self.src)

    def test_syn_cookie_challenge_fallback_present(self):
        self.assertIn("NEW_SOURCE_SATURATION_THRESHOLD", self.src)
        self.assertIn("STAT_SYN_CHALLENGED", self.src)
        self.assertIn("BPF_ARRAY(challenge_state", self.src)

    def test_ipv6_extension_header_walk_is_bounded(self):
        self.assertRegex(self.src, r"#pragma unroll\s+for \(int i = 0; i < MAX_IPV6_EXT_HEADERS; i\+\+\)")

    def test_drop_event_layout_matches_decoder(self):
        body = re.search(r"struct drop_event_t \{(.*?)\};", self.src, re.S).group(1)
        fields = [l.strip() for l in body.splitlines() if l.strip() and not l.strip().startswith("//")]
        self.assertEqual(fields, [
            "__u64 timestamp_ns;", "__u32 src_ip;", "__u16 drop_reason;", "__u16 dst_port;",
            "__u8 family;", "__u8 pad[3];", "__u8 src_ip6[16];",
        ])
        self.assertEqual(DROP_EVENT_FORMAT, "=QIHHB3x16s")


class SynChallengeTests(unittest.TestCase):
    def test_challenge_mode_engages_on_new_source_saturation(self):
        sim = SynChallengeSimulator(saturation_threshold=100, lru_capacity=10_000)
        results = [sim.handle_syn(f"2001:db8::{i:x}", 10.0 + i / 1000) for i in range(300)]
        self.assertEqual(results[:100], ["pass"] * 100)
        self.assertTrue(all(r == "challenge" for r in results[101:]))
        self.assertEqual(len(sim.buckets), 100)  # no state allocated for challenged sources

    def test_known_sources_keep_buckets_during_challenge(self):
        sim = SynChallengeSimulator(capacity=3, refill_rate_per_sec=1, saturation_threshold=10)
        sim.handle_syn("2001:db8::aa", 1.0)
        for i in range(20):
            sim.handle_syn(f"2001:db8:1::{i:x}", 1.1)
        self.assertTrue(sim.challenge_active)
        self.assertEqual(sim.handle_syn("2001:db8::aa", 1.2), "pass")
        self.assertEqual(sim.handle_syn("2001:db8::aa", 1.2), "pass")
        self.assertEqual(sim.handle_syn("2001:db8::aa", 1.2), "drop")

    def test_challenge_mode_turns_off_after_a_quiet_window(self):
        sim = SynChallengeSimulator(saturation_threshold=5)
        for i in range(10):
            sim.handle_syn(f"10.0.0.{i}", 1.0)
        self.assertTrue(sim.challenge_active)
        sim.handle_syn("10.9.9.9", 2.5)  # previous window exceeded the threshold
        self.assertTrue(sim.challenge_active)
        self.assertEqual(sim.handle_syn("10.9.9.8", 4.0), "pass")  # quiet window
        self.assertFalse(sim.challenge_active)

    def test_syncookie_controller_forces_and_restores_sysctl(self):
        clock = FakeClock()
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("1\n")
            path = f.name
        try:
            ctl = SynCookieChallengeController(sysctl_path=path, release_after=30, clock=clock)
            ctl.update(True)
            self.assertEqual(open(path).read().strip(), "2")
            ctl.update(False)
            clock.now += 10
            ctl.update(False)
            self.assertEqual(open(path).read().strip(), "2")  # not yet released
            clock.now += 25
            ctl.update(False)
            self.assertEqual(open(path).read().strip(), "1")
            self.assertFalse(ctl.engaged)
        finally:
            os.remove(path)


class CloudflareSinkTests(unittest.TestCase):
    def setUp(self):
        self.api = MockCloudflareApi()
        self.sink = CloudflareIpListSink("acct-1", "list-1", "secret-token", transport=self.api)

    def test_add_posts_items_with_bearer_token(self):
        self.sink.add([ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("2001:db8:bad::/48")], "flood")
        method, url, payload = self.api.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://api.cloudflare.com/client/v4/accounts/acct-1/rules/lists/list-1/items")
        self.assertEqual([i["ip"] for i in payload], ["198.51.100.0/24", "2001:db8:bad::/48"])

    def test_prefix_normalisation(self):
        n = CloudflareIpListSink.normalize
        self.assertEqual(str(n(ipaddress.ip_network("2001:db8:bad:7::1/128"))), "2001:db8:bad:7::/64")
        self.assertEqual(str(n(ipaddress.ip_network("2001:db8::/32"))), "2001:db8::/32")
        self.assertIsNone(n(ipaddress.ip_network("2000::/3")))
        self.assertIsNone(n(ipaddress.ip_network("10.0.0.0/7")))
        self.assertEqual(str(n(ipaddress.ip_network("203.0.113.5/32"))), "203.0.113.5/32")

    def test_remove_looks_up_item_ids_then_deletes(self):
        self.sink.add([ipaddress.ip_network("198.51.100.0/24")], "x")
        self.sink.remove([ipaddress.ip_network("198.51.100.0/24")])
        self.assertEqual([r[0] for r in self.api.requests], ["POST", "GET", "DELETE"])
        self.assertEqual(self.api.items, {})

    def test_errors_are_classified(self):
        sink = CloudflareIpListSink("a", "l", "t", transport=lambda *a: (403, {"success": False, "errors": ["auth"]}))
        with self.assertRaises(UpstreamSyncError) as ctx:
            sink.add([ipaddress.ip_network("198.51.100.0/24")], "x")
        self.assertFalse(ctx.exception.retryable)
        sink = CloudflareIpListSink("a", "l", "t", transport=lambda *a: (503, None))
        with self.assertRaises(UpstreamSyncError) as ctx:
            sink.add([ipaddress.ip_network("198.51.100.0/24")], "x")
        self.assertTrue(ctx.exception.retryable)

    def test_requires_credentials(self):
        with self.assertRaises(ValueError):
            CloudflareIpListSink("", "list", "token")


class UpstreamSyncWorkerTests(unittest.TestCase):
    def _worker(self, api, clock, **kw):
        sink = CloudflareIpListSink("acct", "list", "token", transport=api)
        return UpstreamSyncWorker([sink], clock=clock, sleep=clock.sleep, **kw)

    def test_rule_synced_within_5s_despite_rate_limit_retry(self):
        clock = FakeClock()
        api = MockCloudflareApi(fail_first=2, latency=0.4, clock=None)
        worker = self._worker(api, clock)
        done = []
        worker.enqueue("add", "2001:db8:bad:7::99/128", "sustained", lambda sink, ok: done.append(ok))
        worker.flush_once()
        st = worker.status()
        self.assertEqual(done, [True])
        self.assertEqual([i["ip"] for i in api.items.values()], ["2001:db8:bad:7::/64"])
        self.assertLess(st["sinks"]["cloudflare"]["max_sync_latency_seconds"], 5.0)
        self.assertEqual(st["deadline_misses"], 0)

    def test_deadline_miss_is_reported(self):
        clock = FakeClock()
        api = MockCloudflareApi(fail_first=100)
        worker = self._worker(api, clock)
        done = []
        worker.enqueue("add", "198.51.100.0/24", "x", lambda sink, ok: done.append(ok))
        worker.flush_once()
        self.assertEqual(done, [False])
        self.assertEqual(worker.deadline_misses, 1)
        self.assertLessEqual(clock.now - 1000.0, 5.0)  # gave up at the deadline, not after

    def test_too_broad_prefix_is_rejected_not_sent(self):
        clock = FakeClock()
        api = MockCloudflareApi()
        worker = self._worker(api, clock)
        worker.enqueue("add", "10.0.0.0/7")
        worker.flush_once()
        self.assertEqual(api.requests, [])
        self.assertEqual(worker.status()["sinks"]["cloudflare"]["failed_total"], 1)

    def test_batches_requests(self):
        clock = FakeClock()
        api = MockCloudflareApi()
        worker = self._worker(api, clock)
        for i in range(5):
            worker.enqueue("add", f"203.0.113.{i}/32")
        self.assertEqual(worker.flush_once(), 5)
        self.assertEqual(len(api.requests), 1)
        self.assertEqual(len(api.requests[0][2]), 5)

    def test_flowspec_rendering(self):
        lines = []
        sink = ExaBgpFlowSpecSink(lines.append)
        sink.add([ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("2001:db8:bad::/48")], "x")
        sink.remove([ipaddress.ip_network("198.51.100.0/24")])
        self.assertEqual(lines[0].strip(), "announce flow route { match { source 198.51.100.0/24; protocol tcp; tcp-flags [ syn ]; } then { discard; } }")
        self.assertEqual(lines[1].strip(), "announce flow route { match { source 2001:db8:bad::/48/0; next-header tcp; tcp-flags [ syn ]; } then { discard; } }")
        self.assertTrue(lines[2].startswith("withdraw flow route"))


class SustainedAttackDetectorTests(unittest.TestCase):
    def test_triggers_after_sustained_seconds_once_per_cooldown(self):
        hits = []
        det = SustainedAttackDetector(on_sustained=lambda p, n: hits.append(str(p)), drops_per_second=10, sustain_seconds=2, cooldown_seconds=60)
        for sec in range(3):
            for i in range(12):
                det.observe(f"2001:db8:bad:7::{i:x}", 100 + sec + i / 100)
        self.assertEqual(hits, ["2001:db8:bad:7::/64"])

    def test_gap_resets_the_run(self):
        hits = []
        det = SustainedAttackDetector(on_sustained=lambda p, n: hits.append(p), drops_per_second=5, sustain_seconds=2)
        for _ in range(6):
            det.observe("198.51.100.1", 100.1)
        for _ in range(6):
            det.observe("198.51.100.2", 102.1)  # second 101 idle
        self.assertEqual(hits, [])
        for _ in range(6):
            det.observe("198.51.100.3", 103.1)
        self.assertEqual([str(h) for h in hits], ["198.51.100.0/24"])

    def test_attack_prefix_aggregation(self):
        self.assertEqual(str(attack_prefix("203.0.113.77")), "203.0.113.0/24")
        self.assertEqual(str(attack_prefix("2001:db8:1:2:3:4:5:6")), "2001:db8:1:2::/64")
        self.assertEqual(str(attack_prefix("::ffff:203.0.113.77")), "203.0.113.0/24")


class UpstreamControlPlaneTests(unittest.TestCase):
    def _manager(self, api=None):
        clock = FakeClock()
        api = api or MockCloudflareApi()
        sink = CloudflareIpListSink("acct", "list", "token", transport=api)
        worker = UpstreamSyncWorker([sink], clock=clock, sleep=clock.sleep)
        return ControlPlaneManager(upstream=worker), worker, api

    def test_block_with_push_upstream_then_unblock_removes_upstream(self):
        manager, worker, api = self._manager()
        ok, msg = manager.block_ip("2001:db8:bad::/48", reason="v6", push_upstream=True)
        self.assertTrue(ok)
        self.assertEqual(manager.list_blocked()[0]["upstream_state"], "queued")
        worker.flush_once()
        self.assertEqual(manager.list_blocked()[0]["upstream_state"], "synced")
        self.assertEqual([i["ip"] for i in api.items.values()], ["2001:db8:bad::/48"])
        manager.unblock_ip("2001:db8:bad::/48")
        worker.flush_once()
        self.assertEqual(api.items, {})

    def test_failed_upstream_state_is_visible(self):
        manager, worker, _ = self._manager(MockCloudflareApi(fail_first=100))
        manager.block_ip("198.51.100.0/24", push_upstream=True)
        worker.flush_once()
        self.assertEqual(manager.list_blocked()[0]["upstream_state"], "failed")

    def test_sustained_attack_blocks_locally_and_pushes(self):
        manager, worker, api = self._manager()
        manager.on_sustained_attack(ipaddress.ip_network("2001:db8:bad:7::/64"), 5000)
        self.assertTrue(manager.is_blocked("2001:db8:bad:7::1234"))
        worker.flush_once()
        self.assertEqual([i["ip"] for i in api.items.values()], ["2001:db8:bad:7::/64"])

    def test_grpc_sync_upstream_and_status(self):
        manager, worker, _ = self._manager()
        servicer = GrpcDdosControlServicer(manager)

        class Req:
            ip_or_cidr = "203.0.113.0/24"
            reason = "grpc"

        resp = servicer.SyncUpstream(Req(), None)
        self.assertTrue(resp.accepted)
        worker.flush_once()
        status = servicer.GetUpstreamSyncStatus(object(), None)
        self.assertTrue(status.enabled)
        self.assertEqual(status.sinks[0].name, "cloudflare")
        self.assertEqual(status.sinks[0].synced_total, 1)

    def test_sync_upstream_without_sinks_is_reported(self):
        ok, msg = ControlPlaneManager().sync_upstream("203.0.113.0/24")
        self.assertFalse(ok)
        self.assertIn("No upstream sinks", msg)


class DualStackLoadTestVerification(unittest.TestCase):
    def test_spoofed_ipv6_flood_challenge_fallback(self):
        off = run_spoofed_source_flood(challenge_enabled=False, verbose=False)
        on = run_spoofed_source_flood(challenge_enabled=True, verbose=False)
        # Without the fallback the flood churns the LRU and the rate-limited
        # heavy hitter's bucket is evicted, so it escapes its limit.
        self.assertGreater(off["evictions"], 0)
        self.assertFalse(off["heavy_hitter_bucket_retained"])
        self.assertEqual(off["heavy_hitter_passes_of_5"], 5)
        # With it, spoofed sources get no state and existing buckets survive.
        self.assertGreater(on["flood_challenged_pct"], 90.0)
        self.assertEqual(on["evictions"], 0)
        self.assertTrue(on["heavy_hitter_bucket_retained"])
        self.assertLessEqual(on["heavy_hitter_passes_of_5"], 2)
        self.assertLess(on["legit_drop_pct"], 1.0)

    def test_dual_stack_flood_ipv6_cidr_and_upstream_sync(self):
        res = run_dual_stack_flood(verbose=False)
        self.assertEqual(res["detected_prefixes"], ["2001:db8:bad:7::/64"])
        self.assertEqual(res["upstream_items"], ["2001:db8:bad:7::/64"])
        self.assertLess(res["upstream_latency_seconds"], 5.0)
        self.assertEqual(res["deadline_misses"], 0)
        self.assertTrue(res["ipv6_cidr_blocks_attacker"])
        self.assertTrue(res["ipv6_neighbour_unaffected"])
        self.assertGreater(res["attack_lpm_drops"], 0)
        self.assertLess(res["legit_drop_pct"], 1.0)


if __name__ == "__main__":
    unittest.main()
