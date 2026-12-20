// SPDX-License-Identifier: GPL-2.0
//
// Tessera — Network-level DDoS mitigation with eBPF XDP (Issue #44 / #425 / #97).
//
// High-performance line-rate defense in depth:
// 1. Dual-stack IPv4 + IPv6 dynamic blocklists stored in BPF_MAP_TYPE_LPM_TRIE
//    maps, so a whole CIDR (e.g. 198.51.100.0/24 or 2001:db8::/48) is one entry
//    matched by longest prefix instead of one hash entry per host.
// 2. SYN packet rate-limiting per source IP (IPv4 and IPv6) using 1,000,000-entry
//    BPF LRU_HASH maps with a token bucket algorithm.
// 3. SYN-cookie stateless challenge fallback: under a spoofed-source flood every
//    SYN comes from a new address, so per-IP buckets never fill but the LRU is
//    churned and real clients' buckets are evicted. When new-source creation in
//    a one-second window exceeds NEW_SOURCE_SATURATION_THRESHOLD the program
//    enters challenge mode: SYNs from sources without a bucket are passed to
//    the kernel *without allocating state*, where they are answered with
//    stateless SYN cookies (the loader forces net.ipv4.tcp_syncookies=2 while
//    challenge mode is active). Known sources keep their buckets.
// 4. GeoIP lookup table loaded from MaxMind into BPF ARRAY_OF_MAPS and CIDR maps,
//    blocking traffic from embargoed jurisdictions (IPv4).
// 5. Drop event telemetry (both families) emitted through BPF perf_event_array
//    for Prometheus and for the sustained-attack detector that pushes rules to
//    upstream edges (Cloudflare IP Lists / BGP FlowSpec).
// 6. Configured to run in XDP_DRV mode on native cloud NIC drivers.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/types.h>

// Drop reasons emitted in perf_event_array
#define DROP_REASON_SYN_RATE_LIMIT 1
#define DROP_REASON_GEOIP_EMBARGO   2
#define DROP_REASON_DYNAMIC_BLOCK   3

// Address families carried in drop events
#define EVENT_FAMILY_IPV4 4
#define EVENT_FAMILY_IPV6 6

// Counter indices for fast stats
#define STAT_PASS_SYN          0
#define STAT_PASS_OTHER        1
#define STAT_DROP_SYN_RATE     2
#define STAT_DROP_GEOIP        3
#define STAT_DROP_DYNAMIC      4
#define STAT_TOTAL_PACKETS     5
#define STAT_SYN_CHALLENGED    6
#define STAT_IPV6_PACKETS      7
#define STAT_COUNTER_SLOTS     8

#ifndef TOKEN_BUCKET_CAPACITY
#define TOKEN_BUCKET_CAPACITY 200ULL
#endif

#ifndef TOKEN_REFILL_RATE_PER_SEC
#define TOKEN_REFILL_RATE_PER_SEC 100ULL
#endif

#ifndef LRU_CAPACITY
#define LRU_CAPACITY 1000000
#endif

#ifndef LPM_CAPACITY
#define LPM_CAPACITY 65536
#endif

// New per-IP buckets per second above which the program enters SYN-cookie
// challenge mode. Tunable from the loader (-DNEW_SOURCE_SATURATION_THRESHOLD=...).
#ifndef NEW_SOURCE_SATURATION_THRESHOLD
#define NEW_SOURCE_SATURATION_THRESHOLD 50000ULL
#endif

#define NS_PER_SEC 1000000000ULL

// IPv6 extension headers we skip before reaching TCP (bounded for the verifier).
#define MAX_IPV6_EXT_HEADERS 4

// Per-IP token bucket structure for SYN rate limiting
struct token_bucket {
    __u64 last_update_ns;
    __u64 tokens;
};

// LPM trie keys: prefixlen first, address bytes in network order.
struct lpm_v4_key {
    __u32 prefixlen;
    __u32 addr;
};

struct lpm_v6_key {
    __u32 prefixlen;
    __u8 addr[16];
};

// Single global window used to detect spoofed-source floods.
struct challenge_window {
    __u64 window_start_ns;
    __u64 new_sources;
    __u64 active;          // 1 while challenge mode is on (read by the loader)
    __u64 activations;     // number of times challenge mode was entered
};

// Event structure pushed to userspace via perf_event_array.
// src_ip keeps the IPv4 address for existing consumers; src_ip6 carries the
// full source for both families (IPv4 as ::ffff:a.b.c.d).
struct drop_event_t {
    __u64 timestamp_ns;
    __u32 src_ip;
    __u16 drop_reason;
    __u16 dst_port;
    __u8 family;
    __u8 pad[3];
    __u8 src_ip6[16];
};

// Map 1: 1M-entry LRU Hash for per-source-IPv4 SYN rate limiting
BPF_TABLE("lru_hash", __u32, struct token_bucket, syn_rate_limit, LRU_CAPACITY);

// Map 1b: 1M-entry LRU Hash for per-source-IPv6 SYN rate limiting
BPF_TABLE("lru_hash", struct in6_addr, struct token_bucket, syn_rate_limit_v6, LRU_CAPACITY);

// Map 2: Dynamic IPv4 blocklist (CIDR, longest-prefix match) populated at runtime
// via the gRPC control plane. Leaf = reason id (non-zero means blocked).
BPF_LPM_TRIE(blocklist_v4_lpm, struct lpm_v4_key, __u32, LPM_CAPACITY);

// Map 2b: Dynamic IPv6 blocklist (CIDR, longest-prefix match).
BPF_LPM_TRIE(blocklist_v6_lpm, struct lpm_v6_key, __u32, LPM_CAPACITY);

// Map 3: GeoIP embargoed IP table loaded from MaxMind DB
BPF_TABLE("lru_hash", __u32, __u32, geoip_embargo_ips, 131072);

// Map 4: Array-of-maps for multi-jurisdiction lookup hierarchy
BPF_TABLE("array_of_maps", __u32, int, geoip_outer_map, 256);

// Map 5: Perf event array for dropping event notifications
BPF_PERF_OUTPUT(drop_events);

// Map 6: Global statistical counters
BPF_ARRAY(packet_counters, __u64, STAT_COUNTER_SLOTS);

// Map 7: SYN-cookie challenge window (single slot)
BPF_ARRAY(challenge_state, struct challenge_window, 1);

static __always_inline void increment_stat(__u32 index) {
    __u64 *val = packet_counters.lookup(&index);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline void emit_drop_event(struct xdp_md *ctx, __u8 family, __u32 src_ip,
                                            const __u8 *src_ip6, __u16 drop_reason, __u16 dst_port) {
    struct drop_event_t event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.src_ip = src_ip;
    event.drop_reason = drop_reason;
    event.dst_port = dst_port;
    event.family = family;
    if (family == EVENT_FAMILY_IPV6) {
        __builtin_memcpy(event.src_ip6, src_ip6, 16);
    } else {
        // IPv4-mapped IPv6 (::ffff:a.b.c.d)
        event.src_ip6[10] = 0xff;
        event.src_ip6[11] = 0xff;
        __builtin_memcpy(&event.src_ip6[12], &src_ip, 4);
    }
    drop_events.perf_submit(ctx, &event, sizeof(event));
}

// Records a new-source bucket allocation and reports whether challenge mode is on.
// Races between CPUs only make the count approximate, which is fine for a threshold.
static __always_inline int note_new_source_and_check_challenge(__u64 now) {
    __u32 zero = 0;
    struct challenge_window *w = challenge_state.lookup(&zero);
    if (!w) {
        return 0;
    }
    if (now - w->window_start_ns >= NS_PER_SEC) {
        // New window: decide challenge mode from the window that just ended.
        w->active = w->new_sources > NEW_SOURCE_SATURATION_THRESHOLD ? 1 : 0;
        if (w->active) {
            __sync_fetch_and_add(&w->activations, 1);
        }
        w->window_start_ns = now;
        w->new_sources = 0;
    }
    __sync_fetch_and_add(&w->new_sources, 1);
    if (!w->active && w->new_sources > NEW_SOURCE_SATURATION_THRESHOLD) {
        // Saturation inside the current window: switch on immediately.
        w->active = 1;
        __sync_fetch_and_add(&w->activations, 1);
    }
    return w->active ? 1 : 0;
}

// Token bucket step shared by both families. Returns 1 to pass, 0 to drop.
static __always_inline int consume_token(struct token_bucket *bucket, __u64 now) {
    __u64 elapsed_ns = now > bucket->last_update_ns ? now - bucket->last_update_ns : 0;
    __u64 tokens_to_add = (elapsed_ns * TOKEN_REFILL_RATE_PER_SEC) / NS_PER_SEC;
    __u64 current_tokens = bucket->tokens + tokens_to_add;
    if (current_tokens > TOKEN_BUCKET_CAPACITY) {
        current_tokens = TOKEN_BUCKET_CAPACITY;
    }
    bucket->last_update_ns = now;
    if (current_tokens < 1) {
        bucket->tokens = 0;
        return 0;
    }
    bucket->tokens = current_tokens - 1;
    return 1;
}

static __always_inline int handle_tcp_syn_v4(struct xdp_md *ctx, __u32 src_ip, __u16 dst_port) {
    __u64 now = bpf_ktime_get_ns();
    struct token_bucket *bucket = syn_rate_limit.lookup(&src_ip);

    if (!bucket) {
        if (note_new_source_and_check_challenge(now)) {
            // Challenge mode: no state for unseen sources; kernel SYN cookies
            // answer statelessly, so spoofed sources cannot churn the LRU.
            increment_stat(STAT_SYN_CHALLENGED);
            return XDP_PASS;
        }
        struct token_bucket new_bucket = {
            .last_update_ns = now,
            .tokens = TOKEN_BUCKET_CAPACITY > 0 ? TOKEN_BUCKET_CAPACITY - 1 : 0,
        };
        syn_rate_limit.update(&src_ip, &new_bucket);
        increment_stat(STAT_PASS_SYN);
        return XDP_PASS;
    }

    if (!consume_token(bucket, now)) {
        syn_rate_limit.update(&src_ip, bucket);
        increment_stat(STAT_DROP_SYN_RATE);
        emit_drop_event(ctx, EVENT_FAMILY_IPV4, src_ip, 0, DROP_REASON_SYN_RATE_LIMIT, dst_port);
        return XDP_DROP;
    }
    syn_rate_limit.update(&src_ip, bucket);
    increment_stat(STAT_PASS_SYN);
    return XDP_PASS;
}

static __always_inline int handle_tcp_syn_v6(struct xdp_md *ctx, struct in6_addr *src, __u16 dst_port) {
    __u64 now = bpf_ktime_get_ns();
    struct token_bucket *bucket = syn_rate_limit_v6.lookup(src);

    if (!bucket) {
        if (note_new_source_and_check_challenge(now)) {
            increment_stat(STAT_SYN_CHALLENGED);
            return XDP_PASS;
        }
        struct token_bucket new_bucket = {
            .last_update_ns = now,
            .tokens = TOKEN_BUCKET_CAPACITY > 0 ? TOKEN_BUCKET_CAPACITY - 1 : 0,
        };
        syn_rate_limit_v6.update(src, &new_bucket);
        increment_stat(STAT_PASS_SYN);
        return XDP_PASS;
    }

    if (!consume_token(bucket, now)) {
        syn_rate_limit_v6.update(src, bucket);
        increment_stat(STAT_DROP_SYN_RATE);
        emit_drop_event(ctx, EVENT_FAMILY_IPV6, 0, (const __u8 *)src, DROP_REASON_SYN_RATE_LIMIT, dst_port);
        return XDP_DROP;
    }
    syn_rate_limit_v6.update(src, bucket);
    increment_stat(STAT_PASS_SYN);
    return XDP_PASS;
}

static __always_inline int process_ipv4(struct xdp_md *ctx, void *l3, void *data_end) {
    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end) {
        return XDP_PASS;
    }

    __u32 src_ip = ip->saddr;

    // Layer A: dynamic CIDR blocklist (longest-prefix match)
    struct lpm_v4_key key4 = { .prefixlen = 32, .addr = src_ip };
    __u32 *blocked = blocklist_v4_lpm.lookup(&key4);
    if (blocked && *blocked != 0) {
        increment_stat(STAT_DROP_DYNAMIC);
        emit_drop_event(ctx, EVENT_FAMILY_IPV4, src_ip, 0, DROP_REASON_DYNAMIC_BLOCK, 0);
        return XDP_DROP;
    }

    // Layer B: GeoIP embargoed jurisdiction check
    __u32 *embargoed = geoip_embargo_ips.lookup(&src_ip);
    if (embargoed && *embargoed != 0) {
        increment_stat(STAT_DROP_GEOIP);
        emit_drop_event(ctx, EVENT_FAMILY_IPV4, src_ip, 0, DROP_REASON_GEOIP_EMBARGO, 0);
        return XDP_DROP;
    }

    if (ip->protocol != IPPROTO_TCP) {
        increment_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    __u32 ihl_bytes = ip->ihl * 4;
    if (ihl_bytes < sizeof(*ip)) {
        return XDP_PASS;
    }
    struct tcphdr *tcp = (void *)((__u8 *)ip + ihl_bytes);
    if ((void *)(tcp + 1) > data_end) {
        return XDP_PASS;
    }

    // Layer C: SYN rate limiting (SYN=1, ACK=0)
    if (tcp->syn && !tcp->ack) {
        return handle_tcp_syn_v4(ctx, src_ip, __constant_ntohs(tcp->dest));
    }

    increment_stat(STAT_PASS_OTHER);
    return XDP_PASS;
}

static __always_inline int process_ipv6(struct xdp_md *ctx, void *l3, void *data_end) {
    struct ipv6hdr *ip6 = l3;
    if ((void *)(ip6 + 1) > data_end) {
        return XDP_PASS;
    }
    increment_stat(STAT_IPV6_PACKETS);

    // Layer A: dynamic CIDR blocklist (longest-prefix match)
    struct lpm_v6_key key6 = { .prefixlen = 128 };
    __builtin_memcpy(key6.addr, &ip6->saddr, 16);
    __u32 *blocked = blocklist_v6_lpm.lookup(&key6);
    if (blocked && *blocked != 0) {
        increment_stat(STAT_DROP_DYNAMIC);
        emit_drop_event(ctx, EVENT_FAMILY_IPV6, 0, key6.addr, DROP_REASON_DYNAMIC_BLOCK, 0);
        return XDP_DROP;
    }

    // Walk a bounded number of extension headers to find TCP.
    __u8 nexthdr = ip6->nexthdr;
    void *cursor = (void *)(ip6 + 1);
#pragma unroll
    for (int i = 0; i < MAX_IPV6_EXT_HEADERS; i++) {
        if (nexthdr != IPPROTO_HOPOPTS && nexthdr != IPPROTO_ROUTING &&
            nexthdr != IPPROTO_DSTOPTS) {
            break;
        }
        struct ipv6_opt_hdr *ext = cursor;
        if ((void *)(ext + 1) > data_end) {
            return XDP_PASS;
        }
        nexthdr = ext->nexthdr;
        cursor = (__u8 *)cursor + ((ext->hdrlen + 1) * 8);
    }

    if (nexthdr != IPPROTO_TCP) {
        increment_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    struct tcphdr *tcp = cursor;
    if ((void *)(tcp + 1) > data_end) {
        return XDP_PASS;
    }

    if (tcp->syn && !tcp->ack) {
        struct in6_addr src = {};
        __builtin_memcpy(&src, &ip6->saddr, sizeof(src));
        return handle_tcp_syn_v6(ctx, &src, __constant_ntohs(tcp->dest));
    }

    increment_stat(STAT_PASS_OTHER);
    return XDP_PASS;
}

int xdp_ddos_mitigator(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    increment_stat(STAT_TOTAL_PACKETS);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto == __constant_htons(ETH_P_IP)) {
        return process_ipv4(ctx, (void *)(eth + 1), data_end);
    }
    if (eth->h_proto == __constant_htons(ETH_P_IPV6)) {
        return process_ipv6(ctx, (void *)(eth + 1), data_end);
    }

    increment_stat(STAT_PASS_OTHER);
    return XDP_PASS;
}
