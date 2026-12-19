// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Tessera Network / A4-Stellar
 *
 * Tokio executor poll-stall profiler (issue #96).
 *
 * A Tokio worker thread runs one task poll at a time. A synchronous call
 * inside an async handler (XDR decoding, Arkworks Groth16 proving, a RocksDB
 * read) keeps that poll running and starves every other task queued on the
 * worker. This program measures every task poll of a running `tessera-api`
 * without recompiling it:
 *
 *   uprobe/uretprobe  tokio::runtime::task::raw::poll   (every monomorphised
 *                     instance; called through the task vtable, so never
 *                     inlined)
 *
 * and, while a poll is in flight on a thread, collects evidence of what the
 * thread is doing:
 *
 *   perf_event (CPU clock)    on-CPU user stack once the poll has run longer
 *                             than the threshold (CPU-bound stalls: proving,
 *                             XDR decoding, hashing)
 *   tracepoint sched_switch   user stack at switch-out and the off-CPU time
 *                             until switch-in (blocking stalls: sleep, file
 *                             or socket I/O, futex waits, RocksDB reads)
 *   uprobe/uretprobe          ark_groth16 and RocksDB entry points (classes
 *                             below), timing the longest such call per poll
 *
 * A poll longer than STALL_THRESHOLD_NS is sent to userspace through a BPF
 * ring buffer with its stack ids; the collector (tokio_stall_profiler.py)
 * folds the stacks for flamegraphs and exports
 * tessera_tokio_poll_stall_seconds.
 *
 * Cost on the hot path is two uprobe hits and one hash update per poll.
 * Stack walks only happen for polls already over the threshold.
 * User-space stack walking needs frame pointers in the target binary
 * (RUSTFLAGS="-C force-frame-pointers=yes").
 */

#include <uapi/linux/ptrace.h>
#include <uapi/linux/bpf_perf_event.h>
#include <linux/sched.h>

#ifndef STALL_THRESHOLD_NS
#define STALL_THRESHOLD_NS 10000000ULL /* 10ms */
#endif

/* Only threads of this process are tracked (0 = every process). */
#ifndef TARGET_TGID
#define TARGET_TGID 0
#endif

#define BLOCK_NONE        0
#define BLOCK_ARK_GROTH16 1
#define BLOCK_ROCKSDB     2
#define BLOCK_CUSTOM      3

#define COUNTER_POLLS   0
#define COUNTER_STALLS  1
#define COUNTER_DROPPED 2
#define COUNTER_SAMPLES 3

/* Per-thread state of the poll in flight. Entries are reused, never deleted,
 * so the map is bounded by the number of worker threads. */
struct poll_state {
    u64 start_ns;
    u64 switch_out_ns;     /* last switch-out while polling, 0 when on CPU */
    u64 off_cpu_ns;        /* off-CPU time accumulated during this poll */
    u64 max_off_cpu_ns;    /* longest single off-CPU interval */
    u64 blocking_start_ns; /* outermost probed blocking call in flight */
    u64 blocking_max_ns;   /* longest probed blocking call this poll */
    s32 on_cpu_stack_id;   /* latest on-CPU sample past the threshold */
    s32 off_cpu_stack_id;  /* stack at the start of the longest off-CPU interval */
    s32 pending_stack_id;  /* stack at the current switch-out */
    u32 depth;             /* poll nesting (block_on inside a task) */
    u32 blocking_depth;
    u32 blocking_class_now;
    u32 blocking_class;    /* class of blocking_max_ns */
    u32 on_cpu_samples;
};

/* Sent for every poll over the threshold. Layout is mirrored by
 * EVENT_STRUCT in tokio_stall_profiler.py ("<4Q2I3i2I16s4x", 80 bytes). */
struct stall_event {
    u64 timestamp_ns;
    u64 duration_ns;
    u64 off_cpu_ns;
    u64 blocking_ns;
    u32 pid;
    u32 tid;
    s32 entry_stack_id;    /* caller of poll: the worker / runtime path */
    s32 on_cpu_stack_id;
    s32 off_cpu_stack_id;
    u32 blocking_class;
    u32 on_cpu_samples;
    char comm[TASK_COMM_LEN];
};

BPF_HASH(polls, u32, struct poll_state, 16384);
BPF_STACK_TRACE(stack_traces, 16384);
BPF_RINGBUF_OUTPUT(stall_events, 64); /* 64 pages = 256 KiB */
BPF_ARRAY(counters, u64, 4);

static __always_inline void count(u32 idx)
{
    u64 *value = counters.lookup(&idx);
    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline int is_target(u32 tgid)
{
    return TARGET_TGID == 0 || tgid == TARGET_TGID;
}

/* --- task poll ---------------------------------------------------------- */

int poll_enter(struct pt_regs *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tid = (u32)id;
    if (!is_target(id >> 32))
        return 0;

    struct poll_state *st = polls.lookup(&tid);
    if (st && st->depth > 0) {
        /* Nested poll (e.g. a runtime driven from inside a task): the outer
         * poll is the one starving the worker, keep measuring it. */
        st->depth++;
        return 0;
    }

    struct poll_state fresh = {};
    fresh.start_ns = bpf_ktime_get_ns();
    fresh.depth = 1;
    fresh.on_cpu_stack_id = -1;
    fresh.off_cpu_stack_id = -1;
    fresh.pending_stack_id = -1;
    polls.update(&tid, &fresh);
    count(COUNTER_POLLS);
    return 0;
}

int poll_return(struct pt_regs *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tid = (u32)id;
    struct poll_state *st = polls.lookup(&tid);
    if (!st || st->depth == 0)
        return 0;
    if (--st->depth > 0)
        return 0;

    u64 now = bpf_ktime_get_ns();
    u64 duration = now - st->start_ns;
    if (duration < STALL_THRESHOLD_NS)
        return 0;

    count(COUNTER_STALLS);
    struct stall_event *ev = stall_events.ringbuf_reserve(sizeof(struct stall_event));
    if (!ev) {
        count(COUNTER_DROPPED);
        return 0;
    }
    ev->timestamp_ns = now;
    ev->duration_ns = duration;
    ev->off_cpu_ns = st->off_cpu_ns;
    ev->blocking_ns = st->blocking_max_ns;
    ev->pid = id >> 32;
    ev->tid = tid;
    /* At the return probe the user stack is poll's caller chain. */
    ev->entry_stack_id = stack_traces.get_stackid(ctx, BPF_F_USER_STACK);
    ev->on_cpu_stack_id = st->on_cpu_stack_id;
    ev->off_cpu_stack_id = st->off_cpu_stack_id;
    ev->blocking_class = st->blocking_class;
    ev->on_cpu_samples = st->on_cpu_samples;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    stall_events.ringbuf_submit(ev, 0);
    return 0;
}

/* --- on-CPU evidence ---------------------------------------------------- */

int on_cpu_sample(struct bpf_perf_event_data *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tid = (u32)id;
    if (!is_target(id >> 32))
        return 0;
    struct poll_state *st = polls.lookup(&tid);
    if (!st || st->depth == 0)
        return 0;
    if (bpf_ktime_get_ns() - st->start_ns < STALL_THRESHOLD_NS)
        return 0; /* only pay for a stack walk once the poll is a stall */
    st->on_cpu_stack_id = stack_traces.get_stackid(&ctx->regs, BPF_F_USER_STACK);
    st->on_cpu_samples++;
    count(COUNTER_SAMPLES);
    return 0;
}

/* --- off-CPU evidence --------------------------------------------------- */

TRACEPOINT_PROBE(sched, sched_switch)
{
    u64 now = bpf_ktime_get_ns();

    /* Switch-out runs in the context of the previous task. */
    u64 id = bpf_get_current_pid_tgid();
    u32 prev = args->prev_pid;
    if (is_target(id >> 32) && prev == (u32)id) {
        struct poll_state *st = polls.lookup(&prev);
        if (st && st->depth > 0) {
            st->switch_out_ns = now;
            st->pending_stack_id = stack_traces.get_stackid(args, BPF_F_USER_STACK);
        }
    }

    /* Switch-in: only threads of the target ever have poll state. */
    u32 next = args->next_pid;
    struct poll_state *in = polls.lookup(&next);
    if (in && in->depth > 0 && in->switch_out_ns) {
        u64 off = now - in->switch_out_ns;
        in->off_cpu_ns += off;
        if (off > in->max_off_cpu_ns) {
            in->max_off_cpu_ns = off;
            in->off_cpu_stack_id = in->pending_stack_id;
        }
        in->switch_out_ns = 0;
    }
    return 0;
}

/* --- probed blocking calls --------------------------------------------- */

static __always_inline int blocking_enter(u32 cls)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tid = (u32)id;
    if (!is_target(id >> 32))
        return 0;
    struct poll_state *st = polls.lookup(&tid);
    if (!st || st->depth == 0)
        return 0; /* only calls made from inside a task poll matter */
    if (st->blocking_depth++ == 0) {
        st->blocking_start_ns = bpf_ktime_get_ns();
        st->blocking_class_now = cls;
    }
    return 0;
}

int blocking_return(struct pt_regs *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tid = (u32)id;
    struct poll_state *st = polls.lookup(&tid);
    if (!st || st->blocking_depth == 0)
        return 0;
    if (--st->blocking_depth > 0)
        return 0;
    u64 took = bpf_ktime_get_ns() - st->blocking_start_ns;
    if (took > st->blocking_max_ns) {
        st->blocking_max_ns = took;
        st->blocking_class = st->blocking_class_now;
    }
    st->blocking_start_ns = 0;
    return 0;
}

int ark_groth16_enter(struct pt_regs *ctx) { return blocking_enter(BLOCK_ARK_GROTH16); }
int rocksdb_enter(struct pt_regs *ctx) { return blocking_enter(BLOCK_ROCKSDB); }
int custom_blocking_enter(struct pt_regs *ctx) { return blocking_enter(BLOCK_CUSTOM); }
