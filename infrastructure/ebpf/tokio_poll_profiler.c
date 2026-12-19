// SPDX-License-Identifier: GPL-2.0
/*
 * Tokio executor poll-stall profiler (issue #648).
 *
 * Attached with uprobes/uretprobes to an unmodified tessera-api binary:
 *
 *   poll_enter / poll_return
 *       on every monomorphisation of tokio::runtime::task::raw::poll, the
 *       vtable entry the worker calls once per task poll. Each poll is timed
 *       per thread. When a poll runs for at least MIN_STALL_NS, a
 *       `struct stall_event` goes to the `stall_events` ring buffer.
 *
 *   suspect_enter / suspect_return
 *       on known blocking hot spots (ark_groth16 proving/verification,
 *       rocksdb_* C API, stellar-xdr codecs, ...). The longest suspect call
 *       inside a poll is attributed to that poll, with the user stack taken
 *       at its entry. This is the most precise culprit, because it is captured
 *       while the offending frame is still live.
 *
 *   on_sched_switch (tracepoint sched:sched_switch)
 *       when a thread is switched out in the middle of a poll (thread::sleep,
 *       a blocking syscall, a contended std::sync::Mutex, ...), its user and
 *       kernel stacks are saved. The stack of the longest off-CPU interval in
 *       the poll is reported.
 *
 *   on_cpu_sample (perf_event, CPU clock)
 *       while a poll has already run past MIN_STALL_NS, a sampled user stack
 *       is kept for CPU-bound stalls with no suspect probe (tight loops,
 *       hashing, serde).
 *
 *   sched_task_enter / sched_task_return
 *       on tokio::runtime::scheduler::{multi_thread::worker,current_thread}::
 *       Context::run_task. raw::poll is also the entry point for blocking-pool
 *       work: each multi-thread worker itself runs inside a never-returning
 *       BlockingTask<Launch> poll, and spawn_blocking closures (allowed to
 *       block) are polled the same way. With TASK_CONTEXT_GATE set, a poll is
 *       only timed when it runs inside run_task, i.e. on an async worker.
 *
 * Only the outermost gated poll on a thread is timed. Nested polls (e.g.
 * Handle::block_on inside a task) only bump a depth counter.
 *
 * Compile-time knobs (passed by tokio_poll_profiler.py):
 *   MIN_STALL_NS       threshold for reporting a poll           (default 10ms)
 *   TARGET_TGID        restrict to one process, 0 = any         (default 0)
 *   TASK_CONTEXT_GATE  only time polls inside Context::run_task (default 1)
 */

#include <uapi/linux/ptrace.h>
#include <uapi/linux/bpf_perf_event.h>
#include <linux/sched.h>

#ifndef MIN_STALL_NS
#define MIN_STALL_NS 10000000ULL
#endif

#ifndef TARGET_TGID
#define TARGET_TGID 0
#endif

#ifndef TASK_CONTEXT_GATE
#define TASK_CONTEXT_GATE 1
#endif

#define STACK_NONE (-1)

/* Indices into the `counters` array, kept in sync with COUNTER_NAMES in the loader. */
enum counter_idx {
    CNT_POLLS = 0,
    CNT_STALLS = 1,
    CNT_RINGBUF_DROPS = 2,
    CNT_DEPTH_OVERFLOW = 3,
    CNT_MAX = 4,
};

struct poll_state {
    u64 start_ns;            /* outermost poll entry */
    u32 depth;               /* nested poll depth */
    u32 cpu_samples;         /* perf samples taken after MIN_STALL_NS */
    u32 sched_depth;         /* inside Context::run_task (survives resets) */
    u32 _pad0;

    u64 off_start_ns;        /* 0 while on-CPU */
    s32 pending_ustack;      /* stacks captured at the latest switch-out */
    s32 pending_kstack;
    u64 best_off_ns;         /* longest off-CPU interval in this poll */
    u64 total_off_ns;
    s32 best_off_ustack;
    s32 best_off_kstack;

    s32 cpu_ustack;          /* latest sampled stack once over threshold */
    s32 cpu_kstack;

    u64 suspect_ip;          /* entry address of the in-flight suspect call */
    u64 suspect_start_ns;
    s32 suspect_cur_ustack;
    u32 suspect_depth;
    u64 best_suspect_ip;     /* longest completed suspect call */
    u64 best_suspect_ns;
    s32 best_suspect_ustack;
    s32 _pad;
};

struct stall_event {
    u64 start_ns;
    u64 duration_ns;
    u64 best_off_ns;
    u64 total_off_ns;
    u64 suspect_ip;
    u64 suspect_ns;
    u32 pid;                 /* tgid */
    u32 tid;
    u32 cpu_samples;
    s32 off_ustack;
    s32 off_kstack;
    s32 cpu_ustack;
    s32 cpu_kstack;
    s32 suspect_ustack;
    char comm[TASK_COMM_LEN];
};

BPF_HASH(poll_states, u32, struct poll_state, 65536);
BPF_STACK_TRACE(stack_traces, 16384);
BPF_RINGBUF_OUTPUT(stall_events, 64);   /* 64 pages, shared by all CPUs */
BPF_PERCPU_ARRAY(counters, u64, CNT_MAX);

static __always_inline void bump(int idx)
{
    u64 *val = counters.lookup(&idx);
    if (val)
        (*val)++;
}

static __always_inline int wanted(u64 pid_tgid)
{
#if TARGET_TGID
    return (pid_tgid >> 32) == TARGET_TGID;
#else
    return 1;
#endif
}

static __always_inline void reset_state(struct poll_state *st, u64 now, u32 depth)
{
    u32 sched_depth = st->sched_depth;
    __builtin_memset(st, 0, sizeof(*st));
    st->sched_depth = sched_depth;
    st->start_ns = now;
    st->depth = depth;
    st->pending_ustack = STACK_NONE;
    st->pending_kstack = STACK_NONE;
    st->best_off_ustack = STACK_NONE;
    st->best_off_kstack = STACK_NONE;
    st->cpu_ustack = STACK_NONE;
    st->cpu_kstack = STACK_NONE;
    st->suspect_cur_ustack = STACK_NONE;
    st->best_suspect_ustack = STACK_NONE;
}

int poll_enter(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
#if TASK_CONTEXT_GATE
    if (!st || st->sched_depth == 0)
        return 0;               /* blocking pool / worker launch, not a task poll */
#endif
    if (st && st->depth > 0) {
        if (st->depth < 64)
            st->depth++;
        else
            bump(CNT_DEPTH_OVERFLOW);
        return 0;
    }

    u64 now = bpf_ktime_get_ns();
    if (st) {
        reset_state(st, now, 1); /* reuse the thread's slot: no map update */
    } else {
        struct poll_state fresh = {};
        reset_state(&fresh, now, 1);
        poll_states.update(&tid, &fresh);
    }
    bump(CNT_POLLS);
    return 0;
}

int sched_task_enter(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
    if (st) {
        if (st->sched_depth < 64)
            st->sched_depth++;
        return 0;
    }
    struct poll_state fresh = {};
    reset_state(&fresh, 0, 0);
    fresh.sched_depth = 1;
    poll_states.update(&tid, &fresh);
    return 0;
}

int sched_task_return(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
    if (!st || st->sched_depth == 0)
        return 0;
    if (--st->sched_depth == 0)
        st->depth = 0;          /* a poll cannot outlive the run_task frame */
    return 0;
}

int poll_return(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
    if (!st || st->depth == 0)
        return 0;
    if (--st->depth > 0)
        return 0;

    u64 duration = bpf_ktime_get_ns() - st->start_ns;
    if (duration < MIN_STALL_NS)
        return 0;

    bump(CNT_STALLS);
    struct stall_event *ev = stall_events.ringbuf_reserve(sizeof(struct stall_event));
    if (!ev) {
        bump(CNT_RINGBUF_DROPS);
        return 0;
    }
    ev->start_ns = st->start_ns;
    ev->duration_ns = duration;
    ev->best_off_ns = st->best_off_ns;
    ev->total_off_ns = st->total_off_ns;
    ev->suspect_ip = st->best_suspect_ip;
    ev->suspect_ns = st->best_suspect_ns;
    ev->pid = pid_tgid >> 32;
    ev->tid = tid;
    ev->cpu_samples = st->cpu_samples;
    ev->off_ustack = st->best_off_ustack;
    ev->off_kstack = st->best_off_kstack;
    ev->cpu_ustack = st->cpu_ustack;
    ev->cpu_kstack = st->cpu_kstack;
    ev->suspect_ustack = st->best_suspect_ustack;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    stall_events.ringbuf_submit(ev, 0);
    return 0;
}

int suspect_enter(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
    if (!st || st->depth == 0)
        return 0;               /* not on an async worker inside a poll */
    if (st->suspect_depth++ > 0)
        return 0;               /* only the outermost suspect frame counts */

    st->suspect_ip = PT_REGS_IP(ctx);
    st->suspect_start_ns = bpf_ktime_get_ns();
    st->suspect_cur_ustack = stack_traces.get_stackid(ctx, BPF_F_USER_STACK);
    return 0;
}

int suspect_return(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
    if (!st || st->depth == 0 || st->suspect_depth == 0)
        return 0;
    if (--st->suspect_depth > 0)
        return 0;

    u64 spent = bpf_ktime_get_ns() - st->suspect_start_ns;
    if (spent > st->best_suspect_ns) {
        st->best_suspect_ns = spent;
        st->best_suspect_ip = st->suspect_ip;
        st->best_suspect_ustack = st->suspect_cur_ustack;
    }
    return 0;
}

TRACEPOINT_PROBE(sched, sched_switch)
{
    u64 now = bpf_ktime_get_ns();

    /* `current` is still the outgoing task here, so stacks are prev's. */
    u32 prev = args->prev_pid;
    struct poll_state *out = poll_states.lookup(&prev);
    if (out && out->depth > 0) {
        out->off_start_ns = now;
        out->pending_ustack = stack_traces.get_stackid(args, BPF_F_USER_STACK);
        out->pending_kstack = stack_traces.get_stackid(args, 0);
    }

    u32 next = args->next_pid;
    struct poll_state *in = poll_states.lookup(&next);
    if (in && in->depth > 0 && in->off_start_ns) {
        u64 off = now - in->off_start_ns;
        in->total_off_ns += off;
        if (off > in->best_off_ns) {
            in->best_off_ns = off;
            in->best_off_ustack = in->pending_ustack;
            in->best_off_kstack = in->pending_kstack;
        }
        in->off_start_ns = 0;
    }
    return 0;
}

int on_cpu_sample(struct bpf_perf_event_data *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!wanted(pid_tgid))
        return 0;

    u32 tid = (u32)pid_tgid;
    struct poll_state *st = poll_states.lookup(&tid);
    if (!st || st->depth == 0)
        return 0;
    if (bpf_ktime_get_ns() - st->start_ns < MIN_STALL_NS)
        return 0;               /* only pay for a stack walk once it is a stall */

    st->cpu_samples++;
    st->cpu_ustack = stack_traces.get_stackid(ctx, BPF_F_USER_STACK);
    st->cpu_kstack = stack_traces.get_stackid(ctx, 0);
    return 0;
}
