//! Workload for the Tokio poll-stall profiler acceptance test (issue #648).
//!
//! `stall` mode runs background async traffic on a multi-threaded runtime and,
//! every `--interval-ms`, a request handler that wrongly calls a synchronous
//! 50ms routine (`blocking_xdr_decode`) on the async worker. The profiler must
//! catch that poll and report `blocking_xdr_decode` in its stack.
//!
//! `bench` mode runs a fixed amount of async request work and prints how many
//! requests finished, so the test can compare CPU time per request with and
//! without the profiler attached.
//!
//! ```text
//! tokio-stall-demo stall --duration-s 10 --interval-ms 500 --block-ms 50
//! tokio-stall-demo bench --duration-s 10 --concurrency 64 --work-iters 20000
//! ```

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Args {
    mode: String,
    duration: Duration,
    interval: Duration,
    block: Duration,
    concurrency: usize,
    work_iters: u64,
    workers: usize,
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let mode = it.next().unwrap_or_else(|| "stall".to_string());
    let mut args = Args {
        mode,
        duration: Duration::from_secs(10),
        interval: Duration::from_millis(500),
        block: Duration::from_millis(50),
        concurrency: 64,
        work_iters: 20_000,
        workers: 4,
    };
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        let num = || value.parse::<u64>().unwrap_or_else(|_| panic!("{flag}: not a number"));
        match flag.as_str() {
            "--duration-s" => args.duration = Duration::from_secs(num()),
            "--interval-ms" => args.interval = Duration::from_millis(num()),
            "--block-ms" => args.block = Duration::from_millis(num()),
            "--concurrency" => args.concurrency = num() as usize,
            "--work-iters" => args.work_iters = num(),
            "--workers" => args.workers = num() as usize,
            other => panic!("unknown flag {other}"),
        }
    }
    args
}

/// The bug the profiler has to find: a synchronous call on an async worker.
#[inline(never)]
fn blocking_xdr_decode(block: Duration) -> usize {
    std::thread::sleep(block);
    black_box(block.as_millis() as usize)
}

#[inline(never)]
async fn handle_request(block: Duration) -> usize {
    tokio::task::yield_now().await;
    blocking_xdr_decode(block)
}

/// Deterministic CPU work standing in for request processing.
#[inline(never)]
fn hash_work(iters: u64, seed: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
    for i in 0..iters {
        h ^= i;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    black_box(h)
}

async fn background_traffic(deadline: Instant, done: Arc<AtomicU64>, work_iters: u64, id: u64) {
    let mut n = 0u64;
    while Instant::now() < deadline {
        black_box(hash_work(work_iters, id ^ n));
        tokio::time::sleep(Duration::from_micros(500)).await;
        done.fetch_add(1, Ordering::Relaxed);
        n += 1;
    }
}

async fn run(args: Args) {
    let deadline = Instant::now() + args.duration;
    let done = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for id in 0..args.concurrency {
        tasks.push(tokio::spawn(background_traffic(
            deadline,
            done.clone(),
            args.work_iters,
            id as u64,
        )));
    }

    let mut injected = 0u64;
    if args.mode == "stall" {
        let mut ticker = tokio::time::interval(args.interval);
        ticker.tick().await;
        while Instant::now() < deadline {
            ticker.tick().await;
            tokio::spawn(handle_request(args.block)).await.expect("handler panicked");
            injected += 1;
            println!("injected stall {injected} ({}ms)", args.block.as_millis());
        }
    }
    for task in tasks {
        task.await.expect("traffic task panicked");
    }
    println!(
        "{{\"mode\":\"{}\",\"requests\":{},\"injected_stalls\":{}}}",
        args.mode,
        done.load(Ordering::Relaxed),
        injected
    );
}

fn main() {
    let args = parse_args();
    assert!(
        args.mode == "stall" || args.mode == "bench",
        "mode must be stall or bench"
    );
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers)
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(run(args));
}
