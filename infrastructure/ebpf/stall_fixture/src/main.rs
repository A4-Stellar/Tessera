//! Async workload with injected blocking calls, for the Tokio stall profiler
//! live test (issue #96).
//!
//! `stall`: healthy tasks plus, every 200ms, a handler that blocks its worker
//! for 50ms, alternating an off-CPU `blocking_xdr_decode` (thread sleep) and
//! an on-CPU `busy_groth16_prove` (spin). Runs for `--seconds`.
//!
//! `bench`: `--ops` requests of ~0.5ms CPU each across 64 concurrent tasks;
//! prints `{"ops":N,"cpu_seconds":S,"wall_seconds":W}` so the test can compare
//! CPU per request with and without the profiler attached.

use std::hint::black_box;
use std::time::{Duration, Instant};

#[inline(never)]
#[no_mangle]
pub extern "C" fn blocking_xdr_decode(ms: u64) {
    // A synchronous call on an async worker: the poll is off-CPU for `ms`.
    std::thread::sleep(Duration::from_millis(ms));
}

#[inline(never)]
#[no_mangle]
pub extern "C" fn busy_groth16_prove(ms: u64) -> u64 {
    // CPU-bound work on an async worker: the poll is on-CPU for `ms`.
    let end = Instant::now() + Duration::from_millis(ms);
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    while Instant::now() < end {
        for _ in 0..1_000 {
            x = black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
        }
    }
    x
}

#[inline(never)]
fn request_work(iters: u32) -> u64 {
    let mut x = iters as u64;
    for i in 0..iters {
        x = black_box(x.rotate_left(5) ^ (i as u64).wrapping_mul(0x9e37_79b9));
    }
    x
}

async fn stalling_handler(n: u64) {
    tokio::task::yield_now().await;
    if n % 2 == 0 {
        blocking_xdr_decode(50);
    } else {
        black_box(busy_groth16_prove(50));
    }
}

fn cpu_seconds() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let t = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
    t(usage.ru_utime) + t(usage.ru_stime)
}

fn arg(name: &str, default: u64) -> u64 {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "stall".into());
    // Give the profiler time to attach before the workload starts.
    let wait = arg("--start-delay-ms", 0);
    println!("ready {}", std::process::id());
    tokio::time::sleep(Duration::from_millis(wait)).await;

    match mode.as_str() {
        "stall" => {
            let end = Instant::now() + Duration::from_secs(arg("--seconds", 5));
            let healthy = tokio::spawn(async move {
                while Instant::now() < end {
                    black_box(request_work(20_000));
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            let mut n = 0;
            while Instant::now() < end {
                tokio::spawn(stalling_handler(n));
                n += 1;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            healthy.await.unwrap();
            println!("{{\"stalls_injected\":{n}}}");
        }
        "bench" => {
            let ops = arg("--ops", 20_000);
            let iters = arg("--iters", 200_000) as u32;
            let started = Instant::now();
            let cpu_start = cpu_seconds();
            let per_task = ops / 64;
            let mut tasks = Vec::new();
            for _ in 0..64 {
                tasks.push(tokio::spawn(async move {
                    for _ in 0..per_task {
                        black_box(request_work(iters));
                        tokio::task::yield_now().await;
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            println!(
                "{{\"ops\":{},\"cpu_seconds\":{:.6},\"wall_seconds\":{:.6}}}",
                per_task * 64,
                cpu_seconds() - cpu_start,
                started.elapsed().as_secs_f64()
            );
        }
        other => {
            eprintln!("unknown mode {other}: use stall or bench");
            std::process::exit(2);
        }
    }
}
