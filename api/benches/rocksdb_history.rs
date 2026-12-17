//! RocksDB 100k-ledger composite-key prefix scans and MMR proof generation.

#[path = "../src/storage/rocksdb.rs"]
mod rocksdb;
#[path = "../src/audit/mmr.rs"]
mod mmr;
mod storage {
    pub mod rocksdb {
        pub use super::super::rocksdb::RocksLedger;
    }
}

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};

fn bench(c: &mut Criterion) {
    let dir = std::env::temp_dir().join(format!("tessera-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = rocksdb::RocksLedger::open(&dir).unwrap();
    for ledger in 0..100_000u32 {
        let key = format!("ledger:{ledger:020}:holder:{ledger % 1000:08}");
        db.put(rocksdb::LEDGER_STATE, key.as_bytes(), b"{\"balance\":\"100\"}")
            .unwrap();
    }

    let mut group = c.benchmark_group("rocksdb_history");
    group.bench_function(BenchmarkId::new("prefix_scan", "ledger_500"), |b| {
        b.iter(|| db.scan_prefix(rocksdb::LEDGER_STATE, b"ledger:00000000000000000500").unwrap())
    });
    group.bench_function("mmr_proof_generation", |b| {
        let mut mmr = mmr::AuditMmr::new();
        b.iter(|| {
            for sequence in 0..128u64 {
                let payload_hash = [sequence as u8; 32];
                let _ = mmr.append_str(&format!("2026-01-01T00:{sequence:02}:00Z"), &payload_hash);
            }
            mmr.proof(127).unwrap()
        })
    });
    group.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

criterion_group!(benches, bench);
criterion_main!(benches);
