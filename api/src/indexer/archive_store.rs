//! Local-directory archive for historical events (issue #48).
//!
//! Events are archived as ZSTD-compressed JSON lines, one object per `(asset, ledger bucket)`. Each object is
//! described by a [`ManifestEntry`] in `manifest.json` under the archive root. The root comes from the
//! `ARCHIVE_DIR` environment variable. When it is unset, the archive is off and every read falls back to the
//! in-memory snapshot.
//!
//! Write order: the object is written and synced first, and the manifest is saved after it. A crash can leave
//! an orphan object, but never a manifest entry whose object is missing. Reads verify each object's SHA-256
//! before decoding it, so a tampered object fails the query rather than being served.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::indexer::manifest::{self, ArchiveReader, Manifest, ManifestEntry, ManifestError};
use crate::indexer::partition_codec::{compress_partition, decompress_partition};
use crate::models::Event;

pub const ARCHIVE_DIR_ENV: &str = "ARCHIVE_DIR";
const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug)]
pub enum ArchiveError {
    Io(io::Error),
    Json(serde_json::Error),
    Manifest(ManifestError),
}

impl From<io::Error> for ArchiveError {
    fn from(e: io::Error) -> Self {
        ArchiveError::Io(e)
    }
}

impl From<serde_json::Error> for ArchiveError {
    fn from(e: serde_json::Error) -> Self {
        ArchiveError::Json(e)
    }
}

impl From<ManifestError> for ArchiveError {
    fn from(e: ManifestError) -> Self {
        ArchiveError::Manifest(e)
    }
}

pub struct ArchiveStore {
    root: PathBuf,
}

/// Reads archived objects from the archive root.
struct FsReader<'a> {
    root: &'a Path,
}

impl ArchiveReader for FsReader<'_> {
    fn read(&self, object_key: &str) -> Option<Vec<u8>> {
        fs::read(self.root.join(object_key)).ok()
    }
}

/// Writes `bytes` to `path` through a temporary file, synced before the rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
}

impl ArchiveStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The configured archive, or `None` when `ARCHIVE_DIR` is unset or empty.
    pub fn from_env() -> Option<Self> {
        std::env::var(ARCHIVE_DIR_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(Self::new)
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join(MANIFEST_FILE)
    }

    pub fn load_manifest(&self) -> Result<Manifest, ArchiveError> {
        match fs::read(self.manifest_path()) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Manifest::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn save_manifest(&self, manifest: &Manifest) -> Result<(), ArchiveError> {
        let bytes = serde_json::to_vec_pretty(manifest)?;
        write_atomic(&self.manifest_path(), &bytes)?;
        Ok(())
    }

    /// Archives `events` for `asset_id`, one object per ledger bucket. Buckets already in the manifest are
    /// skipped, so re-running the archive is safe. Returns the object keys written by this call.
    pub fn archive_events(&self, asset_id: &str, events: &[Event]) -> Result<Vec<String>, ArchiveError> {
        let mut buckets: BTreeMap<u32, Vec<&Event>> = BTreeMap::new();
        for event in events.iter().filter(|e| e.contract == asset_id) {
            buckets.entry(manifest::ledger_bucket(event.ledger)).or_default().push(event);
        }

        let mut manifest = self.load_manifest()?;
        let mut written = Vec::new();
        for (bucket, bucket_events) in buckets {
            let min_ledger = bucket_events.iter().map(|e| e.ledger).min().unwrap_or(0);
            let max_ledger = bucket_events.iter().map(|e| e.ledger).max().unwrap_or(0);
            let object_key = manifest::partition_object_key(asset_id, bucket, min_ledger, max_ledger);
            if manifest.entries().iter().any(|e| e.object_key == object_key) {
                continue;
            }

            let mut raw = Vec::new();
            for event in &bucket_events {
                serde_json::to_writer(&mut raw, event)?;
                raw.push(b'\n');
            }
            let packed = compress_partition(&raw)?;
            let sha256 = hex::encode(Sha256::digest(&packed));
            write_atomic(&self.root.join(&object_key), &packed)?;

            let event_types: BTreeSet<String> = bucket_events.iter().map(|e| e.event_type.clone()).collect();
            manifest.commit(ManifestEntry {
                object_key: object_key.clone(),
                asset_id: asset_id.to_string(),
                ledger_bucket: bucket,
                min_ledger,
                max_ledger,
                event_types,
                row_count: bucket_events.len() as u64,
                sha256,
            })?;
            self.save_manifest(&manifest)?;
            written.push(object_key);
        }
        Ok(written)
    }

    /// Archived events that can match the query. Partitions are pruned from the manifest first, and only the
    /// survivors are read and digest-checked.
    pub fn load_events(
        &self,
        asset_id: Option<&str>,
        at_ledger: Option<u32>,
        event_type: Option<&str>,
    ) -> Result<Vec<Event>, ArchiveError> {
        let manifest = self.load_manifest()?;
        if manifest.entries().is_empty() {
            return Ok(Vec::new());
        }
        let reader = FsReader { root: &self.root };
        let parts = manifest::load_pruned(&manifest, &reader, asset_id, at_ledger, event_type)?;

        let mut out = Vec::new();
        for part in parts {
            let raw = decompress_partition(&part.bytes)?;
            for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                let event: Event = serde_json::from_slice(line)?;
                let keep = at_ledger.map_or(true, |l| event.ledger <= l)
                    && event_type.map_or(true, |t| event.event_type == t)
                    && asset_id.map_or(true, |a| event.contract == a);
                if keep {
                    out.push(event);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: u64, contract: &str, ledger: u32, event_type: &str) -> Event {
        Event {
            id,
            contract: contract.to_string(),
            event_type: event_type.to_string(),
            ledger,
            timestamp: None,
            data: serde_json::json!({}),
        }
    }

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tessera-archive-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn archives_then_reads_back_only_the_requested_range() {
        let store = ArchiveStore::new(temp_root("range"));
        let events = vec![
            event(1, "TOKEN", 10_100, "transfer"),
            event(2, "TOKEN", 10_200, "mint"),
            event(3, "TOKEN", 25_000, "transfer"),
        ];
        assert_eq!(store.archive_events("TOKEN", &events).unwrap().len(), 2);
        let up_to_10k = store.load_events(Some("TOKEN"), Some(10_500), Some("transfer")).unwrap();
        assert_eq!(up_to_10k.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn re_archiving_is_idempotent() {
        let store = ArchiveStore::new(temp_root("idem"));
        let events = vec![event(1, "TOKEN", 10_100, "transfer")];
        assert_eq!(store.archive_events("TOKEN", &events).unwrap().len(), 1);
        assert!(store.archive_events("TOKEN", &events).unwrap().is_empty());
    }

    #[test]
    fn tampered_object_is_refused() {
        let root = temp_root("tamper");
        let store = ArchiveStore::new(&root);
        store.archive_events("TOKEN", &[event(1, "TOKEN", 10_100, "transfer")]).unwrap();
        let key = store.load_manifest().unwrap().entries()[0].object_key.clone();
        fs::write(root.join(&key), b"not the archived bytes").unwrap();
        assert!(matches!(
            store.load_events(Some("TOKEN"), None, None),
            Err(ArchiveError::Manifest(ManifestError::ChecksumMismatch { .. }))
        ));
    }
}

#[cfg(test)]
mod benchmark {
    use super::*;

    /// Benchmark for issue #48: a single-asset ledger-range read through the manifest should be well over 10x
    /// faster than reading every archived object. Ignored by default because it writes a large archive. Run with
    /// `cargo test -p api archive_range_read_beats_full_scan -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark: writes a large archive and prints timings"]
    fn archive_range_read_beats_full_scan() {
        use std::time::Instant;
        let root = std::env::temp_dir().join(format!("tessera-archive-bench-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = ArchiveStore::new(&root);

        // 40 assets, 100 ledger buckets each, 50 events per bucket.
        let mut events = Vec::new();
        let mut id = 0u64;
        for asset in 0..40u32 {
            for bucket in 0..100u32 {
                for i in 0..50u32 {
                    id += 1;
                    events.push(Event {
                        id,
                        contract: format!("ASSET{asset}"),
                        event_type: "transfer".to_string(),
                        ledger: bucket * manifest::LEDGER_BUCKET_SIZE + i,
                        timestamp: None,
                        data: serde_json::json!({ "amount": "1" }),
                    });
                }
            }
        }
        for asset in 0..40u32 {
            store.archive_events(&format!("ASSET{asset}"), &events).unwrap();
        }

        let ranged = Instant::now();
        let subset = store.load_events(Some("ASSET7"), Some(5_000), Some("transfer")).unwrap();
        let ranged_time = ranged.elapsed();

        let full = Instant::now();
        let all = store.load_events(None, None, None).unwrap();
        let full_time = full.elapsed();

        println!("ranged read: {ranged_time:?} ({} events); full scan: {full_time:?} ({} events)", subset.len(), all.len());
        assert!(full_time.as_secs_f64() > 10.0 * ranged_time.as_secs_f64(), "expected >10x speedup");
        let _ = fs::remove_dir_all(&root);
    }
}
