//! Partitioned archive manifest for historical ledger data (issue #48).
//!
//! Archived Parquet files are partitioned by `(asset_id, ledger_bucket)`. Each file is described by a manifest
//! entry carrying its ledger range, the event types it contains, its row count and its SHA-256 digest. Queries
//! prune files from the manifest alone, so a file that cannot match `at_ledger` or `event_type` is never opened.
//! The manifest is the transactional record of what was archived: an entry is added only after its file is
//! committed, and a file is served only after its digest matches the entry.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

/// Ledgers per partition bucket. A bucket is the unit of pruning for `at_ledger` queries.
pub const LEDGER_BUCKET_SIZE: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManifestEntry {
    pub object_key: String,
    pub asset_id: String,
    pub ledger_bucket: u32,
    pub min_ledger: u32,
    pub max_ledger: u32,
    pub event_types: BTreeSet<String>,
    pub row_count: u64,
    /// Lowercase hex SHA-256 of the file's stored bytes (after ZSTD compression).
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The entry's ledger range does not fall inside its ledger bucket.
    RangeOutsideBucket { object_key: String },
    /// An entry with the same object key is already committed.
    DuplicateObject { object_key: String },
    /// A pruned partition is not present in the object store.
    MissingObject { object_key: String },
    /// The object bytes do not match the recorded digest. The file must not be served.
    ChecksumMismatch { object_key: String },
}

/// Ledger bucket that contains `ledger`.
pub fn ledger_bucket(ledger: u32) -> u32 {
    ledger / LEDGER_BUCKET_SIZE
}

/// Object key for a partition: `archive/<asset>/<bucket>/<start>-<end>.parquet.zst`.
pub fn partition_object_key(asset_id: &str, bucket: u32, min_ledger: u32, max_ledger: u32) -> String {
    let asset: String = asset_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c.to_ascii_lowercase() } else { '-' })
        .collect();
    format!("archive/{asset}/{bucket:08}/{min_ledger:010}-{max_ledger:010}.parquet.zst")
}

impl Manifest {
    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    /// Commits an entry. Refuses ranges outside their bucket and duplicate object keys.
    pub fn commit(&mut self, entry: ManifestEntry) -> Result<(), ManifestError> {
        let bucket_start = entry.ledger_bucket.saturating_mul(LEDGER_BUCKET_SIZE);
        let bucket_end = bucket_start.saturating_add(LEDGER_BUCKET_SIZE - 1);
        if entry.min_ledger > entry.max_ledger || entry.min_ledger < bucket_start || entry.max_ledger > bucket_end {
            return Err(ManifestError::RangeOutsideBucket { object_key: entry.object_key });
        }
        if self.entries.iter().any(|e| e.object_key == entry.object_key) {
            return Err(ManifestError::DuplicateObject { object_key: entry.object_key });
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Entries that can contain rows matching the predicates. Each `None` predicate matches everything.
    /// Pruning uses the manifest alone, so no file outside the result is read.
    pub fn prune(&self, asset_id: Option<&str>, at_ledger: Option<u32>, event_type: Option<&str>) -> Vec<&ManifestEntry> {
        self.entries
            .iter()
            .filter(|e| asset_id.map_or(true, |a| e.asset_id == a))
            .filter(|e| at_ledger.map_or(true, |l| l >= e.min_ledger && l <= e.max_ledger))
            .filter(|e| event_type.map_or(true, |t| e.event_types.contains(t)))
            .collect()
    }

    /// Digest over every committed entry, in key order. Callers store it beside the manifest so a
    /// tampered or truncated manifest is detected before any object is served.
    pub fn digest(&self) -> String {
        let mut sorted: Vec<&ManifestEntry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| a.object_key.cmp(&b.object_key));
        let mut hasher = Sha256::new();
        for e in sorted {
            let events: Vec<&str> = e.event_types.iter().map(String::as_str).collect();
            hasher.update(format!(
                "{}|{}|{}|{}|{}|{}|{}\n",
                e.object_key,
                e.asset_id,
                e.min_ledger,
                e.max_ledger,
                e.row_count,
                e.sha256,
                events.join(",")
            ));
        }
        hex::encode(hasher.finalize())
    }
}

/// Verifies that `stored_bytes` match the entry's digest before the object is served (presigned URLs are
/// issued only after this check passes).
pub fn verify_object(entry: &ManifestEntry, stored_bytes: &[u8]) -> Result<(), ManifestError> {
    let actual = hex::encode(Sha256::digest(stored_bytes));
    if actual.eq_ignore_ascii_case(&entry.sha256) {
        Ok(())
    } else {
        Err(ManifestError::ChecksumMismatch { object_key: entry.object_key.clone() })
    }
}

/// Source of archived object bytes (object storage in production, a map in tests).
pub trait ArchiveReader {
    fn read(&self, object_key: &str) -> Option<Vec<u8>>;
}

/// A partition whose bytes were read and checked against its manifest digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPartition {
    pub object_key: String,
    pub bytes: Vec<u8>,
}

/// Prunes the manifest for the query, then reads only the surviving partitions and verifies each one. A
/// partition that is missing or fails its digest is an error: it is never served silently.
pub fn load_pruned(
    manifest: &Manifest,
    reader: &dyn ArchiveReader,
    asset_id: Option<&str>,
    at_ledger: Option<u32>,
    event_type: Option<&str>,
) -> Result<Vec<VerifiedPartition>, ManifestError> {
    let mut out = Vec::new();
    for entry in manifest.prune(asset_id, at_ledger, event_type) {
        let bytes = reader
            .read(&entry.object_key)
            .ok_or_else(|| ManifestError::MissingObject { object_key: entry.object_key.clone() })?;
        verify_object(entry, &bytes)?;
        out.push(VerifiedPartition { object_key: entry.object_key.clone(), bytes });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MapReader(BTreeMap<String, Vec<u8>>);
    impl ArchiveReader for MapReader {
        fn read(&self, key: &str) -> Option<Vec<u8>> {
            self.0.get(key).cloned()
        }
    }

    #[test]
    fn load_pruned_reads_only_matching_partitions_and_verifies_them() {
        let a = b"usd-bytes".to_vec();
        let b = b"eur-bytes".to_vec();
        let mut m = Manifest::default();
        let ea = entry("usd", 10_000, 10_500, &["transfer"], &hex::encode(Sha256::digest(&a)));
        let eb = entry("eur", 10_000, 10_500, &["transfer"], &hex::encode(Sha256::digest(&b)));
        let key_a = ea.object_key.clone();
        m.commit(ea).unwrap();
        m.commit(eb).unwrap();
        let reader = MapReader(BTreeMap::from([(key_a.clone(), a.clone()), (m.entries()[1].object_key.clone(), b)]));
        let loaded = load_pruned(&m, &reader, Some("usd"), None, None).unwrap();
        assert_eq!(loaded, vec![VerifiedPartition { object_key: key_a, bytes: a }]);
    }

    #[test]
    fn load_pruned_refuses_a_missing_partition() {
        let mut m = Manifest::default();
        m.commit(entry("usd", 10_000, 10_500, &[], "aa")).unwrap();
        let reader = MapReader(BTreeMap::new());
        assert!(matches!(load_pruned(&m, &reader, None, None, None), Err(ManifestError::MissingObject { .. })));
    }

    fn entry(asset: &str, min: u32, max: u32, events: &[&str], sha: &str) -> ManifestEntry {
        let bucket = ledger_bucket(min);
        ManifestEntry {
            object_key: partition_object_key(asset, bucket, min, max),
            asset_id: asset.to_string(),
            ledger_bucket: bucket,
            min_ledger: min,
            max_ledger: max,
            event_types: events.iter().map(|s| s.to_string()).collect(),
            row_count: 1,
            sha256: sha.to_string(),
        }
    }

    #[test]
    fn prunes_by_asset_ledger_and_event_type() {
        let mut m = Manifest::default();
        m.commit(entry("usd", 10_000, 10_500, &["transfer"], "aa")).unwrap();
        m.commit(entry("usd", 20_000, 20_500, &["mint"], "bb")).unwrap();
        m.commit(entry("eur", 10_000, 10_500, &["transfer"], "cc")).unwrap();

        assert_eq!(m.prune(Some("usd"), None, None).len(), 2);
        assert_eq!(m.prune(Some("usd"), Some(10_250), None).len(), 1);
        assert_eq!(m.prune(None, None, Some("mint")).len(), 1);
        assert!(m.prune(Some("usd"), Some(30_000), None).is_empty());
    }

    #[test]
    fn refuses_bad_ranges_and_duplicates() {
        let mut m = Manifest::default();
        let mut bad = entry("usd", 10_000, 10_500, &[], "aa");
        bad.max_ledger = 20_500;
        assert!(matches!(m.commit(bad), Err(ManifestError::RangeOutsideBucket { .. })));
        m.commit(entry("usd", 10_000, 10_500, &[], "aa")).unwrap();
        assert!(matches!(
            m.commit(entry("usd", 10_000, 10_500, &[], "aa")),
            Err(ManifestError::DuplicateObject { .. })
        ));
    }

    #[test]
    fn verifies_object_digest() {
        let bytes = b"compressed-parquet";
        let good = entry("usd", 10_000, 10_500, &[], &hex::encode(Sha256::digest(bytes)));
        assert!(verify_object(&good, bytes).is_ok());
        assert!(matches!(verify_object(&good, b"tampered"), Err(ManifestError::ChecksumMismatch { .. })));
    }

    #[test]
    fn digest_changes_when_an_entry_changes() {
        let mut a = Manifest::default();
        a.commit(entry("usd", 10_000, 10_500, &["transfer"], "aa")).unwrap();
        let mut b = Manifest::default();
        b.commit(entry("usd", 10_000, 10_500, &["transfer"], "ab")).unwrap();
        assert_ne!(a.digest(), b.digest());
    }
}
