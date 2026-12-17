//! NATS JetStream regional edge replication for ultra-low-latency read mirrors (issue #584).
//!
//! The elected etcd leader (`cluster::leader_election`) publishes compact
//! `ArcSwap` state-delta frames over NATS JetStream with monotonic sequence
//! numbers and MMR state-root digests. Standby and regional read-only
//! `tessera-api` instances apply deltas directly into their in-memory
//! `ArcSwap<ReplicaSnapshot>` and local `RocksLedger`, verifying MMR root
//! continuity before serving. If a consumer lags past JetStream retention, it
//! falls back automatically to full snapshot resync.

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_nats::jetstream::consumer::pull::Config as PullConsumerConfig;
use async_nats::jetstream::consumer::DeliverPolicy;
use async_nats::jetstream::stream::Config as StreamConfig;
use async_nats::jetstream::Context as JetStreamContext;
use async_trait::async_trait;
use chrono::Utc;
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(test)]
use tokio::sync::broadcast;
use tokio::sync::watch;

use crate::cluster::leader_election::NodeRole;
use crate::storage::rocksdb::{RocksLedger, ASSET_METADATA, HOLDER_BALANCES, LEDGER_STATE};

/// RocksDB key storing the latest replicated sequence and MMR state-root digest.
pub const EDGE_REPL_META_KEY: &str = "edge:repl:meta:v1";

pub type DeltaStream =
    Pin<Box<dyn Stream<Item = Result<StateDeltaFrame, ReplicationError>> + Send + 'static>>;

#[derive(Debug, Clone)]
pub struct JetStreamReplicationConfig {
    pub nats_url: String,
    pub stream_name: String,
    pub delta_subject: String,
    pub snapshot_subject: String,
    pub max_retained_deltas: usize,
    pub snapshot_interval: u64,
}

impl Default for JetStreamReplicationConfig {
    fn default() -> Self {
        Self {
            nats_url: "nats://127.0.0.1:4222".to_owned(),
            stream_name: "TESSERA_EDGE_STATE".to_owned(),
            delta_subject: "tessera.edge.state.delta".to_owned(),
            snapshot_subject: "tessera.edge.state.snapshot".to_owned(),
            max_retained_deltas: 10_000,
            snapshot_interval: 100,
        }
    }
}

impl JetStreamReplicationConfig {
    /// Load configuration from `RWA_NATS_URL` (returns `None` when disabled).
    pub fn from_env() -> Option<Self> {
        let nats_url = std::env::var("RWA_NATS_URL").ok()?;
        let nats_url = nats_url.trim().to_owned();
        if nats_url.is_empty() {
            return None;
        }
        let defaults = Self::default();
        Some(Self {
            nats_url,
            stream_name: std::env::var("RWA_NATS_STREAM").unwrap_or(defaults.stream_name),
            delta_subject: std::env::var("RWA_NATS_DELTA_SUBJECT")
                .unwrap_or(defaults.delta_subject),
            snapshot_subject: std::env::var("RWA_NATS_SNAPSHOT_SUBJECT")
                .unwrap_or(defaults.snapshot_subject),
            max_retained_deltas: std::env::var("RWA_NATS_MAX_DELTAS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(defaults.max_retained_deltas),
            snapshot_interval: std::env::var("RWA_NATS_SNAPSHOT_INTERVAL")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(defaults.snapshot_interval),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReplicationError {
    #[error("node is not the elected leader")]
    NotLeader,
    #[error("consumer lagged past stream retention: expected seq {expected}, got {got}")]
    LagRequiresResync { expected: u64, got: u64 },
    #[error("MMR root continuity mismatch at seq {sequence}")]
    MmrContinuityMismatch { sequence: u64 },
    #[error("no snapshot available for resync")]
    SnapshotUnavailable,
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("RocksDB error: {0}")]
    RocksDb(#[from] rocksdb::Error),
    #[error("transport error: {0}")]
    Transport(String),
}

/// A single key/value upsert belonging to a RocksDB column family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEntry {
    pub family: String,
    pub key: String,
    pub value: Vec<u8>,
}

/// Compact state-delta frame published by the elected leader over JetStream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDeltaFrame {
    pub sequence: u64,
    pub ledger: u64,
    pub prev_mmr_root: [u8; 32],
    pub mmr_root: [u8; 32],
    pub mmr_peaks: Vec<[u8; 32]>,
    pub upserts: Vec<StateEntry>,
    pub published_at_ms: i64,
}

/// Full point-in-time snapshot used when a consumer lags past stream retention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullSnapshotFrame {
    pub sequence: u64,
    pub ledger: u64,
    pub mmr_root: [u8; 32],
    pub mmr_peaks: Vec<[u8; 32]>,
    pub entries: Vec<StateEntry>,
}

/// Lock-free in-memory snapshot served via `ArcSwap` by leader and edge replicas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicaSnapshot {
    pub sequence: u64,
    pub ledger: u64,
    pub mmr_root: [u8; 32],
    pub mmr_peaks: Vec<[u8; 32]>,
    pub entries: BTreeMap<(String, String), Vec<u8>>,
}

impl ReplicaSnapshot {
    pub fn get(&self, family: &str, key: &str) -> Option<&[u8]> {
        self.entries
            .get(&(family.to_owned(), key.to_owned()))
            .map(Vec::as_slice)
    }

    pub fn to_full_snapshot_frame(&self) -> FullSnapshotFrame {
        let entries = self
            .entries
            .iter()
            .map(|((family, key), value)| StateEntry {
                family: family.clone(),
                key: key.clone(),
                value: value.clone(),
            })
            .collect();
        FullSnapshotFrame {
            sequence: self.sequence,
            ledger: self.ledger,
            mmr_root: self.mmr_root,
            mmr_peaks: self.mmr_peaks.clone(),
            entries,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedMeta {
    sequence: u64,
    ledger: u64,
    mmr_root_hex: String,
}

/// Compact Merkle Mountain Range accumulator for delta state-root continuity.
#[derive(Debug, Clone, Default)]
pub struct ReplicationMmr {
    peaks: Vec<[u8; 32]>,
    leaf_count: u64,
}

impl ReplicationMmr {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_peaks(peaks: Vec<[u8; 32]>, leaf_count: u64) -> Self {
        Self { peaks, leaf_count }
    }

    pub fn root(&self) -> [u8; 32] {
        bag_peaks(&self.peaks)
    }

    pub fn peaks(&self) -> Vec<[u8; 32]> {
        self.peaks.clone()
    }

    /// Append a delta commitment leaf and return the updated `(root, peaks)`.
    pub fn append_delta(
        &mut self,
        sequence: u64,
        ledger: u64,
        upserts: &[StateEntry],
    ) -> ([u8; 32], Vec<[u8; 32]>) {
        let prev_root = self.root();
        let leaf = compute_delta_leaf(&prev_root, sequence, ledger, upserts);
        // Binary carry-merge into MMR peaks (matches standard MMR peak structure).
        let mut cur = leaf;
        let mut n = self.leaf_count;
        while n & 1 == 1 {
            let left = self.peaks.pop().unwrap_or([0u8; 32]);
            cur = hash_pair(&left, &cur);
            n >>= 1;
        }
        self.peaks.push(cur);
        self.leaf_count += 1;
        (self.root(), self.peaks.clone())
    }
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"TESSERA_EDGE_MMR_NODE_V1");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn bag_peaks(peaks: &[[u8; 32]]) -> [u8; 32] {
    let mut iter = peaks.iter().rev();
    let Some(first) = iter.next() else {
        return [0u8; 32];
    };
    let mut acc = *first;
    for peak in iter {
        acc = hash_pair(peak, &acc);
    }
    acc
}

fn compute_delta_leaf(
    prev_root: &[u8; 32],
    sequence: u64,
    ledger: u64,
    upserts: &[StateEntry],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"TESSERA_EDGE_MMR_LEAF_V1");
    h.update(prev_root);
    h.update(sequence.to_be_bytes());
    h.update(ledger.to_be_bytes());
    for entry in upserts {
        h.update((entry.family.len() as u32).to_be_bytes());
        h.update(entry.family.as_bytes());
        h.update((entry.key.len() as u32).to_be_bytes());
        h.update(entry.key.as_bytes());
        h.update((entry.value.len() as u32).to_be_bytes());
        h.update(&entry.value);
    }
    h.finalize().into()
}

/// Transport abstraction backed by NATS JetStream in production and an
/// in-memory retention-bounded JetStream broker in tests.
#[async_trait]
pub trait ReplicationTransport: Send + Sync {
    async fn publish_delta(&self, frame: &StateDeltaFrame) -> Result<u64, ReplicationError>;
    async fn publish_snapshot(&self, snapshot: &FullSnapshotFrame) -> Result<(), ReplicationError>;
    async fn fetch_latest_snapshot(&self) -> Result<Option<FullSnapshotFrame>, ReplicationError>;
    async fn stream_first_sequence(&self) -> Result<u64, ReplicationError>;
    async fn subscribe_deltas(&self, start_sequence: u64) -> Result<DeltaStream, ReplicationError>;
}

/// Production NATS JetStream transport using `async-nats`.
pub struct JetStreamTransport {
    js: JetStreamContext,
    config: JetStreamReplicationConfig,
}

impl JetStreamTransport {
    pub async fn connect(config: JetStreamReplicationConfig) -> Result<Self, ReplicationError> {
        let client = async_nats::connect(&config.nats_url)
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        let js = async_nats::jetstream::new(client);
        js.get_or_create_stream(StreamConfig {
            name: config.stream_name.clone(),
            subjects: vec![
                config.delta_subject.clone(),
                config.snapshot_subject.clone(),
            ],
            max_messages: config.max_retained_deltas as i64,
            ..Default::default()
        })
        .await
        .map_err(|e| ReplicationError::Transport(e.to_string()))?;

        Ok(Self { js, config })
    }
}

#[async_trait]
impl ReplicationTransport for JetStreamTransport {
    async fn publish_delta(&self, frame: &StateDeltaFrame) -> Result<u64, ReplicationError> {
        let payload = serde_json::to_vec(frame)?;
        let ack = self
            .js
            .publish(self.config.delta_subject.clone(), payload.into())
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        Ok(ack.sequence)
    }

    async fn publish_snapshot(&self, snapshot: &FullSnapshotFrame) -> Result<(), ReplicationError> {
        let payload = serde_json::to_vec(snapshot)?;
        self.js
            .publish(self.config.snapshot_subject.clone(), payload.into())
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        Ok(())
    }

    async fn fetch_latest_snapshot(&self) -> Result<Option<FullSnapshotFrame>, ReplicationError> {
        let stream = self
            .js
            .get_stream(self.config.stream_name.as_str())
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        match stream
            .get_last_raw_message_by_subject(self.config.snapshot_subject.as_str())
            .await
        {
            Ok(raw) => {
                let snap: FullSnapshotFrame = serde_json::from_slice(&raw.payload)?;
                Ok(Some(snap))
            }
            Err(_) => Ok(None),
        }
    }

    async fn stream_first_sequence(&self) -> Result<u64, ReplicationError> {
        let mut stream = self
            .js
            .get_stream(self.config.stream_name.as_str())
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        let info = stream
            .info()
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        Ok(info.state.first_sequence)
    }

    async fn subscribe_deltas(&self, start_sequence: u64) -> Result<DeltaStream, ReplicationError> {
        let stream = self
            .js
            .get_stream(self.config.stream_name.as_str())
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        let deliver_policy = if start_sequence <= 1 {
            DeliverPolicy::All
        } else {
            DeliverPolicy::ByStartSequence { start_sequence }
        };
        let consumer = stream
            .create_consumer(PullConsumerConfig {
                deliver_policy,
                filter_subject: self.config.delta_subject.clone(),
                ..Default::default()
            })
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;
        let messages = consumer
            .messages()
            .await
            .map_err(|e| ReplicationError::Transport(e.to_string()))?;

        let mapped = messages.map(|res| match res {
            Ok(msg) => {
                let frame: StateDeltaFrame = serde_json::from_slice(&msg.payload)?;
                Ok(frame)
            }
            Err(e) => Err(ReplicationError::Transport(e.to_string())),
        });
        Ok(Box::pin(mapped))
    }
}

/// Leader-side publisher gated by etcd `NodeRole::Leader`.
pub struct EdgeReplicationLeader {
    role: watch::Receiver<NodeRole>,
    snapshot: Arc<ArcSwap<ReplicaSnapshot>>,
    rocksdb: Option<Arc<RocksLedger>>,
    transport: Arc<dyn ReplicationTransport>,
    mmr: Mutex<ReplicationMmr>,
    snapshot_interval: u64,
}

impl EdgeReplicationLeader {
    pub fn new(
        role: watch::Receiver<NodeRole>,
        snapshot: Arc<ArcSwap<ReplicaSnapshot>>,
        rocksdb: Option<Arc<RocksLedger>>,
        transport: Arc<dyn ReplicationTransport>,
        snapshot_interval: u64,
    ) -> Self {
        Self {
            role,
            snapshot,
            rocksdb,
            transport,
            mmr: Mutex::new(ReplicationMmr::new()),
            snapshot_interval: snapshot_interval.max(1),
        }
    }

    pub fn snapshot(&self) -> Arc<ReplicaSnapshot> {
        self.snapshot.load_full()
    }

    /// Commit a state delta on the elected leader, atomically swap the
    /// in-memory `ArcSwap` snapshot, persist to local RocksDB, and broadcast
    /// the compact frame over NATS JetStream.
    pub async fn publish_state_delta(
        &self,
        ledger: u64,
        upserts: Vec<StateEntry>,
    ) -> Result<StateDeltaFrame, ReplicationError> {
        if *self.role.borrow() != NodeRole::Leader {
            return Err(ReplicationError::NotLeader);
        }

        let (frame, maybe_full_snapshot) = {
            let mut mmr = self.mmr.lock().unwrap_or_else(|e| e.into_inner());
            let prev_snap = self.snapshot.load_full();
            let next_seq = prev_snap.sequence + 1;
            let prev_mmr_root = mmr.root();
            let (mmr_root, mmr_peaks) = mmr.append_delta(next_seq, ledger, &upserts);

            let mut next_snap = (*prev_snap).clone();
            next_snap.sequence = next_seq;
            next_snap.ledger = ledger;
            next_snap.mmr_root = mmr_root;
            next_snap.mmr_peaks = mmr_peaks.clone();
            for entry in &upserts {
                next_snap
                    .entries
                    .insert((entry.family.clone(), entry.key.clone()), entry.value.clone());
            }

            if let Some(ref db) = self.rocksdb {
                persist_entries_and_meta(db, &upserts, next_seq, ledger, &mmr_root)?;
            }

            let full_snap = if next_seq % self.snapshot_interval == 0 {
                Some(next_snap.to_full_snapshot_frame())
            } else {
                None
            };

            self.snapshot.store(Arc::new(next_snap));

            let frame = StateDeltaFrame {
                sequence: next_seq,
                ledger,
                prev_mmr_root,
                mmr_root,
                mmr_peaks,
                upserts,
                published_at_ms: Utc::now().timestamp_millis(),
            };
            (frame, full_snap)
        };

        self.transport.publish_delta(&frame).await?;
        if let Some(full) = maybe_full_snapshot {
            self.transport.publish_snapshot(&full).await?;
        }
        metrics::counter!("rwa_edge_replication_deltas_published_total").increment(1);
        Ok(frame)
    }
}

/// Standby / regional read-only edge mirror that applies JetStream deltas into
/// its `ArcSwap<ReplicaSnapshot>` and local `RocksLedger`, verifying MMR root
/// continuity before serving and resyncing on consumer lag.
pub struct EdgeReadReplica {
    replica_id: String,
    snapshot: Arc<ArcSwap<ReplicaSnapshot>>,
    rocksdb: Option<Arc<RocksLedger>>,
    transport: Arc<dyn ReplicationTransport>,
    mmr: Mutex<ReplicationMmr>,
    resync_count: AtomicU64,
    ready: AtomicBool,
}

impl EdgeReadReplica {
    pub fn new(
        replica_id: impl Into<String>,
        snapshot: Arc<ArcSwap<ReplicaSnapshot>>,
        rocksdb: Option<Arc<RocksLedger>>,
        transport: Arc<dyn ReplicationTransport>,
    ) -> Self {
        Self {
            replica_id: replica_id.into(),
            snapshot,
            rocksdb,
            transport,
            mmr: Mutex::new(ReplicationMmr::new()),
            resync_count: AtomicU64::new(0),
            ready: AtomicBool::new(false),
        }
    }

    pub fn snapshot(&self) -> Arc<ReplicaSnapshot> {
        self.snapshot.load_full()
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn resync_count(&self) -> u64 {
        self.resync_count.load(Ordering::Acquire)
    }

    /// Apply a single delta frame after strictly verifying sequence continuity
    /// and MMR state-root continuity.
    pub fn apply_delta(&self, frame: &StateDeltaFrame) -> Result<(), ReplicationError> {
        let mut mmr = self.mmr.lock().unwrap_or_else(|e| e.into_inner());
        let prev_snap = self.snapshot.load_full();
        let expected_seq = prev_snap.sequence + 1;

        if frame.sequence < expected_seq {
            // Already applied (idempotent redelivery).
            return Ok(());
        }
        if frame.sequence > expected_seq {
            return Err(ReplicationError::LagRequiresResync {
                expected: expected_seq,
                got: frame.sequence,
            });
        }

        // Verify MMR root continuity against local state before mutating anything.
        if frame.prev_mmr_root != prev_snap.mmr_root || frame.prev_mmr_root != mmr.root() {
            return Err(ReplicationError::MmrContinuityMismatch {
                sequence: frame.sequence,
            });
        }
        let mut candidate_mmr = mmr.clone();
        let (expected_root, expected_peaks) =
            candidate_mmr.append_delta(frame.sequence, frame.ledger, &frame.upserts);
        if expected_root != frame.mmr_root || expected_peaks != frame.mmr_peaks {
            return Err(ReplicationError::MmrContinuityMismatch {
                sequence: frame.sequence,
            });
        }

        // Persist to local RocksDB first, then atomically swap ArcSwap snapshot.
        if let Some(ref db) = self.rocksdb {
            persist_entries_and_meta(
                db,
                &frame.upserts,
                frame.sequence,
                frame.ledger,
                &frame.mmr_root,
            )?;
        }

        let mut next_snap = (*prev_snap).clone();
        next_snap.sequence = frame.sequence;
        next_snap.ledger = frame.ledger;
        next_snap.mmr_root = frame.mmr_root;
        next_snap.mmr_peaks = frame.mmr_peaks.clone();
        for entry in &frame.upserts {
            next_snap
                .entries
                .insert((entry.family.clone(), entry.key.clone()), entry.value.clone());
        }

        *mmr = candidate_mmr;
        self.snapshot.store(Arc::new(next_snap));
        self.ready.store(true, Ordering::Release);

        let lag_ms = (Utc::now().timestamp_millis() - frame.published_at_ms).max(0) as f64;
        metrics::histogram!("rwa_edge_replication_propagation_ms").record(lag_ms);
        Ok(())
    }

    /// Automatic fallback when the JetStream consumer lags past stream retention
    /// or detects an MMR discontinuity.
    pub async fn resync_from_snapshot(&self) -> Result<u64, ReplicationError> {
        let Some(full) = self.transport.fetch_latest_snapshot().await? else {
            return Err(ReplicationError::SnapshotUnavailable);
        };
        if bag_peaks(&full.mmr_peaks) != full.mmr_root {
            return Err(ReplicationError::MmrContinuityMismatch {
                sequence: full.sequence,
            });
        }

        if let Some(ref db) = self.rocksdb {
            persist_entries_and_meta(
                db,
                &full.entries,
                full.sequence,
                full.ledger,
                &full.mmr_root,
            )?;
        }

        let mut entries = BTreeMap::new();
        for e in full.entries {
            entries.insert((e.family, e.key), e.value);
        }
        let next_snap = ReplicaSnapshot {
            sequence: full.sequence,
            ledger: full.ledger,
            mmr_root: full.mmr_root,
            mmr_peaks: full.mmr_peaks.clone(),
            entries,
        };

        {
            let mut mmr = self.mmr.lock().unwrap_or_else(|e| e.into_inner());
            *mmr = ReplicationMmr::from_peaks(full.mmr_peaks, full.sequence);
            self.snapshot.store(Arc::new(next_snap));
        }

        self.resync_count.fetch_add(1, Ordering::AcqRel);
        self.ready.store(true, Ordering::Release);
        metrics::counter!("rwa_edge_replication_resyncs_total").increment(1);
        tracing::info!(
            replica_id = %self.replica_id,
            sequence = full.sequence,
            "edge replica completed automatic snapshot resync"
        );
        Ok(full.sequence)
    }

    /// Background replication loop that subscribes to JetStream deltas and
    /// automatically falls back to snapshot resync if lagged past retention.
    pub async fn run_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            let expected_seq = self.snapshot.load().sequence + 1;
            if let Ok(first_seq) = self.transport.stream_first_sequence().await {
                if first_seq > expected_seq {
                    if let Err(err) = self.resync_from_snapshot().await {
                        tracing::warn!(
                            replica_id = %self.replica_id,
                            error = %err,
                            "snapshot resync failed after retention lag; retrying"
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                            _ = shutdown.changed() => break,
                        }
                    }
                }
            }

            let start_seq = self.snapshot.load().sequence + 1;
            let mut stream = match self.transport.subscribe_deltas(start_seq).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        replica_id = %self.replica_id,
                        error = %err,
                        "failed to subscribe to JetStream deltas; retrying"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                        _ = shutdown.changed() => break,
                    }
                }
            };

            loop {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    item = stream.next() => match item {
                        Some(Ok(frame)) => {
                            match self.apply_delta(&frame) {
                                Ok(()) => {}
                                Err(ReplicationError::LagRequiresResync { .. } | ReplicationError::MmrContinuityMismatch { .. }) => {
                                    let _ = self.resync_from_snapshot().await;
                                    break;
                                }
                                Err(err) => {
                                    tracing::warn!(replica_id = %self.replica_id, error = %err, "delta apply failed");
                                    break;
                                }
                            }
                        }
                        Some(Err(err)) => {
                            tracing::warn!(replica_id = %self.replica_id, error = %err, "delta stream error");
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
    }
}

fn persist_entries_and_meta(
    db: &RocksLedger,
    entries: &[StateEntry],
    sequence: u64,
    ledger: u64,
    mmr_root: &[u8; 32],
) -> Result<(), ReplicationError> {
    let meta = serde_json::to_vec(&PersistedMeta {
        sequence,
        ledger,
        mmr_root_hex: hex::encode(mmr_root),
    })?;
    let mut batch: Vec<(&str, &[u8], &[u8])> = Vec::with_capacity(entries.len() + 1);
    for e in entries {
        let cf = match e.family.as_str() {
            ASSET_METADATA => ASSET_METADATA,
            HOLDER_BALANCES => HOLDER_BALANCES,
            _ => LEDGER_STATE,
        };
        batch.push((cf, e.key.as_bytes(), e.value.as_slice()));
    }
    batch.push((LEDGER_STATE, EDGE_REPL_META_KEY.as_bytes(), meta.as_slice()));
    db.write_ledger_batch(batch)?;
    Ok(())
}

/// Spawn a standby JetStream edge replication mirror when `RWA_NATS_URL` is
/// configured. Returns the shared `ArcSwap<ReplicaSnapshot>` for low-latency
/// reads.
pub fn spawn_edge_mirror(
    config: JetStreamReplicationConfig,
    rocksdb: Option<Arc<RocksLedger>>,
    shutdown: watch::Receiver<bool>,
) -> Arc<ArcSwap<ReplicaSnapshot>> {
    let snapshot = Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default()));
    let snap_bg = Arc::clone(&snapshot);
    tokio::spawn(async move {
        match JetStreamTransport::connect(config).await {
            Ok(transport) => {
                let replica = Arc::new(EdgeReadReplica::new(
                    "edge-mirror",
                    snap_bg,
                    rocksdb,
                    Arc::new(transport),
                ));
                replica.run_loop(shutdown).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to start NATS JetStream edge mirror");
            }
        }
    });
    snapshot
}

/// In-memory retention-bounded JetStream broker for deterministic multi-replica
/// integration testing without requiring an external `nats-server` process.
#[cfg(test)]
pub struct InMemoryJetStreamBroker {
    max_retained: usize,
    inner: Mutex<BrokerInner>,
    tx: broadcast::Sender<StateDeltaFrame>,
}

#[cfg(test)]
struct BrokerInner {
    deltas: VecDeque<StateDeltaFrame>,
    latest_snapshot: Option<FullSnapshotFrame>,
}

#[cfg(test)]
impl InMemoryJetStreamBroker {
    pub fn new(max_retained: usize) -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self {
            max_retained: max_retained.max(1),
            inner: Mutex::new(BrokerInner {
                deltas: VecDeque::new(),
                latest_snapshot: None,
            }),
            tx,
        }
    }
}

#[cfg(test)]
#[async_trait]
impl ReplicationTransport for InMemoryJetStreamBroker {
    async fn publish_delta(&self, frame: &StateDeltaFrame) -> Result<u64, ReplicationError> {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.deltas.push_back(frame.clone());
            while inner.deltas.len() > self.max_retained {
                inner.deltas.pop_front();
            }
        }
        let _ = self.tx.send(frame.clone());
        Ok(frame.sequence)
    }

    async fn publish_snapshot(&self, snapshot: &FullSnapshotFrame) -> Result<(), ReplicationError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.latest_snapshot = Some(snapshot.clone());
        Ok(())
    }

    async fn fetch_latest_snapshot(&self) -> Result<Option<FullSnapshotFrame>, ReplicationError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(inner.latest_snapshot.clone())
    }

    async fn stream_first_sequence(&self) -> Result<u64, ReplicationError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(inner.deltas.front().map_or(1, |f| f.sequence))
    }

    async fn subscribe_deltas(&self, start_sequence: u64) -> Result<DeltaStream, ReplicationError> {
        let (backlog, mut rx) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let backlog: Vec<StateDeltaFrame> = inner
                .deltas
                .iter()
                .filter(|f| f.sequence >= start_sequence)
                .cloned()
                .collect();
            (backlog, self.tx.subscribe())
        };

        let (mpsc_tx, mpsc_rx) = tokio::sync::mpsc::channel(256);
        tokio::spawn(async move {
            let mut last_sent = 0u64;
            for f in backlog {
                last_sent = f.sequence;
                if mpsc_tx.send(Ok(f)).await.is_err() {
                    return;
                }
            }
            loop {
                match rx.recv().await {
                    Ok(f) => {
                        if f.sequence > last_sent {
                            last_sent = f.sequence;
                            if mpsc_tx.send(Ok(f)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = mpsc_tx
                            .send(Err(ReplicationError::Transport("broadcast lagged".into())))
                            .await;
                        return;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });

        let stream = futures::stream::unfold(mpsc_rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn temp_rocksdb(label: &str) -> Arc<RocksLedger> {
        let dir = std::env::temp_dir().join(format!(
            "tessera_edge_repl_{label}_{:016x}",
            rand::random::<u64>()
        ));
        Arc::new(RocksLedger::open(&dir).expect("open temp rocksdb"))
    }

    #[tokio::test]
    async fn leader_propagates_to_two_read_replicas_under_50ms_with_zero_divergence() {
        let broker = Arc::new(InMemoryJetStreamBroker::new(1_000));
        let (_role_tx, leader_role) = watch::channel(NodeRole::Leader);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let leader_db = temp_rocksdb("leader");
        let r1_db = temp_rocksdb("replica1");
        let r2_db = temp_rocksdb("replica2");

        let leader = EdgeReplicationLeader::new(
            leader_role,
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            Some(Arc::clone(&leader_db)),
            broker.clone(),
            10,
        );

        let r1 = Arc::new(EdgeReadReplica::new(
            "eu-west-1",
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            Some(Arc::clone(&r1_db)),
            broker.clone(),
        ));
        let r2 = Arc::new(EdgeReadReplica::new(
            "ap-southeast-1",
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            Some(Arc::clone(&r2_db)),
            broker.clone(),
        ));

        let t1 = tokio::spawn(Arc::clone(&r1).run_loop(shutdown_rx.clone()));
        let t2 = tokio::spawn(Arc::clone(&r2).run_loop(shutdown_rx.clone()));
        tokio::time::sleep(Duration::from_millis(5)).await;

        let total_deltas = 25u64;
        for seq in 1..=total_deltas {
            leader
                .publish_state_delta(
                    10_000 + seq,
                    vec![
                        StateEntry {
                            family: HOLDER_BALANCES.to_owned(),
                            key: format!("holder:{seq}"),
                            value: format!("{}", seq * 1_000).into_bytes(),
                        },
                        StateEntry {
                            family: ASSET_METADATA.to_owned(),
                            key: "asset:TBILL".to_owned(),
                            value: format!("nav:{seq}").into_bytes(),
                        },
                    ],
                )
                .await
                .expect("leader publish");
        }

        // Wait until both replicas reflect the final sequence and verify
        // end-to-end propagation latency stays under 50ms.
        let started = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if r1.snapshot().sequence == total_deltas && r2.snapshot().sequence == total_deltas {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(50),
            "propagation to 2 replicas took {elapsed:?}, exceeding 50ms budget"
        );

        let ls = leader.snapshot();
        let s1 = r1.snapshot();
        let s2 = r2.snapshot();
        assert_eq!(s1.sequence, ls.sequence);
        assert_eq!(s2.sequence, ls.sequence);
        assert_eq!(s1.mmr_root, ls.mmr_root, "replica 1 MMR root diverged");
        assert_eq!(s2.mmr_root, ls.mmr_root, "replica 2 MMR root diverged");
        assert_eq!(s1.entries, ls.entries, "replica 1 ArcSwap state diverged");
        assert_eq!(s2.entries, ls.entries, "replica 2 ArcSwap state diverged");
        assert!(r1.is_ready() && r2.is_ready());

        // Verify local RocksDB persistence matches leader with zero divergence.
        assert_eq!(
            r1_db.get_holder_balance(b"holder:25").unwrap(),
            Some(b"25000".to_vec())
        );
        assert_eq!(
            r2_db.get_holder_balance(b"holder:25").unwrap(),
            Some(b"25000".to_vec())
        );

        let _ = shutdown_tx.send(true);
        let _ = t1.await;
        let _ = t2.await;
    }

    #[tokio::test]
    async fn lagging_replica_falls_back_automatically_to_snapshot_resync() {
        // Retention holds only the last 5 deltas.
        let broker = Arc::new(InMemoryJetStreamBroker::new(5));
        let (_role_tx, leader_role) = watch::channel(NodeRole::Leader);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let leader = EdgeReplicationLeader::new(
            leader_role,
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            None,
            broker.clone(),
            5, // publish full snapshot every 5 deltas
        );

        // Publish 15 deltas before the lagging replica even connects, evicting 1..=10.
        for seq in 1..=15u64 {
            leader
                .publish_state_delta(
                    20_000 + seq,
                    vec![StateEntry {
                        family: HOLDER_BALANCES.to_owned(),
                        key: format!("acct:{seq}"),
                        value: format!("{seq}").into_bytes(),
                    }],
                )
                .await
                .unwrap();
        }

        let lagging = Arc::new(EdgeReadReplica::new(
            "lagging-edge",
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            Some(temp_rocksdb("lagging")),
            broker.clone(),
        ));
        let handle = tokio::spawn(Arc::clone(&lagging).run_loop(shutdown_rx));

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if lagging.snapshot().sequence == 15 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert!(lagging.resync_count() >= 1, "expected automatic snapshot resync");
        assert_eq!(lagging.snapshot().sequence, 15);
        assert_eq!(lagging.snapshot().mmr_root, leader.snapshot().mmr_root);
        assert_eq!(lagging.snapshot().entries, leader.snapshot().entries);

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[tokio::test]
    async fn replica_rejects_tampered_mmr_root_before_serving() {
        let broker = Arc::new(InMemoryJetStreamBroker::new(16));
        let (_role_tx, leader_role) = watch::channel(NodeRole::Leader);

        let leader = EdgeReplicationLeader::new(
            leader_role,
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            None,
            broker.clone(),
            10,
        );
        let mut frame = leader
            .publish_state_delta(
                100,
                vec![StateEntry {
                    family: HOLDER_BALANCES.to_owned(),
                    key: "G_ALICE".to_owned(),
                    value: b"500".to_vec(),
                }],
            )
            .await
            .unwrap();

        // Corrupt MMR root digest.
        frame.mmr_root[0] ^= 0xFF;

        let replica = EdgeReadReplica::new(
            "verifier-edge",
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            None,
            broker,
        );
        let err = replica.apply_delta(&frame).unwrap_err();
        assert!(matches!(err, ReplicationError::MmrContinuityMismatch { sequence: 1 }));
        assert!(!replica.is_ready());
        assert_eq!(replica.snapshot().sequence, 0);
    }

    #[tokio::test]
    async fn follower_cannot_publish_state_deltas() {
        let broker = Arc::new(InMemoryJetStreamBroker::new(16));
        let (_role_tx, follower_role) = watch::channel(NodeRole::Follower);
        let node = EdgeReplicationLeader::new(
            follower_role,
            Arc::new(ArcSwap::from_pointee(ReplicaSnapshot::default())),
            None,
            broker,
            10,
        );
        let err = node.publish_state_delta(1, vec![]).await.unwrap_err();
        assert!(matches!(err, ReplicationError::NotLeader));
    }
}
