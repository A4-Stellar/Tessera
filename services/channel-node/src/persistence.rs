use crate::channel::{ChannelError, ChannelManager, ChannelState, HtlcPreimage};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;

const MAX_RECORD_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum PersistenceError {
    #[error("I/O error while persisting channel data: {0}")]
    Io(#[from] std::io::Error),
    #[error("Could not encode channel data: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("Persistent channel journal contains an invalid record")]
    CorruptJournal,
    #[error("Persistent channel journal record exceeds its size limit")]
    RecordTooLarge,
    #[error("Persistent channel journal lock was poisoned")]
    PoisonedLock,
}

pub trait StateStore: Send + Sync {
    fn persist_state(&self, state: &ChannelState) -> Result<(), PersistenceError>;
    fn persist_preimage(&self, preimage: &HtlcPreimage) -> Result<(), PersistenceError>;
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "record", content = "value")]
enum JournalRecord {
    State(ChannelState),
    Preimage(StoredPreimage),
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredPreimage {
    #[serde(with = "serde_bytes")]
    channel_id: [u8; 32],
    #[serde(with = "serde_bytes")]
    payment_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    preimage: [u8; 32],
}

struct Journal {
    file: File,
    latest_states: HashMap<[u8; 32], ChannelState>,
    preimages: HashMap<([u8; 32], [u8; 32]), [u8; 32]>,
}

/// Append-only journal. Every successful write is flushed to stable storage before return.
pub struct FileStateStore {
    journal: Mutex<Journal>,
}

impl FileStateStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PersistenceError> {
        let path = path.as_ref();
        let source = File::open(path);
        let mut latest_states = HashMap::new();
        let mut preimages = HashMap::new();
        let mut valid_len = 0u64;

        match source {
            Ok(file) => {
            let mut reader = BufReader::new(file);
            let mut line = Vec::new();
            loop {
                line.clear();
                let bytes = reader.read_until(b'\n', &mut line)?;
                if bytes == 0 {
                    break;
                }
                if line.len() > MAX_RECORD_BYTES {
                    return Err(PersistenceError::RecordTooLarge);
                }
                if line.last() != Some(&b'\n') {
                    break;
                }
                let record: JournalRecord = serde_json::from_slice(&line[..line.len() - 1])
                    .map_err(|_| PersistenceError::CorruptJournal)?;
                Self::apply_record(record, &mut latest_states, &mut preimages);
                valid_len += bytes as u64;
            }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        file.set_len(valid_len)?;
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            journal: Mutex::new(Journal {
                file,
                latest_states,
                preimages,
            }),
        })
    }

    fn apply_record(
        record: JournalRecord,
        latest_states: &mut HashMap<[u8; 32], ChannelState>,
        preimages: &mut HashMap<([u8; 32], [u8; 32]), [u8; 32]>,
    ) {
        match record {
            JournalRecord::State(state) => {
                let replace = latest_states
                    .get(&state.channel_id)
                    .map_or(true, |current| state.sequence > current.sequence);
                if replace {
                    latest_states.insert(state.channel_id, state);
                }
            }
            JournalRecord::Preimage(preimage) => {
                preimages.insert(
                    (preimage.channel_id, preimage.payment_hash),
                    preimage.preimage,
                );
            }
        }
    }

    fn append(
        journal: &mut Journal,
        record: JournalRecord,
    ) -> Result<(), PersistenceError> {
        let mut encoded = serde_json::to_vec(&record)?;
        if encoded.len() + 1 > MAX_RECORD_BYTES {
            return Err(PersistenceError::RecordTooLarge);
        }
        encoded.push(b'\n');
        let start = journal.file.metadata()?.len();
        let write_result = journal.file.write_all(&encoded);
        let persist_result = match write_result {
            Ok(()) => journal.file.sync_data(),
            Err(error) => Err(error),
        };
        if let Err(error) = persist_result {
            let _ = journal.file.set_len(start);
            let _ = journal.file.seek(SeekFrom::Start(start));
            return Err(error.into());
        }
        match record {
            JournalRecord::State(state) => {
                journal.latest_states.insert(state.channel_id, state);
            }
            JournalRecord::Preimage(preimage) => {
                journal.preimages.insert(
                    (preimage.channel_id, preimage.payment_hash),
                    preimage.preimage,
                );
            }
        }
        Ok(())
    }

    pub fn latest_state(
        &self,
        channel_id: &[u8; 32],
    ) -> Result<Option<ChannelState>, PersistenceError> {
        Ok(self
            .journal
            .lock()
            .map_err(|_| PersistenceError::PoisonedLock)?
            .latest_states
            .get(channel_id)
            .cloned())
    }

    /// Restore persisted latest states after callers recreate the channel metadata
    /// (participants and capacity) from their channel registry.
    pub fn restore_latest_states(
        &self,
        manager: &mut ChannelManager,
    ) -> Result<(), ChannelError> {
        let states = self
            .journal
            .lock()
            .map_err(|_| PersistenceError::PoisonedLock)?
            .latest_states
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for state in states {
            manager.apply_state_update(state)?;
        }
        Ok(())
    }

    pub fn get_preimage(
        &self,
        channel_id: &[u8; 32],
        payment_hash: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, PersistenceError> {
        Ok(self
            .journal
            .lock()
            .map_err(|_| PersistenceError::PoisonedLock)?
            .preimages
            .get(&(*channel_id, *payment_hash))
            .copied())
    }
}

impl StateStore for FileStateStore {
    fn persist_state(&self, state: &ChannelState) -> Result<(), PersistenceError> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| PersistenceError::PoisonedLock)?;
        Self::append(&mut journal, JournalRecord::State(state.clone()))
    }

    fn persist_preimage(&self, preimage: &HtlcPreimage) -> Result<(), PersistenceError> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| PersistenceError::PoisonedLock)?;
        Self::append(
            &mut journal,
            JournalRecord::Preimage(StoredPreimage {
                channel_id: preimage.channel_id,
                payment_hash: preimage.payment_hash,
                preimage: preimage.preimage,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_records_round_trip_without_losing_fixed_width_fields() {
        let state = ChannelState {
            channel_id: [7; 32],
            sequence: 12,
            balance_a: 4,
            balance_b: 6,
            sig_a: [8; 64],
            sig_b: [9; 64],
        };
        let encoded = serde_json::to_vec(&JournalRecord::State(state.clone())).unwrap();
        match serde_json::from_slice::<JournalRecord>(&encoded).unwrap() {
            JournalRecord::State(restored) => {
                assert_eq!(restored.channel_id, state.channel_id);
                assert_eq!(restored.sequence, state.sequence);
                assert_eq!(restored.sig_b, state.sig_b);
            }
            JournalRecord::Preimage(_) => panic!("wrong journal record"),
        }
    }
}
