//! Storage Oracle for Fuzz Testing (Issue #552).
//!
//! Records host storage read/write operations and detects violations:
//! - Uninitialized persistent reads
//! - TTL omission violations
//! - Balance-sum invariant violations

use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct StorageOperation {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub op_type: OperationType,
    pub ledger_sequence: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum OperationType {
    Write,
    Read,
    Delete,
    SetTTL,
}

pub struct StorageOracle {
    operations: Vec<StorageOperation>,
    persistent_store: HashMap<Vec<u8>, Vec<u8>>,
    ttl_map: HashMap<Vec<u8>, u32>,
    violations: Vec<String>,
}

impl StorageOracle {
    pub fn new() -> Self {
        Self {
            operations: Vec::new(),
            persistent_store: HashMap::new(),
            ttl_map: HashMap::new(),
            violations: Vec::new(),
        }
    }

    /// Record a write operation
    pub fn write(&mut self, key: &[u8], value: &[u8], ledger: u32) {
        self.persistent_store.insert(key.to_vec(), value.to_vec());
        self.operations.push(StorageOperation {
            key: key.to_vec(),
            value: value.to_vec(),
            op_type: OperationType::Write,
            ledger_sequence: ledger,
        });
    }

    /// Record a read operation and check for violations
    pub fn read(&mut self, key: &[u8], ledger: u32) -> Result<Vec<u8>, String> {
        // Check 1: Uninitialized read detection
        if !self.persistent_store.contains_key(key) {
            let err = format!("Uninitialized read: key not in storage");
            self.violations.push(err.clone());
            return Err(err);
        }

        // Check 2: TTL expiry detection
        if let Some(&ttl_ledger) = self.ttl_map.get(key) {
            if ledger >= ttl_ledger {
                let err = format!("TTL expired: ledger {} >= ttl {}", ledger, ttl_ledger);
                self.violations.push(err.clone());
                return Err(err);
            }
        }

        let value = self.persistent_store.get(key).cloned().unwrap();
        self.operations.push(StorageOperation {
            key: key.to_vec(),
            value: value.clone(),
            op_type: OperationType::Read,
            ledger_sequence: ledger,
        });

        Ok(value)
    }

    /// Record a delete operation
    pub fn delete(&mut self, key: &[u8], ledger: u32) {
        if self.persistent_store.remove(key).is_some() {
            self.operations.push(StorageOperation {
                key: key.to_vec(),
                value: Vec::new(),
                op_type: OperationType::Delete,
                ledger_sequence: ledger,
            });
        }
    }

    /// Set TTL for a key
    pub fn set_ttl(&mut self, key: &[u8], ttl_ledger: u32, ledger: u32) {
        self.ttl_map.insert(key.to_vec(), ttl_ledger);
        self.operations.push(StorageOperation {
            key: key.to_vec(),
            value: Vec::new(),
            op_type: OperationType::SetTTL,
            ledger_sequence: ledger,
        });
    }

    /// Check balance-sum invariant across all stored balances
    pub fn check_balance_invariant(&mut self) -> Result<(), String> {
        let mut total: i128 = 0;

        for (_, value) in &self.persistent_store {
            if value.len() >= 16 {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&value[..16]);
                let balance = i128::from_le_bytes(bytes);

                if balance < 0 {
                    return Err(format!("Negative balance detected: {}", balance));
                }

                total = total.saturating_add(balance);

                if total > i128::MAX / 2 {
                    return Err(format!("Balance sum overflow detected: {}", total));
                }
            }
        }

        Ok(())
    }

    /// Check that all keys have TTL set
    pub fn check_ttl_coverage(&mut self) -> Result<(), String> {
        for key in self.persistent_store.keys() {
            if !self.ttl_map.contains_key(key) {
                self.violations.push(format!("Missing TTL for key: {:?}", key));
                return Err(format!("TTL not set for key"));
            }
        }
        Ok(())
    }

    /// Get all recorded violations
    pub fn violations(&self) -> &[String] {
        &self.violations
    }

    /// Get operation count by type
    pub fn operation_counts(&self) -> (usize, usize, usize, usize) {
        let writes = self.operations.iter().filter(|o| o.op_type == OperationType::Write).count();
        let reads = self.operations.iter().filter(|o| o.op_type == OperationType::Read).count();
        let deletes = self.operations.iter().filter(|o| o.op_type == OperationType::Delete).count();
        let ttls = self.operations.iter().filter(|o| o.op_type == OperationType::SetTTL).count();
        (writes, reads, deletes, ttls)
    }

    /// Replay operation sequence and detect anomalies
    pub fn replay_sequence(&mut self) -> Result<(), String> {
        let ops = self.operations.clone();
        self.persistent_store.clear();
        self.ttl_map.clear();

        for op in ops {
            match op.op_type {
                OperationType::Write => {
                    self.persistent_store.insert(op.key, op.value);
                }
                OperationType::Read => {
                    if !self.persistent_store.contains_key(&op.key) {
                        return Err(format!(
                            "Replay failed: read of unwritten key at ledger {}",
                            op.ledger_sequence
                        ));
                    }
                }
                OperationType::Delete => {
                    self.persistent_store.remove(&op.key);
                }
                OperationType::SetTTL => {
                    // TTL is recorded but not enforced in replay
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uninitialized_read_detection() {
        let mut oracle = StorageOracle::new();
        let result = oracle.read(b"nonexistent", 100);
        assert!(result.is_err());
        assert_eq!(oracle.violations().len(), 1);
    }

    #[test]
    fn test_write_and_read() {
        let mut oracle = StorageOracle::new();
        oracle.write(b"key1", b"value1", 10);

        let result = oracle.read(b"key1", 20);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), b"value1".to_vec());
    }

    #[test]
    fn test_ttl_expiry_detection() {
        let mut oracle = StorageOracle::new();
        oracle.write(b"key1", b"value1", 10);
        oracle.set_ttl(b"key1", 50, 10); // TTL at ledger 50

        let result = oracle.read(b"key1", 51); // Read after TTL
        assert!(result.is_err());
    }

    #[test]
    fn test_operation_counts() {
        let mut oracle = StorageOracle::new();
        oracle.write(b"key1", b"val1", 10);
        oracle.write(b"key2", b"val2", 11);
        oracle.read(b"key1", 12);
        oracle.delete(b"key1", 13);
        oracle.set_ttl(b"key2", 100, 14);

        let (writes, reads, deletes, ttls) = oracle.operation_counts();
        assert_eq!(writes, 2);
        assert_eq!(reads, 1);
        assert_eq!(deletes, 1);
        assert_eq!(ttls, 1);
    }

    #[test]
    fn test_balance_invariant() {
        let mut oracle = StorageOracle::new();
        let balance1: i128 = 1_000_000i128;
        let balance2: i128 = 2_000_000i128;

        oracle.write(b"balance_a", &balance1.to_le_bytes(), 10);
        oracle.write(b"balance_b", &balance2.to_le_bytes(), 11);

        let result = oracle.check_balance_invariant();
        assert!(result.is_ok());
    }

    #[test]
    fn test_negative_balance_detection() {
        let mut oracle = StorageOracle::new();
        let negative_balance: i128 = -1_000_000i128;

        oracle.write(b"balance_neg", &negative_balance.to_le_bytes(), 10);

        let result = oracle.check_balance_invariant();
        assert!(result.is_err());
    }

    #[test]
    fn test_replay_sequence() {
        let mut oracle = StorageOracle::new();
        oracle.write(b"key1", b"val1", 10);
        oracle.write(b"key2", b"val2", 11);
        oracle.read(b"key1", 12);

        let result = oracle.replay_sequence();
        assert!(result.is_ok());
    }

    #[test]
    fn test_replay_detects_anomalies() {
        let mut oracle = StorageOracle::new();
        oracle.write(b"key1", b"val1", 10);
        // Manually inject a read of non-existent key to simulate corruption
        let op = StorageOperation {
            key: b"nonexistent".to_vec(),
            value: Vec::new(),
            op_type: OperationType::Read,
            ledger_sequence: 11,
        };
        oracle.operations.push(op);

        let result = oracle.replay_sequence();
        assert!(result.is_err());
    }
}
