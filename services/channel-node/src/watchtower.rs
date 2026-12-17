use crate::channel::{ChannelManager, ChannelState};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{watch, RwLock};

pub type ContractFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, WatchtowerError>> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum WatchtowerError {
    #[error("state-channel contract request failed: {0}")]
    Contract(String),
}

#[derive(Clone, Debug)]
pub struct ContractStateUpdate {
    pub sequence: u64,
    pub balance_a: i128,
    pub balance_b: i128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FraudKind {
    BalanceSumMismatch,
    NegativeBalance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContractFraudProof {
    pub submission_index: u32,
    pub kind: FraudKind,
}

#[derive(Clone, Debug)]
pub struct DisputeSubmission {
    pub state: ChannelState,
    pub fraudulent: bool,
}

#[derive(Clone, Debug)]
pub struct OnChainDispute {
    pub channel_id: [u8; 32],
    pub total_capacity: i128,
    pub submissions: Vec<DisputeSubmission>,
}

/// Adapter for the state-channel contract protocol (`get_dispute`,
/// `counter_dispute`, and `submit_fraud_proof`).
pub trait StateChannelContract: Send {
    fn open_disputes<'a>(&'a mut self) -> ContractFuture<'a, Vec<OnChainDispute>>;

    fn counter_dispute<'a>(
        &'a mut self,
        channel_id: [u8; 32],
        state: ContractStateUpdate,
        signatures: [[u8; 64]; 2],
    ) -> ContractFuture<'a, ()>;

    fn submit_fraud_proof<'a>(
        &'a mut self,
        channel_id: [u8; 32],
        invalid_state: ContractStateUpdate,
        proof: ContractFraudProof,
    ) -> ContractFuture<'a, ()>;
}

pub struct Watchtower<C> {
    manager: Arc<RwLock<ChannelManager>>,
    contract: C,
    poll_interval: Duration,
}

impl<C: StateChannelContract> Watchtower<C> {
    pub fn new(
        manager: Arc<RwLock<ChannelManager>>,
        contract: C,
        poll_interval: Duration,
    ) -> Self {
        Self {
            manager,
            contract,
            poll_interval: poll_interval.max(Duration::from_millis(1)),
        }
    }

    /// Scan active disputes once, counter with the newest local state, and prove
    /// any on-chain state that violates the contract's balance constraints.
    pub async fn poll_once(&mut self) -> Result<(), WatchtowerError> {
        let disputes = self.contract.open_disputes().await?;
        for dispute in disputes {
            let local_state = self
                .manager
                .read()
                .await
                .get_settlement_state(&dispute.channel_id);

            let mut highest_valid = 0u64;
            for (index, submission) in dispute.submissions.iter().enumerate() {
                if submission.fraudulent {
                    continue;
                }
                let kind = fraud_kind(&submission.state, dispute.total_capacity);
                if let Some(kind) = kind {
                    self.contract
                        .submit_fraud_proof(
                            dispute.channel_id,
                            to_contract_state(&submission.state),
                            ContractFraudProof {
                                submission_index: index as u32,
                                kind,
                            },
                        )
                        .await?;
                } else {
                    highest_valid = highest_valid.max(submission.state.sequence);
                }
            }

            if let Some(state) = local_state {
                if state.sequence > highest_valid
                    && fraud_kind(&state, dispute.total_capacity).is_none()
                {
                    self.contract
                        .counter_dispute(
                            dispute.channel_id,
                            to_contract_state(&state),
                            [state.sig_a, state.sig_b],
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn run(
        mut self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), WatchtowerError> {
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            if let Err(error) = self.poll_once().await {
                tracing::warn!(%error, "watchtower poll failed; retrying on the next interval");
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(self.poll_interval) => {}
            }
        }
    }
}

fn fraud_kind(state: &ChannelState, total_capacity: i128) -> Option<FraudKind> {
    if state.balance_a < 0 || state.balance_b < 0 {
        return Some(FraudKind::NegativeBalance);
    }
    if i128::from(state.balance_a) + i128::from(state.balance_b) != total_capacity {
        return Some(FraudKind::BalanceSumMismatch);
    }
    None
}

fn to_contract_state(state: &ChannelState) -> ContractStateUpdate {
    ContractStateUpdate {
        sequence: state.sequence,
        balance_a: i128::from(state.balance_a),
        balance_b: i128::from(state.balance_b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::ChannelManager;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockContract {
        disputes: Vec<OnChainDispute>,
        counters: Mutex<Vec<(u64, [[u8; 64]; 2])>>,
        proofs: Mutex<Vec<ContractFraudProof>>,
    }

    impl StateChannelContract for MockContract {
        fn open_disputes<'a>(&'a mut self) -> ContractFuture<'a, Vec<OnChainDispute>> {
            Box::pin(async move { Ok(self.disputes.clone()) })
        }

        fn counter_dispute<'a>(
            &'a mut self,
            _: [u8; 32],
            state: ContractStateUpdate,
            signatures: [[u8; 64]; 2],
        ) -> ContractFuture<'a, ()> {
            Box::pin(async move {
                self.counters.lock().unwrap().push((state.sequence, signatures));
                Ok(())
            })
        }

        fn submit_fraud_proof<'a>(
            &'a mut self,
            _: [u8; 32],
            _: ContractStateUpdate,
            proof: ContractFraudProof,
        ) -> ContractFuture<'a, ()> {
            Box::pin(async move {
                self.proofs.lock().unwrap().push(proof);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn watchtower_counters_stale_disputes_and_proves_invalid_states() {
        let mut rng = OsRng;
        let key_a = SigningKey::generate(&mut rng);
        let key_b = SigningKey::generate(&mut rng);
        let channel_id = [3; 32];
        let mut manager = ChannelManager::new();
        manager.create_channel(channel_id, key_a.verifying_key(), key_b.verifying_key(), 5, 5);
        let latest = manager
            .update_state(&channel_id, 4, 6, &key_a, &key_b)
            .unwrap();
        let stale = ChannelState {
            sequence: 0,
            balance_a: 5,
            balance_b: 5,
            sig_a: [0; 64],
            sig_b: [0; 64],
            ..latest.clone()
        };
        let invalid = ChannelState {
            sequence: 9,
            balance_a: 20,
            balance_b: -10,
            ..latest.clone()
        };
        let contract = MockContract {
            disputes: vec![OnChainDispute {
                channel_id,
                total_capacity: 10,
                submissions: vec![
                    DisputeSubmission {
                        state: stale,
                        fraudulent: false,
                    },
                    DisputeSubmission {
                        state: invalid,
                        fraudulent: false,
                    },
                ],
            }],
            ..MockContract::default()
        };
        let manager = Arc::new(RwLock::new(manager));
        let mut watchtower = Watchtower::new(manager, contract, Duration::from_secs(1));
        watchtower.poll_once().await.unwrap();

        assert_eq!(watchtower.contract.counters.lock().unwrap()[0].0, 1);
        assert_eq!(
            watchtower.contract.proofs.lock().unwrap()[0],
            ContractFraudProof {
                submission_index: 1,
                kind: FraudKind::NegativeBalance,
            }
        );
    }
}
