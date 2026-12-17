use crate::channel::{ChannelError, ChannelManager, ChannelState, HtlcPreimage};
use crate::persistence::StateStore;
use crate::protocol::{ChannelMessage, StateUpdate};
use crate::transport::{NoiseTransport, ReconnectSafeChannel, TransportError};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::RwLock;
use tokio::time::{interval, Instant};

#[derive(Debug, Error)]
pub enum SessionError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Channel(#[from] ChannelError),
    #[error("invalid channel message: {0}")]
    Message(#[from] serde_json::Error),
}

/// Run the authenticated encrypted message loop for one connected peer.
/// The caller owns reconnect policy and should pause/resume its bounded send queue
/// when this function returns.
pub async fn serve_encrypted_session<S>(
    mut transport: NoiseTransport<S>,
    manager: Arc<RwLock<ChannelManager>>,
    store: Arc<dyn StateStore>,
    heartbeat_timeout: Duration,
) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let payload = transport.receive_payload(heartbeat_timeout).await?;
        let message = serde_json::from_slice::<ChannelMessage>(&payload)?;
        let reply = {
            let mut manager = manager.write().await;
            handle_message(&mut manager, store.as_ref(), message)?
        };
        if let Some(reply) = reply {
            transport.send_payload(serde_json::to_string(&reply)?.as_bytes()).await?;
        }
    }
}

/// Run a session with a reconnect-persistent outbound queue and heartbeat checks.
/// The caller pauses the queue when this returns and resumes it after a new
/// authenticated handshake succeeds.
pub async fn serve_reconnectable_session<S>(
    mut transport: NoiseTransport<S>,
    manager: Arc<RwLock<ChannelManager>>,
    store: Arc<dyn StateStore>,
    outbound: Arc<ReconnectSafeChannel>,
    heartbeat_timeout: Duration,
) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let heartbeat_timeout = heartbeat_timeout.max(Duration::from_secs(1));
    let mut heartbeat = interval((heartbeat_timeout / 3).max(Duration::from_millis(100)));
    let mut nonce = 0u64;
    let mut last_activity = Instant::now();

    loop {
        let expires_at = last_activity + heartbeat_timeout;
        enum SessionEvent {
            Incoming(Result<Vec<u8>, TransportError>),
            Outbound(Option<Vec<u8>>),
            Heartbeat,
        }
        let event = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(expires_at) => {
                return Err(TransportError::HeartbeatTimeout.into());
            }
            incoming = transport.receive_payload(heartbeat_timeout) => SessionEvent::Incoming(incoming),
            queued = outbound.receive() => SessionEvent::Outbound(queued),
            _ = heartbeat.tick() => SessionEvent::Heartbeat,
        };
        match event {
            SessionEvent::Incoming(incoming) => {
                let payload = incoming?;
                last_activity = Instant::now();
                let message = serde_json::from_slice::<ChannelMessage>(&payload)?;
                let reply = {
                    let mut manager = manager.write().await;
                    handle_message(&mut manager, store.as_ref(), message)?
                };
                if let Some(reply) = reply {
                    transport.send_payload(serde_json::to_string(&reply)?.as_bytes()).await?;
                }
            }
            SessionEvent::Outbound(Some(payload)) => {
                if let Err(error) = transport.send_payload(&payload).await {
                    outbound.requeue(payload).await;
                    return Err(error.into());
                }
            }
            SessionEvent::Outbound(None) => return Ok(()),
            SessionEvent::Heartbeat => {
                nonce = nonce.wrapping_add(1);
                let ping = serde_json::to_vec(&ChannelMessage::HeartbeatPing { nonce })?;
                transport.send_payload(&ping).await?;
            }
        }
    }
}

/// Handle incoming authenticated messages. Acknowledgements for state and preimage
/// acceptance are returned only after the durable store has completed its fsync.
pub fn handle_message(
    manager: &mut ChannelManager,
    store: &dyn StateStore,
    message: ChannelMessage,
) -> Result<Option<ChannelMessage>, ChannelError> {
    match message {
        ChannelMessage::ProposeState(state) => {
            let state = ChannelState {
                channel_id: state.channel_id,
                sequence: state.sequence,
                balance_a: state.balance_a,
                balance_b: state.balance_b,
                sig_a: state.sig_a,
                sig_b: state.sig_b,
            };
            let channel_id = state.channel_id;
            let sequence = state.sequence;
            manager.accept_state_durably(state, store)?;
            Ok(Some(ChannelMessage::AcceptState {
                channel_id,
                sequence,
            }))
        }
        ChannelMessage::AcceptHtlcPreimage {
            channel_id,
            payment_hash,
            preimage,
        } => {
            manager.accept_htlc_preimage(
                HtlcPreimage {
                    channel_id,
                    payment_hash,
                    preimage,
                },
                store,
            )?;
            Ok(Some(ChannelMessage::HtlcPreimageAccepted {
                channel_id,
                payment_hash,
            }))
        }
        ChannelMessage::HeartbeatPing { nonce } => {
            Ok(Some(ChannelMessage::HeartbeatPong { nonce }))
        }
        _ => Ok(None),
    }
}

impl From<StateUpdate> for ChannelState {
    fn from(state: StateUpdate) -> Self {
        Self {
            channel_id: state.channel_id,
            sequence: state.sequence,
            balance_a: state.balance_a,
            balance_b: state.balance_b,
            sig_a: state.sig_a,
            sig_b: state.sig_b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::PersistenceError;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingStore {
        writes: Mutex<Vec<String>>,
    }

    impl StateStore for RecordingStore {
        fn persist_state(&self, _: &ChannelState) -> Result<(), PersistenceError> {
            self.writes.lock().unwrap().push("state".into());
            Ok(())
        }

        fn persist_preimage(&self, _: &HtlcPreimage) -> Result<(), PersistenceError> {
            self.writes.lock().unwrap().push("preimage".into());
            Ok(())
        }
    }

    #[test]
    fn accepted_state_is_persisted_before_acknowledgement() {
        let mut rng = OsRng;
        let key_a = SigningKey::generate(&mut rng);
        let key_b = SigningKey::generate(&mut rng);
        let channel_id = [4; 32];
        let store = RecordingStore::default();
        let mut manager = ChannelManager::new();
        manager.create_channel(channel_id, key_a.verifying_key(), key_b.verifying_key(), 5, 5);

        let mut signed = ChannelManager::new();
        signed.create_channel(channel_id, key_a.verifying_key(), key_b.verifying_key(), 5, 5);
        let state = signed.update_state(&channel_id, 4, 6, &key_a, &key_b).unwrap();
        let proposal = ChannelMessage::ProposeState(StateUpdate {
            channel_id: state.channel_id,
            sequence: state.sequence,
            balance_a: state.balance_a,
            balance_b: state.balance_b,
            sig_a: state.sig_a,
            sig_b: state.sig_b,
        });
        let reply = handle_message(&mut manager, &store, proposal.clone()).unwrap();

        assert!(matches!(reply, Some(ChannelMessage::AcceptState { sequence: 1, .. })));
        assert_eq!(*store.writes.lock().unwrap(), vec!["state"]);

        let retry = handle_message(&mut manager, &store, proposal).unwrap();
        assert!(matches!(
            retry,
            Some(ChannelMessage::AcceptState { sequence: 1, .. })
        ));
        assert_eq!(*store.writes.lock().unwrap(), vec!["state", "state"]);
    }

    #[test]
    fn invalid_htlc_preimage_is_not_acknowledged_or_persisted() {
        let mut rng = OsRng;
        let key_a = SigningKey::generate(&mut rng);
        let key_b = SigningKey::generate(&mut rng);
        let channel_id = [5; 32];
        let store = RecordingStore::default();
        let mut manager = ChannelManager::new();
        manager.create_channel(channel_id, key_a.verifying_key(), key_b.verifying_key(), 5, 5);
        let preimage = [7; 32];
        let payment_hash = [0; 32];

        let result = handle_message(
            &mut manager,
            &store,
            ChannelMessage::AcceptHtlcPreimage {
                channel_id,
                payment_hash,
                preimage,
            },
        );
        assert!(matches!(result, Err(ChannelError::InvalidPreimage)));
        assert!(store.writes.lock().unwrap().is_empty());
    }

    #[test]
    fn valid_htlc_preimage_is_persisted_before_acknowledgement() {
        use sha2::Digest;

        let mut rng = OsRng;
        let key_a = SigningKey::generate(&mut rng);
        let key_b = SigningKey::generate(&mut rng);
        let channel_id = [6; 32];
        let store = RecordingStore::default();
        let mut manager = ChannelManager::new();
        manager.create_channel(channel_id, key_a.verifying_key(), key_b.verifying_key(), 5, 5);
        let preimage = [19; 32];
        let payment_hash: [u8; 32] = sha2::Sha256::digest(preimage).into();

        let reply = handle_message(
            &mut manager,
            &store,
            ChannelMessage::AcceptHtlcPreimage {
                channel_id,
                payment_hash,
                preimage,
            },
        )
        .unwrap();

        assert!(matches!(
            reply,
            Some(ChannelMessage::HtlcPreimageAccepted {
                payment_hash: acknowledged_hash,
                ..
            }) if acknowledged_hash == payment_hash
        ));
        assert_eq!(*store.writes.lock().unwrap(), vec!["preimage"]);
    }
}
