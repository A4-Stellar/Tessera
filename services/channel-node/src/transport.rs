use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use crate::protocol::ChannelMessage;
use snow::{params::NoiseParams, Builder, TransportState};
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::time::timeout;

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_HANDSHAKE_FRAME_BYTES: usize = 4 * 1024;
const AEAD_TAG_BYTES: usize = 16;
const IDENTITY_DOMAIN: &[u8] = b"Tessera channel-node Noise-XX identity v1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Noise handshake or encryption failed: {0}")]
    Noise(String),
    #[error("peer identity does not match the pinned Ed25519 identity")]
    IdentityMismatch,
    #[error("peer identity proof is malformed")]
    InvalidIdentityProof,
    #[error("encrypted frame exceeds the configured size limit")]
    FrameTooLarge,
    #[error("peer heartbeat timed out")]
    HeartbeatTimeout,
    #[error("heartbeat response did not match the outstanding nonce")]
    InvalidHeartbeat,
    #[error("invalid heartbeat message: {0}")]
    Message(#[from] serde_json::Error),
}

pub struct NoiseTransport<S> {
    stream: S,
    cipher: TransportState,
    heartbeat_timeout: Duration,
    peer_identity: [u8; 32],
}

impl<S> NoiseTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub async fn connect_initiator(
        stream: S,
        identity: &SigningKey,
        expected_peer: &VerifyingKey,
    ) -> Result<Self, TransportError> {
        Self::handshake(stream, identity, Some(expected_peer), None, true).await
    }

    pub async fn connect_responder(
        stream: S,
        identity: &SigningKey,
        expected_peer: &VerifyingKey,
    ) -> Result<Self, TransportError> {
        Self::handshake(stream, identity, Some(expected_peer), None, false).await
    }

    pub async fn accept_responder(
        stream: S,
        identity: &SigningKey,
        trusted_peers: &[VerifyingKey],
    ) -> Result<Self, TransportError> {
        Self::handshake(stream, identity, None, Some(trusted_peers), false).await
    }

    async fn handshake(
        mut stream: S,
        identity: &SigningKey,
        expected_peer: Option<&VerifyingKey>,
        trusted_peers: Option<&[VerifyingKey]>,
        initiator: bool,
    ) -> Result<Self, TransportError> {
        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|error: snow::Error| TransportError::Noise(error.to_string()))?;
        let builder = Builder::new(params);
        let local_keypair = builder
            .generate_keypair()
            .map_err(|error| TransportError::Noise(error.to_string()))?;
        let local_proof = identity_proof(identity, &local_keypair.public);
        let mut handshake = if initiator {
            builder
                .local_private_key(&local_keypair.private)
                .build_initiator()
        } else {
            builder
                .local_private_key(&local_keypair.private)
                .build_responder()
        }
        .map_err(|error| TransportError::Noise(error.to_string()))?;
        let mut buffer = vec![0u8; MAX_HANDSHAKE_FRAME_BYTES];
        let peer_identity;

        if initiator {
            let written = handshake
                .write_message(&[], &mut buffer)
                .map_err(|error| TransportError::Noise(error.to_string()))?;
            write_frame(&mut stream, &buffer[..written], MAX_HANDSHAKE_FRAME_BYTES).await?;

            let message = read_frame(&mut stream, MAX_HANDSHAKE_FRAME_BYTES, HANDSHAKE_TIMEOUT).await?;
            let read = handshake
                .read_message(&message, &mut buffer)
                .map_err(|error| TransportError::Noise(error.to_string()))?;
            peer_identity = verify_identity(
                &buffer[..read],
                handshake.get_remote_static(),
                expected_peer,
                trusted_peers,
            )?;

            let written = handshake
                .write_message(&local_proof, &mut buffer)
                .map_err(|error| TransportError::Noise(error.to_string()))?;
            write_frame(&mut stream, &buffer[..written], MAX_HANDSHAKE_FRAME_BYTES).await?;
        } else {
            let message = read_frame(&mut stream, MAX_HANDSHAKE_FRAME_BYTES, HANDSHAKE_TIMEOUT).await?;
            handshake
                .read_message(&message, &mut buffer)
                .map_err(|error| TransportError::Noise(error.to_string()))?;

            let written = handshake
                .write_message(&local_proof, &mut buffer)
                .map_err(|error| TransportError::Noise(error.to_string()))?;
            write_frame(&mut stream, &buffer[..written], MAX_HANDSHAKE_FRAME_BYTES).await?;

            let message = read_frame(&mut stream, MAX_HANDSHAKE_FRAME_BYTES, HANDSHAKE_TIMEOUT).await?;
            let read = handshake
                .read_message(&message, &mut buffer)
                .map_err(|error| TransportError::Noise(error.to_string()))?;
            peer_identity = verify_identity(
                &buffer[..read],
                handshake.get_remote_static(),
                expected_peer,
                trusted_peers,
            )?;
        }

        let cipher = handshake
            .into_transport_mode()
            .map_err(|error| TransportError::Noise(error.to_string()))?;
        Ok(Self {
            stream,
            cipher,
            heartbeat_timeout: Duration::from_secs(30),
            peer_identity,
        })
    }

    pub fn peer_identity(&self) -> &[u8; 32] {
        &self.peer_identity
    }

    pub fn set_heartbeat_timeout(&mut self, timeout: Duration) {
        self.heartbeat_timeout = timeout;
    }

    pub async fn send_payload(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        validate_payload_len(payload.len())?;
        let mut encrypted = vec![0u8; payload.len() + AEAD_TAG_BYTES];
        let written = self
            .cipher
            .write_message(payload, &mut encrypted)
            .map_err(|error| TransportError::Noise(error.to_string()))?;
        write_frame(&mut self.stream, &encrypted[..written], MAX_FRAME_BYTES).await
    }

    pub async fn receive_payload(
        &mut self,
        timeout_duration: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        let frame = read_frame(&mut self.stream, MAX_FRAME_BYTES, timeout_duration).await?;
        let mut plaintext = vec![0u8; MAX_FRAME_BYTES];
        let read = self
            .cipher
            .read_message(&frame, &mut plaintext)
            .map_err(|error| TransportError::Noise(error.to_string()))?;
        plaintext.truncate(read);
        Ok(plaintext)
    }

    pub async fn heartbeat(&mut self, nonce: u64) -> Result<(), TransportError> {
        let ping = serde_json::to_vec(&ChannelMessage::HeartbeatPing { nonce })?;
        self.send_payload(&ping).await?;

        let response = self.receive_payload(self.heartbeat_timeout).await?;
        match serde_json::from_slice::<ChannelMessage>(&response)? {
            ChannelMessage::HeartbeatPong {
                nonce: response_nonce,
            } if response_nonce == nonce => Ok(()),
            _ => Err(TransportError::InvalidHeartbeat),
        }
    }

    pub async fn reply_to_heartbeat(&mut self) -> Result<(), TransportError> {
        let request = self.receive_payload(self.heartbeat_timeout).await?;
        let nonce = match serde_json::from_slice::<ChannelMessage>(&request)? {
            ChannelMessage::HeartbeatPing { nonce } => nonce,
            _ => return Err(TransportError::InvalidHeartbeat),
        };
        let response = serde_json::to_vec(&ChannelMessage::HeartbeatPong { nonce })?;
        self.send_payload(&response).await
    }
}

fn validate_payload_len(length: usize) -> Result<(), TransportError> {
    if length > MAX_FRAME_BYTES - AEAD_TAG_BYTES {
        return Err(TransportError::FrameTooLarge);
    }
    Ok(())
}

fn identity_proof(identity: &SigningKey, noise_static: &[u8]) -> Vec<u8> {
    let mut statement = Vec::with_capacity(IDENTITY_DOMAIN.len() + noise_static.len());
    statement.extend_from_slice(IDENTITY_DOMAIN);
    statement.extend_from_slice(noise_static);
    let signature = identity.sign(&statement);
    let mut proof = Vec::with_capacity(96);
    proof.extend_from_slice(identity.verifying_key().as_bytes());
    proof.extend_from_slice(&signature.to_bytes());
    proof
}

fn verify_identity(
    proof: &[u8],
    remote_static: Option<&[u8]>,
    expected_peer: Option<&VerifyingKey>,
    trusted_peers: Option<&[VerifyingKey]>,
) -> Result<[u8; 32], TransportError> {
    if proof.len() != 96 {
        return Err(TransportError::InvalidIdentityProof);
    }
    let advertised_identity: [u8; 32] = proof[..32]
        .try_into()
        .map_err(|_| TransportError::InvalidIdentityProof)?;
    let expected_peer = expected_peer
        .filter(|key| key.as_bytes() == &advertised_identity)
        .or_else(|| {
            trusted_peers.and_then(|peers| {
                peers
                    .iter()
                    .find(|key| key.as_bytes() == &advertised_identity)
            })
        })
        .ok_or(TransportError::IdentityMismatch)?;
    let remote_static = remote_static.ok_or(TransportError::InvalidIdentityProof)?;
    let signature_bytes: [u8; 64] = proof[32..]
        .try_into()
        .map_err(|_| TransportError::InvalidIdentityProof)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let mut statement = Vec::with_capacity(IDENTITY_DOMAIN.len() + remote_static.len());
    statement.extend_from_slice(IDENTITY_DOMAIN);
    statement.extend_from_slice(remote_static);
    expected_peer
        .verify(&statement, &signature)
        .map_err(|_| TransportError::InvalidIdentityProof)?;
    Ok(advertised_identity)
}

async fn write_frame<S>(
    stream: &mut S,
    frame: &[u8],
    max_bytes: usize,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin,
{
    if frame.is_empty() || frame.len() > max_bytes || frame.len() > u32::MAX as usize {
        return Err(TransportError::FrameTooLarge);
    }
    stream.write_u32(frame.len() as u32).await?;
    stream.write_all(frame).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame<S>(
    stream: &mut S,
    max_bytes: usize,
    deadline: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + Unpin,
{
    timeout(deadline, async {
        let length = stream.read_u32().await? as usize;
        if length == 0 || length > max_bytes {
            return Err(TransportError::FrameTooLarge);
        }
        let mut frame = vec![0u8; length];
        stream.read_exact(&mut frame).await?;
        Ok(frame)
    })
    .await
    .map_err(|_| TransportError::HeartbeatTimeout)?
}

struct QueueState {
    paused: bool,
    pending: VecDeque<Vec<u8>>,
}

/// Bounded outbound queue whose consumer can be paused across disconnects without
/// dropping queued channel messages. A full queue applies backpressure to producers.
pub struct ReconnectSafeChannel {
    sender: mpsc::Sender<Vec<u8>>,
    receiver: Mutex<mpsc::Receiver<Vec<u8>>>,
    state: Mutex<QueueState>,
    changed: Arc<Notify>,
}

impl ReconnectSafeChannel {
    pub fn new(capacity: usize) -> Self {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        Self {
            sender,
            receiver: Mutex::new(receiver),
            state: Mutex::new(QueueState {
                paused: false,
                pending: VecDeque::new(),
            }),
            changed: Arc::new(Notify::new()),
        }
    }

    pub async fn send(&self, message: Vec<u8>) -> Result<(), mpsc::error::SendError<Vec<u8>>> {
        if message.len() > MAX_FRAME_BYTES - AEAD_TAG_BYTES {
            return Err(mpsc::error::SendError(message));
        }
        self.sender.send(message).await
    }

    pub async fn pause(&self) {
        self.state.lock().await.paused = true;
        self.changed.notify_one();
    }

    pub async fn resume(&self) {
        self.state.lock().await.paused = false;
        self.changed.notify_one();
    }

    /// Put an undelivered frame back at the head of the queue after a transport
    /// write failure, so reconnecting does not silently discard it.
    pub async fn requeue(&self, message: Vec<u8>) {
        let mut state = self.state.lock().await;
        state.pending.push_front(message);
    }

    pub async fn receive(&self) -> Option<Vec<u8>> {
        loop {
            let notified = self.changed.notified();
            {
                let mut state = self.state.lock().await;
                if state.paused {
                    drop(state);
                    notified.await;
                    continue;
                }
                if let Some(message) = state.pending.pop_front() {
                    return Some(message);
                }
            }

            let mut receiver = self.receiver.lock().await;
            let received = tokio::select! {
                biased;
                _ = self.changed.notified() => continue,
                message = receiver.recv() => message,
            };
            drop(receiver);
            let message = received?;

            let mut state = self.state.lock().await;
            if state.paused {
                state.pending.push_front(message);
                continue;
            }
            return Some(message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[tokio::test]
    async fn noise_xx_authenticates_ed25519_identities_and_encrypts_frames() {
        let mut rng = OsRng;
        let identity_a = SigningKey::generate(&mut rng);
        let identity_b = SigningKey::generate(&mut rng);
        let (stream_a, stream_b) = tokio::io::duplex(16 * 1024);

        let (peer_a, peer_b) = tokio::join!(
            NoiseTransport::connect_initiator(
                stream_a,
                &identity_a,
                &identity_b.verifying_key()
            ),
            NoiseTransport::connect_responder(
                stream_b,
                &identity_b,
                &identity_a.verifying_key()
            )
        );
        let mut peer_a = peer_a.unwrap();
        let mut peer_b = peer_b.unwrap();

        peer_a.send_payload(b"authenticated channel state").await.unwrap();
        assert_eq!(
            peer_b.receive_payload(Duration::from_secs(1)).await.unwrap(),
            b"authenticated channel state"
        );
        let (heartbeat, response) = tokio::join!(peer_a.heartbeat(42), peer_b.reply_to_heartbeat());
        assert!(heartbeat.is_ok());
        assert!(response.is_ok());
    }

    #[test]
    fn transport_rejects_payloads_larger_than_one_frame() {
        assert!(matches!(
            validate_payload_len(MAX_FRAME_BYTES),
            Err(TransportError::FrameTooLarge)
        ));
        assert!(validate_payload_len(MAX_FRAME_BYTES - AEAD_TAG_BYTES).is_ok());
    }

    #[tokio::test]
    async fn paused_queue_preserves_messages_until_resume() {
        let queue = ReconnectSafeChannel::new(1);
        queue.pause().await;
        queue.send(b"state".to_vec()).await.unwrap();
        let receiver = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            queue.receive().await
        };
        let resume = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            queue.resume().await;
        };
        let (message, ()) = tokio::join!(receiver, resume);
        assert_eq!(message.as_deref(), Some(b"state".as_slice()));
    }

    #[tokio::test]
    async fn queued_message_survives_disconnect_and_arrives_after_reconnect() {
        let mut rng = OsRng;
        let identity_a = SigningKey::generate(&mut rng);
        let identity_b = SigningKey::generate(&mut rng);
        let queue = Arc::new(ReconnectSafeChannel::new(2));
        queue.pause().await;
        queue.send(b"relayed-state".to_vec()).await.unwrap();

        let (first_a, first_b) = tokio::io::duplex(16 * 1024);
        let (first_client, first_server) = tokio::join!(
            NoiseTransport::connect_initiator(
                first_a,
                &identity_a,
                &identity_b.verifying_key()
            ),
            NoiseTransport::accept_responder(
                first_b,
                &identity_b,
                &[identity_a.verifying_key()]
            )
        );
        drop(first_client.unwrap());
        drop(first_server.unwrap());
        queue.pause().await;

        let (second_a, second_b) = tokio::io::duplex(16 * 1024);
        let (client, server) = tokio::join!(
            NoiseTransport::connect_initiator(
                second_a,
                &identity_a,
                &identity_b.verifying_key()
            ),
            NoiseTransport::accept_responder(
                second_b,
                &identity_b,
                &[identity_a.verifying_key()]
            )
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        queue.resume().await;

        let sender_queue = queue.clone();
        let deliver = async move {
            let payload = sender_queue.receive().await.unwrap();
            server.send_payload(&payload).await
        };
        let (sent, received) = tokio::join!(
            deliver,
            client.receive_payload(Duration::from_secs(1))
        );
        sent.unwrap();
        assert_eq!(received.unwrap(), b"relayed-state");
    }
}
