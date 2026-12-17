use crate::channel::ChannelManager;
use crate::persistence::{FileStateStore, StateStore};
use crate::service::serve_reconnectable_session;
use crate::transport::{NoiseTransport, ReconnectSafeChannel};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use tokio::task::JoinSet;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("missing or invalid environment configuration: {0}")]
    Config(String),
    #[error("configuration I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("channel initialization failed: {0}")]
    Channel(#[from] crate::channel::ChannelError),
    #[error("persistent state initialization failed: {0}")]
    Persistence(#[from] crate::persistence::PersistenceError),
}

#[derive(Deserialize)]
struct PeerFileEntry {
    identity: String,
    address: String,
}

#[derive(Deserialize)]
struct ChannelFileEntry {
    channel_id: String,
    party_a_public_key: String,
    party_b_public_key: String,
    initial_balance_a: i64,
    initial_balance_b: i64,
}

struct PeerRuntime {
    identity: VerifyingKey,
    address: SocketAddr,
    outbound: Arc<ReconnectSafeChannel>,
    active_session: Mutex<()>,
}

struct NodeConfig {
    identity: SigningKey,
    listen_address: SocketAddr,
    peers: Vec<PeerFileEntry>,
    channels: Vec<ChannelFileEntry>,
    state_path: PathBuf,
    queue_capacity: usize,
    heartbeat_timeout: Duration,
    reconnect_delay: Duration,
}

impl NodeConfig {
    fn from_env() -> Result<Self, RuntimeError> {
        let identity_bytes = decode_fixed::<32>(
            "CHANNEL_NODE_IDENTITY_HEX",
            required_env("CHANNEL_NODE_IDENTITY_HEX")?.as_str(),
        )?;
        let listen_address: SocketAddr = required_env("CHANNEL_NODE_LISTEN_ADDR")?
            .parse()
            .map_err(|error| RuntimeError::Config(format!("invalid listen address: {error}")))?;
        let peers_path = required_env("CHANNEL_NODE_PEERS_FILE")?;
        let channels_path = required_env("CHANNEL_NODE_CHANNELS_FILE")?;
        let state_path = PathBuf::from(required_env("CHANNEL_NODE_STATE_PATH")?);
        let peers: Vec<PeerFileEntry> = serde_json::from_slice(&fs::read(peers_path)?)?;
        let channels: Vec<ChannelFileEntry> = serde_json::from_slice(&fs::read(channels_path)?)?;
        if peers.is_empty() {
            return Err(RuntimeError::Config(
                "CHANNEL_NODE_PEERS_FILE must contain at least one pinned peer".into(),
            ));
        }

        Ok(Self {
            identity: SigningKey::from_bytes(&identity_bytes),
            listen_address,
            peers,
            channels,
            state_path,
            queue_capacity: parse_env("CHANNEL_NODE_QUEUE_CAPACITY", 64usize)?,
            heartbeat_timeout: Duration::from_secs(parse_env(
                "CHANNEL_NODE_HEARTBEAT_SECS",
                30u64,
            )?),
            reconnect_delay: Duration::from_millis(parse_env(
                "CHANNEL_NODE_RECONNECT_MILLIS",
                500u64,
            )?),
        })
    }
}

fn required_env(name: &str) -> Result<String, RuntimeError> {
    env::var(name).map_err(|_| RuntimeError::Config(format!("{name} must be set")))
}

fn parse_env<T>(name: &str, default: T) -> Result<T, RuntimeError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|error| RuntimeError::Config(format!("{name}: {error}"))),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(RuntimeError::Config(format!("{name}: {error}"))),
    }
}

fn decode_fixed<const N: usize>(name: &str, value: &str) -> Result<[u8; N], RuntimeError> {
    let bytes = hex::decode(value)
        .map_err(|error| RuntimeError::Config(format!("{name} must be hex: {error}")))?;
    bytes
        .try_into()
        .map_err(|_| RuntimeError::Config(format!("{name} must contain exactly {} bytes", N)))
}

/// Load configured channels and durable state, then serve pinned peers over TCP.
/// Each configured peer is also dialed with exponential reconnect backoff.
pub async fn run_from_env() -> Result<(), RuntimeError> {
    let config = NodeConfig::from_env()?;
    let mut manager = ChannelManager::new();
    let mut configured_channels = HashSet::new();
    for channel in &config.channels {
        let channel_id = decode_fixed::<32>("channel_id", &channel.channel_id)?;
        if !configured_channels.insert(channel_id) {
            return Err(RuntimeError::Config(
                "CHANNEL_NODE_CHANNELS_FILE contains duplicate channel IDs".into(),
            ));
        }
        if channel.initial_balance_a < 0
            || channel.initial_balance_b < 0
            || channel
                .initial_balance_a
                .checked_add(channel.initial_balance_b)
                .is_none()
        {
            return Err(RuntimeError::Config(format!(
                "channel {} has invalid initial balances",
                channel.channel_id
            )));
        }
        let key_a = VerifyingKey::from_bytes(&decode_fixed::<32>(
            "party_a_public_key",
            &channel.party_a_public_key,
        )?)
        .map_err(|error| RuntimeError::Config(format!("invalid party A key: {error}")))?;
        let key_b = VerifyingKey::from_bytes(&decode_fixed::<32>(
            "party_b_public_key",
            &channel.party_b_public_key,
        )?)
        .map_err(|error| RuntimeError::Config(format!("invalid party B key: {error}")))?;
        manager.create_channel(
            channel_id,
            key_a,
            key_b,
            channel.initial_balance_a,
            channel.initial_balance_b,
        );
    }

    let file_store = Arc::new(FileStateStore::open(&config.state_path)?);
    file_store.restore_latest_states(&mut manager)?;
    let store: Arc<dyn StateStore> = file_store;
    let manager = Arc::new(RwLock::new(manager));
    let peers = Arc::new(build_peers(&config)?);
    for peer in peers.values() {
        peer.outbound.pause().await;
    }
    let trusted_peers = peers
        .values()
        .map(|peer| peer.identity.clone())
        .collect::<Vec<_>>();
    let listener = TcpListener::bind(config.listen_address).await?;
    info!(address = %config.listen_address, peer_count = peers.len(), "channel node listening");

    // The contract protocol adapter is intentionally not substituted with a
    // no-op. The watchtower runner is available, but this binary needs a real
    // Soroban transaction signer/submitter before it can safely start it.
    warn!("watchtower not started: no concrete Soroban transaction adapter is configured");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let inbound_limit = Arc::new(Semaphore::new(peers.len().max(1)));
    let local_identity = *config.identity.verifying_key().as_bytes();
    for (peer_identity, peer) in peers.iter() {
        if local_identity < *peer_identity {
            tasks.spawn(run_outbound_peer(
                peer.clone(),
                Arc::new(config.identity.clone()),
                manager.clone(),
                store.clone(),
                config.heartbeat_timeout,
                config.reconnect_delay,
                shutdown_rx.clone(),
            ));
        }
    }

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, remote_address) = accepted?;
                let permit = inbound_limit.clone().acquire_owned().await
                    .map_err(|error| RuntimeError::Config(error.to_string()))?;
                let identity = Arc::new(config.identity.clone());
                let trusted = trusted_peers.clone();
                let peers = peers.clone();
                let manager = manager.clone();
                let store = store.clone();
                let heartbeat_timeout = config.heartbeat_timeout;
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = accept_peer(
                        stream,
                        remote_address,
                        identity,
                        trusted,
                        peers,
                        manager,
                        store,
                        heartbeat_timeout,
                    ).await {
                        warn!(%remote_address, %error, "inbound peer session ended");
                    }
                });
            }
            signal = tokio::signal::ctrl_c() => {
                signal?;
                info!("shutdown requested");
                break;
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    warn!(%error, "peer task stopped unexpectedly");
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

fn build_peers(config: &NodeConfig) -> Result<HashMap<[u8; 32], Arc<PeerRuntime>>, RuntimeError> {
    let mut peers = HashMap::new();
    for entry in &config.peers {
        let identity_bytes = decode_fixed::<32>("peer identity", &entry.identity)?;
        if identity_bytes == *config.identity.verifying_key().as_bytes() {
            return Err(RuntimeError::Config(
                "CHANNEL_NODE_PEERS_FILE cannot contain this node's own identity".into(),
            ));
        }
        let identity = VerifyingKey::from_bytes(&identity_bytes)
            .map_err(|error| RuntimeError::Config(format!("invalid peer identity: {error}")))?;
        let address = entry
            .address
            .parse::<SocketAddr>()
            .map_err(|error| RuntimeError::Config(format!("invalid peer address: {error}")))?;
        let outbound = Arc::new(ReconnectSafeChannel::new(config.queue_capacity));
        if peers
            .insert(
                identity_bytes,
                Arc::new(PeerRuntime {
                    identity,
                    address,
                    outbound,
                    active_session: Mutex::new(()),
                }),
            )
            .is_some()
        {
            return Err(RuntimeError::Config(
                "peer identity is duplicated in CHANNEL_NODE_PEERS_FILE".into(),
            ));
        }
    }
    Ok(peers)
}

#[allow(clippy::too_many_arguments)]
async fn accept_peer(
    stream: TcpStream,
    remote_address: SocketAddr,
    identity: Arc<SigningKey>,
    trusted_peers: Vec<VerifyingKey>,
    peers: Arc<HashMap<[u8; 32], Arc<PeerRuntime>>>,
    manager: Arc<RwLock<ChannelManager>>,
    store: Arc<dyn StateStore>,
    heartbeat_timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let transport =
        NoiseTransport::accept_responder(stream, &identity, &trusted_peers).await?;
    let peer = peers
        .get(transport.peer_identity())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "authenticated peer is not configured",
            )
        })?
        .clone();
    let _active = peer
        .active_session
        .try_lock()
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "peer already has an active session",
            )
        })?;
    peer.outbound.resume().await;
    let result = serve_reconnectable_session(
        transport,
        manager,
        store,
        peer.outbound.clone(),
        heartbeat_timeout,
    )
    .await;
    peer.outbound.pause().await;
    if let Err(error) = result {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            format!("session from {remote_address} failed: {error}"),
        )
        .into());
    }
    Ok(())
}

async fn run_outbound_peer(
    peer: Arc<PeerRuntime>,
    identity: Arc<SigningKey>,
    manager: Arc<RwLock<ChannelManager>>,
    store: Arc<dyn StateStore>,
    heartbeat_timeout: Duration,
    initial_delay: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut delay = initial_delay.max(Duration::from_millis(100));
    loop {
        if *shutdown.borrow() {
            break;
        }
        let _active = match peer.active_session.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                if wait_or_shutdown(delay, &mut shutdown).await {
                    break;
                }
                continue;
            }
        };
        peer.outbound.pause().await;
        let attempt: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
            let stream = TcpStream::connect(peer.address).await?;
            let transport =
                NoiseTransport::connect_initiator(stream, &identity, &peer.identity).await?;
            peer.outbound.resume().await;
            serve_reconnectable_session(
                transport,
                manager.clone(),
                store.clone(),
                peer.outbound.clone(),
                heartbeat_timeout,
            )
            .await?;
            Ok(())
        }
        .await;
        peer.outbound.pause().await;
        if let Err(error) = attempt {
            warn!(address = %peer.address, %error, "peer disconnected; reconnecting");
        }
        drop(_active);
        if wait_or_shutdown(delay, &mut shutdown).await {
            break;
        }
        delay = delay.saturating_mul(2).min(Duration::from_secs(30));
    }
}

async fn wait_or_shutdown(
    delay: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(delay) => false,
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}
