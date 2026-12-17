# Channel Node - Off-Chain Layer-2 State Channel Daemon

Issue #322 - Off-Chain Layer-2 State Channel Framework for High-Frequency Rental Micropayments

## Overview

The channel-node daemon manages off-chain bidirectional payment channel state for high-frequency micropayment streaming. It maintains signed state updates with Ed25519 keypairs and monotonic sequence numbers, enabling thousands of transactions off-chain before a single on-chain settlement.

## Architecture

### Components

- **Channel Manager**: Maintains active channel state, restored from the durable journal
- **State Update Protocol**: Handles bidirectional signed state exchange between parties
- **Signature Verification**: Validates Ed25519 signatures on all state transitions

### State Update Flow

```
Party A                 Channel Node A          Channel Node B                 Party B
  |                           |                        |                           |
  |--ProposeState(seq=1)----->|                        |                           |
  |                           |---StateUpdate--------->|                           |
  |                           |                        |---Validate Signatures---->|
  |                           |                        |<--AcceptState-------------|
  |                           |<--Acknowledgement------|                           |
  |<--StateConfirmed----------|                        |                           |
```

## Features

- ✅ Bidirectional state exchange with Ed25519 signatures
- ✅ Monotonic sequence number enforcement
- ✅ Balance conservation validation
- ✅ Support for 5000+ micropayments per channel
- ✅ Cooperative closure protocol
- ✅ State serialization for on-chain settlement
- Noise XX peer authentication, with Ed25519 identity proofs bound to Noise static keys
- Length-prefixed encrypted frames capped at 64 KiB, heartbeat deadlines, and bounded backpressure
- Append-only, fsynced journal for accepted states and verified HTLC preimages
- Watchtower interface/loop for newer-state counter-disputes and invalid-state fraud proofs

## Secure transport and durable acceptance

`transport::NoiseTransport` exposes initiator and responder handshakes. Each peer
must provide its Ed25519 signing key and pin the expected peer's Ed25519 public
key. The Noise XX handshake uses X25519/ChaChaPoly/SHA-256 and requires each peer
to sign its Noise static key before encrypted application frames are accepted.
Call `heartbeat()` periodically; a missing response fails after the configured
heartbeat timeout. `ReconnectSafeChannel` provides a bounded outbound queue that
can be paused during disconnects and resumed without dropping queued messages.

The executable loads channel metadata from `CHANNEL_NODE_CHANNELS_FILE`, then
calls `restore_latest_states` on the journal selected by
`CHANNEL_NODE_STATE_PATH`. Proposals and HTLC preimages are acknowledged only
after `sync_data` succeeds. The journal stores preimages by channel and payment
hash.

## TCP service configuration

The daemon now runs a TCP listener and reconnecting peer dialers. Configure:

- `CHANNEL_NODE_IDENTITY_HEX`: 32-byte Ed25519 seed, hex encoded.
- `CHANNEL_NODE_LISTEN_ADDR`: bind address, for example `0.0.0.0:8080`.
- `CHANNEL_NODE_PEERS_FILE`: JSON array of pinned peer identities and direct
  socket addresses, e.g. `[{"identity":"<32-byte-hex-public-key>","address":"node-b.example:8080"}]`.
- `CHANNEL_NODE_CHANNELS_FILE`: JSON array of `channel_id`,
  `party_a_public_key`, `party_b_public_key` (all hex), and
  `initial_balance_a` / `initial_balance_b` values.
- `CHANNEL_NODE_STATE_PATH`: durable append-only journal path.
- Optional: `CHANNEL_NODE_QUEUE_CAPACITY` (default 64),
  `CHANNEL_NODE_HEARTBEAT_SECS` (default 30), and
  `CHANNEL_NODE_RECONNECT_MILLIS` (default 500).

For each peer pair, the node with the lexicographically lower Ed25519 public key
dials and the other accepts, avoiding duplicate simultaneous connections.
Connections use direct TCP; NAT traversal, relays, and peer discovery are not
implemented. The reconnect-persistent bounded queue pauses when a session ends
and resumes only after a new pinned Noise handshake succeeds.

## Watchtower integration

`watchtower::Watchtower` implements the dispute scan, newer-state countering,
and contract-compatible fraud-proof selection. However, the executable does
not start it yet: this crate has no concrete Soroban transaction signer,
simulation/assembly flow, or RPC submit/status adapter. `StateChannelContract`
is an integration interface, not an RPC implementation; no no-op adapter is
provided. The watchtower remains incomplete until a verified Soroban RPC
adapter is added and configured.

## Usage

### Running the Daemon

```bash
cargo run --release
```

The daemon requires the `CHANNEL_NODE_*` variables described above and exits
with a configuration error if they are missing.

### Integration with On-Chain Contract

The daemon produces `ChannelState` objects ready for on-chain settlement:

```rust
pub struct ChannelState {
    pub channel_id: [u8; 32],
    pub sequence: u64,
    pub balance_a: i64,
    pub balance_b: i64,
    pub sig_a: [u8; 64],  // Ed25519 signature from party A
    pub sig_b: [u8; 64],  // Ed25519 signature from party B
}
```

These states can be submitted to the Soroban contract for:
- Cooperative closure via `close_channel()`
- Dispute initiation via `initiate_dispute()`
- Challenge submission via `challenge_dispute()`

## Performance

Demonstrated capacity:
- ✅ 5,000 off-chain micropayments per channel
- ✅ Single on-chain settlement transaction
- ✅ Sub-millisecond state update latency
- ✅ Zero on-chain transaction fees for off-chain operations

## Security Guarantees

1. **Signature Verification**: Every state update requires valid Ed25519 signatures from both parties
2. **Monotonic Sequence**: Sequence numbers must strictly increase, preventing replay attacks
3. **Balance Conservation**: Sum of balances always equals total channel capacity
4. **Dispute Protection**: Latest signed state is always available for on-chain dispute resolution

## Testing

```bash
# Run unit tests
cargo test

# Run with logging
RUST_LOG=debug cargo test -- --nocapture
```

## Production Deployment

The TCP/Noise peer service and local durable journal are implemented. Production
deployments still need to provision reachable peer addresses, secure identity
secrets, and add the Soroban RPC watchtower adapter described above.

## Integration with Tessera Ecosystem

The channel-node enables:
- **Fractional Rental Yields**: Stream per-second rental payments to token holders
- **High-Frequency Trading**: Support DEX order book updates off-chain
- **Micropayment Services**: Enable pay-per-use API access, streaming media, etc.

## License

Apache-2.0
