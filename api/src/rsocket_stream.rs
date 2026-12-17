//! Session resumption and per-subscriber credit for RSocket streams (#579).
//!
//! * [`ResumeBuffer`] keeps the last `capacity` frames of a stream under
//!   monotonically increasing sequence numbers. A client that reconnects with
//!   its last seen sequence gets the frames it missed. If the buffer has already
//!   dropped some of them, the resume is refused with
//!   [`ResumeError::Gap`] instead of silently skipping data.
//! * [`CreditWindow`] implements REQUEST_N. A subscriber grants credit, and the
//!   server may send only while credit remains. This is the per-subscriber
//!   backpressure for `request_channel` streams such as L2 orderbook deltas.
//!
//! The buffer is in memory. A Redis-backed implementation would expose the same
//! methods; it is not included here.

use std::collections::VecDeque;

/// Hard cap on credit a single REQUEST_N can grant, so one subscriber cannot
/// ask for an unbounded stream.
pub const MAX_REQUEST_N: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeError {
    /// The client asked to resume from a point the buffer no longer holds.
    Gap {
        requested_from: u64,
        oldest_available: u64,
    },
}

/// Bounded ring of recent frames, indexed by sequence number.
#[derive(Debug)]
pub struct ResumeBuffer<T> {
    capacity: usize,
    next_sequence: u64,
    frames: VecDeque<(u64, T)>,
}

impl<T: Clone> ResumeBuffer<T> {
    /// A buffer holding at most `capacity` frames. A capacity of zero is
    /// raised to one so the latest frame is always resumable.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_sequence: 1,
            frames: VecDeque::new(),
        }
    }

    /// Appends `frame` and returns its sequence number. The oldest frame is
    /// dropped once the buffer is full.
    pub fn push(&mut self, frame: T) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        if self.frames.len() == self.capacity {
            self.frames.pop_front();
        }
        self.frames.push_back((sequence, frame));
        sequence
    }

    /// Sequence of the oldest frame still held, or `None` if empty.
    pub fn oldest_sequence(&self) -> Option<u64> {
        self.frames.front().map(|(seq, _)| *seq)
    }

    /// Sequence of the most recent frame, or `None` if empty.
    pub fn latest_sequence(&self) -> Option<u64> {
        self.frames.back().map(|(seq, _)| *seq)
    }

    /// Frames a client that last saw `last_seen` has missed, in order.
    ///
    /// `last_seen = 0` asks for everything still held. If the frame right after
    /// `last_seen` has already been dropped, the resume fails with `Gap`.
    pub fn resume_after(&self, last_seen: u64) -> Result<Vec<(u64, T)>, ResumeError> {
        let requested_from = last_seen + 1;
        let Some(oldest) = self.oldest_sequence() else {
            // Nothing buffered: nothing was missed unless frames were produced
            // after the client's last_seen, which the caller cannot distinguish.
            return Ok(Vec::new());
        };
        if requested_from < oldest {
            return Err(ResumeError::Gap {
                requested_from,
                oldest_available: oldest,
            });
        }
        Ok(self
            .frames
            .iter()
            .filter(|(seq, _)| *seq > last_seen)
            .cloned()
            .collect())
    }
}

/// REQUEST_N credit for one subscriber. The server sends one frame per credit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CreditWindow {
    credit: u64,
}

impl CreditWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `n` credits, capped at [`MAX_REQUEST_N`] outstanding in total.
    pub fn request_n(&mut self, n: u64) {
        let room = MAX_REQUEST_N.saturating_sub(self.credit);
        self.credit += n.min(room);
    }

    /// Spends one credit. Returns `false` when none is left, and the frame
    /// must wait for the next REQUEST_N.
    pub fn try_send(&mut self) -> bool {
        if self.credit == 0 {
            return false;
        }
        self.credit -= 1;
        true
    }

    pub fn remaining(&self) -> u64 {
        self.credit
    }
}

/// Token bucket per tenant. A tenant's stream open or frame send is refused
/// once its bucket is empty, so one tenant cannot starve the others.
///
/// Time is passed in as seconds so the limiter stays deterministic.
#[derive(Debug)]
pub struct TenantLimiter {
    capacity: u64,
    refill_per_sec: u64,
    buckets: std::sync::Mutex<std::collections::HashMap<String, (u64, u64)>>,
}

impl TenantLimiter {
    /// `capacity` tokens per tenant, refilled at `refill_per_sec`.
    pub fn new(capacity: u64, refill_per_sec: u64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Takes one token for `tenant` at `now_secs`. Returns `false` when empty.
    pub fn try_acquire(&self, tenant: &str, now_secs: u64) -> bool {
        let mut buckets = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = buckets
            .entry(tenant.to_string())
            .or_insert((self.capacity, now_secs));
        let elapsed = now_secs.saturating_sub(entry.1);
        let refilled = elapsed.saturating_mul(self.refill_per_sec);
        entry.0 = entry.0.saturating_add(refilled).min(self.capacity);
        entry.1 = now_secs;
        if entry.0 == 0 {
            return false;
        }
        entry.0 -= 1;
        true
    }
}

/// Masks personal data in a metadata or payload string before it leaves the
/// server: Stellar account and contract strkeys become `[redacted-address]`,
/// and anything containing `@` becomes `[redacted-email]`. Other text is kept.
pub fn scrub_pii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut token = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '@' || ch == '.' || ch == '_' || ch == '-' {
            token.push(ch);
        } else {
            out.push_str(&redact_token(&token));
            token.clear();
            out.push(ch);
        }
    }
    out.push_str(&redact_token(&token));
    out
}

fn redact_token(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    if token.contains('@') {
        return "[redacted-email]".to_string();
    }
    let is_strkey = token.len() == 56
        && (token.starts_with('G') || token.starts_with('C'))
        && token
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b));
    if is_strkey {
        return "[redacted-address]".to_string();
    }
    token.to_string()
}
