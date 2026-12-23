//! Trust on first use of the clients' static KEM keys (`PROTOCOL.md §6`), on
//! two tiers. A key first seen goes on probation, in memory only, for 6
//! hours; a client present again at least 2 hours after its first proof is
//! stable, and only stable entries are written, through the driver, and kept
//! 30 days from the client's last presence. A flood of new keys turns over
//! the probation list alone: it touches no stable entry and writes nothing.
//! Nothing the network feeds grows without bound.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use convesso_core::identity::PeerId;
use convesso_core::time::Instant;

/// How long a key first seen is kept on probation.
pub const PROBATION_FOR: Duration = Duration::from_secs(6 * 3600);

/// How long after its first proof a client on probation must prove its key
/// again to become stable.
pub const PROMOTE_AFTER: Duration = Duration::from_secs(2 * 3600);

/// How long a stable entry is kept after the client's last presence.
pub const STABLE_FOR: Duration = Duration::from_secs(30 * 24 * 3600);

/// A stable entry is written again for a presence at most this often: its
/// expiry on disk lags the true one by at most this.
const REWRITE_EVERY: Duration = Duration::from_secs(24 * 3600);

/// Expired stable entries are swept this often; a lookup ignores them meanwhile.
const SWEEP_EVERY: Duration = Duration::from_secs(3600);

const HOUR_MS: u64 = 3_600_000;

/// What the driver writes: a stable entry, taken or present again, with the
/// time it writes it at; or an entry gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Write {
    Remember(PeerId, [u8; 32]),
    Forget(PeerId),
}

/// What a session's proof of a key comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    /// The key kept, or taken now.
    Kept,
    /// Another key than the one kept: the session is closed, the entry
    /// unchanged.
    Conflict { kept: [u8; 32] },
    /// A key first seen, from a prefix out of new entries for now: served,
    /// and taken at a later proof.
    Unrecorded,
}

#[derive(Debug, Clone, Copy)]
struct Probation {
    hash: [u8; 32],
    first: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Stable {
    hash: [u8; 32],
    /// 30 days after the last presence.
    expires: Instant,
    /// The expiry last written.
    written: Instant,
}

/// New probation entries a prefix may make: a token bucket in units of a
/// token-millisecond an hour, so that a rate of a few an hour stays whole.
#[derive(Debug, Clone, Copy)]
struct Allowance {
    units: u64,
    at: Instant,
}

impl Allowance {
    fn refill(&mut self, per_hour: u64, now: Instant) {
        let elapsed = now.as_millis().saturating_sub(self.at.as_millis());
        self.units = self
            .units
            .saturating_add(elapsed.saturating_mul(per_hour))
            .min(per_hour.saturating_mul(HOUR_MS));
        self.at = now;
    }
}

/// The two tiers.
pub(crate) struct Tofu {
    probation: HashMap<PeerId, Probation>,
    /// The probation entries in the order they were made, for their expiry
    /// and the eviction of the oldest; an item whose entry is gone, or was
    /// made anew, is skipped.
    order: VecDeque<(PeerId, Instant)>,
    stable: HashMap<PeerId, Stable>,
    prefixes: HashMap<IpAddr, Allowance>,
    next_sweep: Instant,
    probation_max: usize,
    stable_max: usize,
    per_prefix_hour: u64,
    writes: VecDeque<Write>,
}

impl Tofu {
    pub(crate) fn new(probation_max: usize, stable_max: usize, per_prefix_hour: u64) -> Self {
        Self {
            probation: HashMap::new(),
            order: VecDeque::new(),
            stable: HashMap::new(),
            prefixes: HashMap::new(),
            next_sweep: Instant::from_millis(0),
            probation_max: probation_max.max(1),
            stable_max: stable_max.max(1),
            per_prefix_hour,
            writes: VecDeque::new(),
        }
    }

    /// The key hash kept for `peer` at `now`, stable or on probation.
    pub(crate) fn kept(&self, peer: &PeerId, now: Instant) -> Option<[u8; 32]> {
        if let Some(stable) = self.stable.get(peer)
            && now < stable.expires
        {
            return Some(stable.hash);
        }
        self.probation
            .get(peer)
            .filter(|entry| now < entry.first.saturating_add(PROBATION_FOR))
            .map(|entry| entry.hash)
    }

    /// A session of `peer`, come from the prefix `source`, proved the key
    /// `hash` at `now`.
    pub(crate) fn prove(
        &mut self,
        peer: PeerId,
        hash: [u8; 32],
        source: IpAddr,
        now: Instant,
    ) -> Proof {
        if let Some(stable) = self.stable.get_mut(&peer)
            && now < stable.expires
        {
            if stable.hash != hash {
                return Proof::Conflict { kept: stable.hash };
            }
            stable.expires = now.saturating_add(STABLE_FOR);
            if stable.expires >= stable.written.saturating_add(REWRITE_EVERY) {
                stable.written = stable.expires;
                self.writes.push_back(Write::Remember(peer, hash));
            }
            return Proof::Kept;
        }
        if let Some(entry) = self.probation.get(&peer).copied()
            && now < entry.first.saturating_add(PROBATION_FOR)
        {
            if entry.hash != hash {
                return Proof::Conflict { kept: entry.hash };
            }
            if now >= entry.first.saturating_add(PROMOTE_AFTER) {
                self.probation.remove(&peer);
                let expires = now.saturating_add(STABLE_FOR);
                self.make_stable(peer, hash, expires, now);
                self.writes.push_back(Write::Remember(peer, hash));
            }
            return Proof::Kept;
        }
        // Unknown, or its entry expired: a key first seen.
        self.probation.remove(&peer);
        if self.stable.remove(&peer).is_some() {
            self.writes.push_back(Write::Forget(peer));
        }
        if !self.take_from(source, now) {
            return Proof::Unrecorded;
        }
        if self.probation.len() >= self.probation_max {
            self.evict_oldest_probation();
        }
        self.probation.insert(peer, Probation { hash, first: now });
        self.order.push_back((peer, now));
        if self.order.len() > self.probation_max.saturating_mul(2) {
            let probation = &self.probation;
            self.order
                .retain(|(peer, first)| probation.get(peer).is_some_and(|e| e.first == *first));
        }
        Proof::Kept
    }

    /// A stable entry written before a restart, `age` after its last
    /// presence; one older than [`STABLE_FOR`] is forgotten.
    pub(crate) fn restore(&mut self, peer: PeerId, hash: [u8; 32], age: Duration, now: Instant) {
        let Some(left) = STABLE_FOR.checked_sub(age).filter(|left| !left.is_zero()) else {
            self.writes.push_back(Write::Forget(peer));
            return;
        };
        self.probation.remove(&peer);
        let expires = now.saturating_add(left);
        self.make_stable(peer, hash, expires, now);
    }

    /// Forgets the entries past their time.
    pub(crate) fn sweep(&mut self, now: Instant) {
        while let Some(&(peer, first)) = self.order.front() {
            if now < first.saturating_add(PROBATION_FOR) {
                break;
            }
            self.order.pop_front();
            if self.probation.get(&peer).is_some_and(|e| e.first == first) {
                self.probation.remove(&peer);
            }
        }
        if now < self.next_sweep {
            return;
        }
        self.next_sweep = now.saturating_add(SWEEP_EVERY);
        self.sweep_stable(now);
        let per_hour = self.per_prefix_hour;
        self.prefixes.retain(|_, allowance| {
            allowance.refill(per_hour, now);
            allowance.units < per_hour.saturating_mul(HOUR_MS)
        });
    }

    /// The next write for the driver.
    pub(crate) fn next_write(&mut self) -> Option<Write> {
        self.writes.pop_front()
    }

    /// How many entries on probation and stable.
    pub(crate) fn sizes(&self) -> (usize, usize) {
        (self.probation.len(), self.stable.len())
    }

    fn sweep_stable(&mut self, now: Instant) {
        let writes = &mut self.writes;
        self.stable.retain(|peer, stable| {
            let live = now < stable.expires;
            if !live {
                writes.push_back(Write::Forget(*peer));
            }
            live
        });
    }

    /// Keeps `peer`'s stable entry; with the list full, an expired entry
    /// goes first, else the least recently present.
    fn make_stable(&mut self, peer: PeerId, hash: [u8; 32], expires: Instant, now: Instant) {
        if !self.stable.contains_key(&peer) && self.stable.len() >= self.stable_max {
            self.sweep_stable(now);
            if self.stable.len() >= self.stable_max
                && let Some(oldest) = self
                    .stable
                    .iter()
                    .min_by_key(|(_, stable)| stable.expires)
                    .map(|(peer, _)| *peer)
            {
                self.stable.remove(&oldest);
                self.writes.push_back(Write::Forget(oldest));
            }
        }
        self.stable.insert(
            peer,
            Stable {
                hash,
                expires,
                written: expires,
            },
        );
    }

    fn evict_oldest_probation(&mut self) {
        while let Some((peer, first)) = self.order.pop_front() {
            if self.probation.get(&peer).is_some_and(|e| e.first == first) {
                self.probation.remove(&peer);
                return;
            }
        }
    }

    /// Takes a new entry from `source`'s allowance. With the table of
    /// prefixes full, the one with the most left is forgotten and the new
    /// one starts with as much: prefixes rotating through it gain nothing.
    fn take_from(&mut self, source: IpAddr, now: Instant) -> bool {
        let per_hour = self.per_prefix_hour;
        let full = per_hour.saturating_mul(HOUR_MS);
        if !self.prefixes.contains_key(&source) {
            let mut start = Allowance {
                units: full,
                at: now,
            };
            if self.prefixes.len() >= self.probation_max {
                self.prefixes.retain(|_, allowance| {
                    allowance.refill(per_hour, now);
                    allowance.units < full
                });
                if self.prefixes.len() >= self.probation_max
                    && let Some((richest, units)) = self
                        .prefixes
                        .iter()
                        .max_by_key(|(_, allowance)| allowance.units)
                        .map(|(prefix, allowance)| (*prefix, allowance.units))
                {
                    self.prefixes.remove(&richest);
                    start.units = units;
                }
            }
            self.prefixes.insert(source, start);
        }
        let Some(allowance) = self.prefixes.get_mut(&source) else {
            return false;
        };
        allowance.refill(per_hour, now);
        if allowance.units < HOUR_MS {
            return false;
        }
        allowance.units -= HOUR_MS;
        true
    }
}
