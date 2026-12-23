//! The KEM of the upgrade on a board (`PROTOCOL.md §3`): ML-KEM-768 from
//! `convesso-mlkem-native`, this node's static key as the device was given
//! it, the peers' static keys in slots the integrator gives, and the pinned
//! relay's in a slot of its own, kept across resets by the integrator's
//! [`KeyStore`].
//!
//! The runner answers each operation the core asks for at the top of its
//! loop, in a function that is not inlined: the C's stack is then a sibling
//! of the core's deepest call, not added to it. An object goes straight into
//! the frame that carries it, and a decapsulation key lives on the stack for
//! its one operation, then is zeroed. This node's decapsulation key is never
//! kept: each decapsulation with it derives the key pair again from the seed,
//! and checks the encapsulation key it gets against the one given.

use convesso_core::identity::PeerId;
use convesso_core::pq::{ALG_ML_KEM_768, pq_key_hash};
use convesso_core::storage::Maybe;
use convesso_core::upgrade::{CT_LEN, KemKey, KemOp, KemResult, KemSecret, OBJECT_AT, SEED_LEN};
use convesso_mlkem_native as mlkem;
use zeroize::{Zeroize, Zeroizing};

pub use convesso_core::upgrade::EK_LEN;

/// Bytes of a static key's seed: FIPS 203's `d ‖ z`.
pub const PQ_SEED_LEN: usize = SEED_LEN;

/// This node's static ML-KEM-768 key, as the device was given it: the
/// 64-byte seed, the secret, and the encapsulation key derived from it on
/// the host, both where the integrator keeps them, as in the provisioning
/// [`record`](crate::record). The driver reads the encapsulation key where it
/// lies, in flash for a record kept there, and never copies it into RAM.
///
/// [`start`](crate::start) refuses a seed never provisioned (all zero bytes,
/// or all `0xff`, as erased flash reads). An encapsulation key that is not
/// the seed's fails every decapsulation with the static key, which checks
/// it: the upgrades in which peers authenticate this node then fail.
#[derive(Clone, Copy)]
pub struct PqKey<'d> {
    seed: &'d [u8; PQ_SEED_LEN],
    ek: &'d [u8; EK_LEN],
}

impl<'d> PqKey<'d> {
    /// The key of `seed`, whose encapsulation key is `ek`.
    #[must_use]
    pub const fn new(seed: &'d [u8; PQ_SEED_LEN], ek: &'d [u8; EK_LEN]) -> Self {
        Self { seed, ek }
    }

    /// The encapsulation key, public: what peers encapsulate to.
    #[must_use]
    pub const fn encapsulation_key(&self) -> &'d [u8; EK_LEN] {
        self.ek
    }

    /// The key's `pq_key_hash` (`PROTOCOL.md §3`): what a peer that knows
    /// this node names in [`BoundPq::ExpectedHash`](convesso_core::pq::BoundPq::ExpectedHash).
    #[must_use]
    pub fn pq_key_hash(&self) -> [u8; 32] {
        pq_key_hash(ALG_ML_KEM_768, self.ek)
    }

    /// Whether a seed was provisioned: one of all zero bytes, or all `0xff`,
    /// is a record's place never written.
    pub(crate) fn provisioned(&self) -> bool {
        let first = self.seed.first().copied().unwrap_or(0);
        !((first == 0 || first == 0xff) && self.seed.iter().all(|byte| *byte == first))
    }
}

impl core::fmt::Debug for PqKey<'_> {
    /// Nothing of the seed: the secret is never printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqKey(..)")
    }
}

/// A slot for a peer's static key, which the driver encapsulates to when the
/// peer is authenticated by it: given by the integrator, as many as it
/// spends RAM on (about 1.25 KB each), none included, built at compile time.
/// Without a slot for a peer's key, each opening that authenticates the peer
/// asks it for its key, a round trip and 1.2 KB more. The least recently used
/// key makes room for a new one; losing one costs that round trip, never
/// security, since a key is used only for the hash the policy names or for
/// the peer a session proved held it.
pub struct PeerKey {
    ek: [u8; EK_LEN],
    /// The key's hash; none in a free slot.
    hash: Maybe<[u8; 32]>,
    /// The peer a session proved holds it.
    peer: Maybe<PeerId>,
    used: u32,
}

impl PeerKey {
    /// A free slot.
    pub const EMPTY: Self = Self {
        ek: [0; EK_LEN],
        hash: Maybe::None,
        peer: Maybe::None,
        used: 0,
    };

    /// A free slot.
    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }
}

impl Default for PeerKey {
    fn default() -> Self {
        Self::new()
    }
}

/// Where the pinned relay's static key (1,184 bytes, public) is kept across
/// resets: flash or NVS, the integrator's (`DESIGN.md §5`). The runner loads
/// it when the node starts and when the relay changes, and checks it against
/// the hash the relay's location names, so that what the store gives cannot
/// make another relay accepted; it stores a key only when the relay gave a
/// new one that its location names. With a key kept, a relay session after a
/// reset asks the relay for it no more: a KEM operation and a round trip
/// fewer. `()` keeps nothing.
#[allow(
    async_fn_in_trait,
    reason = "the runner awaits these on one executor; no Send bound is wanted"
)]
pub trait KeyStore {
    /// Reads the key last stored into `ek`; returns whether one was.
    async fn load(&mut self, ek: &mut [u8; EK_LEN]) -> bool;

    /// Stores `ek` in place of the key stored. A failure costs the next
    /// start a round trip, nothing more.
    async fn store(&mut self, ek: &[u8; EK_LEN]);
}

impl KeyStore for () {
    async fn load(&mut self, _ek: &mut [u8; EK_LEN]) -> bool {
        false
    }

    async fn store(&mut self, _ek: &[u8; EK_LEN]) {}
}

/// The keys of others the node starts with: slots for peers' keys, and the
/// store of the relay's.
pub struct KnownKeys<'d, S: KeyStore> {
    /// Slots for peers' static keys, built at compile time; may be empty.
    pub peers: &'d mut [PeerKey],
    /// Where the pinned relay's key is kept across resets; `()` for nowhere.
    pub relay: S,
}

/// The pinned relay's static key, in a slot of its own.
pub(crate) struct RelayKey {
    ek: [u8; EK_LEN],
    /// The hash of `ek` when it holds the pinned relay's key, the one its
    /// location names.
    hash: Maybe<[u8; 32]>,
    /// The hash of the key the store holds, when known.
    stored: Maybe<[u8; 32]>,
}

impl RelayKey {
    pub(crate) const EMPTY: Self = Self {
        ek: [0; EK_LEN],
        hash: Maybe::None,
        stored: Maybe::None,
    };

    /// Loads the key `store` holds, held when its hash is `expected`, the one
    /// the relay's location names; without one, nothing is held.
    pub(crate) async fn load(&mut self, store: &mut impl KeyStore, expected: Option<[u8; 32]>) {
        self.hash = Maybe::None;
        let Some(expected) = expected else {
            return;
        };
        if !store.load(&mut self.ek).await {
            self.stored = Maybe::None;
            return;
        }
        let hash = pq_key_hash(ALG_ML_KEM_768, &self.ek);
        self.stored = Maybe::Some(hash);
        if hash == expected {
            self.hash = Maybe::Some(hash);
        }
    }

    /// A static key received in an upgrade: held when it is the one
    /// `expected` names. Returns whether the store does not hold it yet.
    pub(crate) fn receive(&mut self, ek: &[u8; EK_LEN], expected: Option<[u8; 32]>) -> bool {
        let Some(expected) = expected else {
            return false;
        };
        if self.hash == Maybe::Some(expected) {
            return false;
        }
        if pq_key_hash(ALG_ML_KEM_768, ek) != expected {
            return false;
        }
        self.ek = *ek;
        self.hash = Maybe::Some(expected);
        self.stored != Maybe::Some(expected)
    }

    /// Stores the key held, as the store now holds it.
    pub(crate) async fn store(&mut self, store: &mut impl KeyStore) {
        if let Maybe::Some(hash) = self.hash {
            store.store(&self.ek).await;
            self.stored = Maybe::Some(hash);
        }
    }
}

/// The peers' keys: the slots the integrator gave, and a clock for their
/// use.
pub(crate) struct PeerKeys<'d> {
    slots: &'d mut [PeerKey],
    clock: u32,
}

impl<'d> PeerKeys<'d> {
    pub(crate) fn new(slots: &'d mut [PeerKey]) -> Self {
        for slot in slots.iter_mut() {
            slot.hash = Maybe::None;
            slot.peer = Maybe::None;
        }
        Self { slots, clock: 0 }
    }

    fn tick(&mut self) -> u32 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    /// Holds `ek`, in the slot of the least recently used key when none is
    /// free.
    fn hold(&mut self, ek: &[u8; EK_LEN]) {
        let hash = pq_key_hash(ALG_ML_KEM_768, ek);
        let now = self.tick();
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.hash == Maybe::Some(hash))
        {
            slot.used = now;
            return;
        }
        // A free slot first, then the one unused the longest.
        let oldest = self.slots.iter_mut().max_by_key(|slot| match slot.hash {
            Maybe::None => u64::MAX,
            Maybe::Some(_) => u64::from(now.wrapping_sub(slot.used)),
        });
        if let Some(slot) = oldest {
            slot.ek = *ek;
            slot.hash = Maybe::Some(hash);
            slot.peer = Maybe::None;
            slot.used = now;
        }
    }

    /// Records that `peer` holds the key with `hash`, when it is held.
    pub(crate) fn bind(&mut self, peer: PeerId, hash: [u8; 32]) {
        for slot in self.slots.iter_mut() {
            if slot.peer == Maybe::Some(peer) {
                slot.peer = Maybe::None;
            }
        }
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.hash == Maybe::Some(hash))
        {
            slot.peer = Maybe::Some(peer);
        }
    }

    /// The key with `hash`, or else, with no hash named, the one `peer` was
    /// proved to hold.
    fn find(&mut self, peer: &PeerId, hash: Option<&[u8; 32]>) -> Option<&[u8; EK_LEN]> {
        let now = self.tick();
        let slot = self.slots.iter_mut().find(|slot| match hash {
            Some(hash) => slot.hash == Maybe::Some(*hash),
            None => slot.hash.is_some() && slot.peer == Maybe::Some(*peer),
        })?;
        slot.used = now;
        Some(&slot.ek)
    }
}

/// Answers the operation `op`, whose input is `input`, writing into `frame` at
/// [`OBJECT_AT`] the object it makes: a key or a ciphertext. Not inlined, so
/// that its stack, the C's and a decapsulation key's, is its own.
#[inline(never)]
pub(crate) fn answer(
    op: &KemOp,
    input: Option<&[u8]>,
    own: &PqKey<'_>,
    relay: &RelayKey,
    peers: &mut PeerKeys<'_>,
    frame: &mut [u8],
) -> KemResult {
    match op {
        KemOp::Keygen { seed } => {
            let mut dk = Zeroizing::new([0u8; mlkem::DECAPSULATION_KEY_LEN]);
            match object(frame).map(|ek| mlkem::keygen_derand(seed, ek, &mut dk)) {
                Some(Ok(())) => KemResult::Written,
                _ => KemResult::Failed,
            }
        }
        KemOp::OwnKey => match object(frame) {
            Some(field) => {
                field.copy_from_slice(own.ek);
                KemResult::Written
            }
            None => KemResult::Failed,
        },
        KemOp::Encaps { to, coins } => {
            let ek = match to {
                KemKey::Given => {
                    let Some(ek) = input.and_then(|input| <&[u8; EK_LEN]>::try_from(input).ok())
                    else {
                        return KemResult::Failed;
                    };
                    peers.hold(ek);
                    ek
                }
                KemKey::Held { peer, hash } => {
                    let relays = match (relay.hash, hash) {
                        (Maybe::Some(held), Some(hash)) => held == *hash,
                        _ => false,
                    };
                    if relays {
                        &relay.ek
                    } else if let Some(ek) = peers.find(peer, hash.as_ref()) {
                        ek
                    } else {
                        return KemResult::NotHeld;
                    }
                }
            };
            let Some(ct) = frame
                .get_mut(OBJECT_AT..OBJECT_AT + CT_LEN)
                .and_then(|field| <&mut [u8; CT_LEN]>::try_from(field).ok())
            else {
                return KemResult::Failed;
            };
            let mut shared = Zeroizing::new([0u8; mlkem::SHARED_SECRET_LEN]);
            if mlkem::enc_derand(ek, coins, ct, &mut shared).is_err() {
                return KemResult::Failed;
            }
            KemResult::Encapsulated {
                shared: *shared,
                key_hash: pq_key_hash(ALG_ML_KEM_768, ek),
            }
        }
        KemOp::Decaps { with } => {
            let Some(ct) = input.and_then(|input| <&[u8; CT_LEN]>::try_from(input).ok()) else {
                return KemResult::Failed;
            };
            // The key pair is derived again from its seed, the encapsulation
            // key into the frame, which sends nothing for a decapsulation.
            let (seed, check) = match with {
                KemSecret::Static => (own.seed, Some(own.ek)),
                KemSecret::Ephemeral { seed } => (seed, None),
            };
            let mut dk = Zeroizing::new([0u8; mlkem::DECAPSULATION_KEY_LEN]);
            let Some(ek) = object(frame) else {
                return KemResult::Failed;
            };
            if mlkem::keygen_derand(seed, ek, &mut dk).is_err() {
                return KemResult::Failed;
            }
            // This node's key: the encapsulation key given must be the
            // seed's, or peers encapsulate to a key it cannot open.
            if check.is_some_and(|given| given != ek) {
                return KemResult::Failed;
            }
            let mut shared = Zeroizing::new([0u8; mlkem::SHARED_SECRET_LEN]);
            if mlkem::dec(&dk, ct, &mut shared).is_err() {
                return KemResult::Failed;
            }
            KemResult::Decapsulated { shared: *shared }
        }
    }
}

/// The frame's field at [`OBJECT_AT`] for a key.
fn object(frame: &mut [u8]) -> Option<&mut [u8; EK_LEN]> {
    frame
        .get_mut(OBJECT_AT..OBJECT_AT + EK_LEN)
        .and_then(|field| <&mut [u8; EK_LEN]>::try_from(field).ok())
}

/// Zeroes the seeds and coins `op` carries, once it is answered.
pub(crate) fn erase(op: &mut KemOp) {
    match op {
        KemOp::Keygen { seed }
        | KemOp::Decaps {
            with: KemSecret::Ephemeral { seed },
        } => seed.zeroize(),
        KemOp::Encaps { coins, .. } => coins.zeroize(),
        KemOp::Decaps {
            with: KemSecret::Static,
        }
        | KemOp::OwnKey => {}
    }
}

#[cfg(test)]
mod tests;
