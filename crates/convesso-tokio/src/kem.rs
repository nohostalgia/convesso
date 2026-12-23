//! The KEM of the upgrade (`PROTOCOL.md §3`) for the tokio driver: ML-KEM-768
//! from `convesso-mlkem-native`, this node's static key, and the peers'
//! static keys it has seen.
//!
//! The core asks for each operation ([`Poll::Kem`](convesso_core::endpoint::Poll::Kem)),
//! and the driver answers it on its own task before it hands the core
//! anything else: an object received waits for its operation in a slot the
//! core holds one of per upgrade, and the next object of the peer's burst,
//! a packet later, finds the slot free. An operation takes about a tenth of
//! a millisecond.

use std::collections::HashMap;

use convesso_core::identity::PeerId;
use convesso_core::pq::{ALG_ML_KEM_768, pq_key_hash};
use convesso_core::upgrade::{
    CT_LEN, EK_LEN, KemKey, KemOp, KemRequest, KemResult, KemSecret, OBJECT_AT,
};
use convesso_mlkem_native as mlkem;
use zeroize::{Zeroize, Zeroizing};

/// Bytes of a static key's seed: FIPS 203's `d ‖ z`.
pub const PQ_SEED_LEN: usize = mlkem::SEED_LEN;

/// This node's static ML-KEM-768 key pair, derived from its 64-byte seed.
///
/// The seed is what an application stores, as it stores its identity's
/// ([`identity::load_or_create`](crate::identity::load_or_create) keeps it in
/// a file beside the identity's): the key pair is derived again from it at
/// each start, and its [`pq_key_hash`](Self::pq_key_hash) is the same each
/// time. The seed is not kept; the decapsulation key is erased when the key
/// is dropped, and never printed.
pub struct PqKey {
    ek: Box<[u8; EK_LEN]>,
    dk: Box<[u8; mlkem::DECAPSULATION_KEY_LEN]>,
    hash: [u8; 32],
}

/// The seed gave no key pair: never with this build of ML-KEM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqKeyError;

impl std::fmt::Display for PqKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ML-KEM key generation failed")
    }
}

impl std::error::Error for PqKeyError {}

impl PqKey {
    /// The key pair of `seed` (ML-KEM.KeyGen_internal, FIPS 203, with `seed`
    /// = `d ‖ z`). The caller erases its own copy of the seed.
    ///
    /// # Errors
    ///
    /// [`PqKeyError`] if ML-KEM reports a failure, which this build never
    /// does.
    pub fn from_seed(seed: &[u8; PQ_SEED_LEN]) -> Result<Self, PqKeyError> {
        let mut ek = Box::new([0u8; EK_LEN]);
        let mut dk = Box::new([0u8; mlkem::DECAPSULATION_KEY_LEN]);
        mlkem::keygen_derand(seed, &mut ek, &mut dk).map_err(|_| PqKeyError)?;
        let hash = pq_key_hash(ALG_ML_KEM_768, &ek[..]);
        Ok(Self { ek, dk, hash })
    }

    /// The encapsulation key, public: what peers encapsulate to.
    #[must_use]
    pub fn encapsulation_key(&self) -> &[u8; EK_LEN] {
        &self.ek
    }

    /// The key's `pq_key_hash` (`PROTOCOL.md §3`): what a peer that knows
    /// this node names in [`BoundPq::ExpectedHash`](convesso_core::pq::BoundPq::ExpectedHash).
    #[must_use]
    pub const fn pq_key_hash(&self) -> [u8; 32] {
        self.hash
    }
}

impl Drop for PqKey {
    fn drop(&mut self) {
        self.dk.zeroize();
    }
}

impl std::fmt::Debug for PqKey {
    /// The hash alone: the key pair's secret is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKey")
            .field("pq_key_hash", &Hex(&self.hash))
            .finish_non_exhaustive()
    }
}

struct Hex<'a>(&'a [u8]);

impl std::fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The peers' static keys a driver has seen, by `pq_key_hash`, and which
/// peer's each is once a session proved it: a cache with a fixed bound, the
/// least recently used key evicted. Losing a key costs a round trip (the
/// core asks the peer for it again), never security: a key is used only for
/// the hash the policy names, or for the peer a session proved held it.
pub(crate) struct PeerKeys {
    keys: HashMap<[u8; 32], (Box<[u8; EK_LEN]>, u64)>,
    peers: HashMap<PeerId, [u8; 32]>,
    clock: u64,
    bound: usize,
}

impl PeerKeys {
    pub(crate) fn new(bound: usize) -> Self {
        Self {
            keys: HashMap::new(),
            peers: HashMap::new(),
            clock: 0,
            bound: bound.max(1),
        }
    }

    /// Holds `ek`; returns its hash.
    pub(crate) fn hold(&mut self, ek: &[u8; EK_LEN]) -> [u8; 32] {
        let hash = pq_key_hash(ALG_ML_KEM_768, ek);
        self.clock += 1;
        let clock = self.clock;
        if let Some(entry) = self.keys.get_mut(&hash) {
            entry.1 = clock;
            return hash;
        }
        if self.keys.len() >= self.bound
            && let Some(oldest) = self
                .keys
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(hash, _)| *hash)
        {
            self.keys.remove(&oldest);
            self.peers.retain(|_, held| *held != oldest);
        }
        self.keys.insert(hash, (Box::new(*ek), clock));
        hash
    }

    /// Records that `peer` holds the key with `hash`, when it is held.
    pub(crate) fn bind(&mut self, peer: PeerId, hash: [u8; 32]) {
        if self.keys.contains_key(&hash) {
            self.peers.insert(peer, hash);
        }
    }

    /// The key with `hash`, or else, with no hash named, the one `peer` was
    /// proved to hold.
    pub(crate) fn find(&mut self, peer: &PeerId, hash: Option<&[u8; 32]>) -> Option<&[u8; EK_LEN]> {
        let hash = match hash {
            Some(hash) => *hash,
            None => *self.peers.get(peer)?,
        };
        self.clock += 1;
        let clock = self.clock;
        let (ek, used) = self.keys.get_mut(&hash)?;
        *used = clock;
        Some(ek)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.keys.len()
    }
}

/// Answers `request`, whose input is `input`, writing into `frame` at
/// [`OBJECT_AT`] the object it makes: a key or a ciphertext.
pub(crate) fn answer(
    request: &KemRequest,
    input: Option<&[u8]>,
    own: &PqKey,
    keys: &mut PeerKeys,
    frame: &mut [u8],
) -> KemResult {
    match request.op {
        KemOp::Keygen { seed } => {
            let seed = Zeroizing::new(seed);
            let mut ek = [0u8; EK_LEN];
            let mut dk = Zeroizing::new([0u8; mlkem::DECAPSULATION_KEY_LEN]);
            if mlkem::keygen_derand(&seed, &mut ek, &mut dk).is_err() || !write(frame, &ek) {
                return KemResult::Failed;
            }
            KemResult::Written
        }
        KemOp::OwnKey => {
            if !write(frame, own.encapsulation_key()) {
                return KemResult::Failed;
            }
            KemResult::Written
        }
        KemOp::Encaps { to, coins } => {
            let coins = Zeroizing::new(coins);
            let ek = match to {
                KemKey::Given => {
                    let Some(ek) = input.and_then(|input| <&[u8; EK_LEN]>::try_from(input).ok())
                    else {
                        return KemResult::Failed;
                    };
                    keys.hold(ek);
                    ek
                }
                KemKey::Held { peer, hash } => match keys.find(&peer, hash.as_ref()) {
                    Some(ek) => ek,
                    None => return KemResult::NotHeld,
                },
            };
            let mut ct = [0u8; CT_LEN];
            let mut shared = Zeroizing::new([0u8; mlkem::SHARED_SECRET_LEN]);
            if mlkem::enc_derand(ek, &coins, &mut ct, &mut shared).is_err() || !write(frame, &ct) {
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
            match with {
                KemSecret::Static => decaps(&own.dk, ct),
                KemSecret::Ephemeral { seed } => {
                    // The dial's ephemeral key, generated again from its seed.
                    let seed = Zeroizing::new(seed);
                    let mut ek = [0u8; EK_LEN];
                    let mut dk = Zeroizing::new([0u8; mlkem::DECAPSULATION_KEY_LEN]);
                    if mlkem::keygen_derand(&seed, &mut ek, &mut dk).is_err() {
                        return KemResult::Failed;
                    }
                    decaps(&dk, ct)
                }
            }
        }
    }
}

fn decaps(dk: &[u8; mlkem::DECAPSULATION_KEY_LEN], ct: &[u8; CT_LEN]) -> KemResult {
    let mut shared = Zeroizing::new([0u8; mlkem::SHARED_SECRET_LEN]);
    if mlkem::dec(dk, ct, &mut shared).is_err() {
        return KemResult::Failed;
    }
    KemResult::Decapsulated { shared: *shared }
}

/// The object `result` says was written into `frame`: a key, a ciphertext,
/// or nothing.
pub(crate) fn object<'a>(result: &KemResult, frame: &'a [u8]) -> &'a [u8] {
    let len = match result {
        KemResult::Written => EK_LEN,
        KemResult::Encapsulated { .. } => CT_LEN,
        _ => 0,
    };
    frame.get(OBJECT_AT..OBJECT_AT + len).unwrap_or_default()
}

/// Writes `object` into `frame` at [`OBJECT_AT`]; false when it does not fit.
fn write(frame: &mut [u8], object: &[u8]) -> bool {
    match frame.get_mut(OBJECT_AT..OBJECT_AT + object.len()) {
        Some(field) => {
            field.copy_from_slice(object);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn ek(byte: u8) -> [u8; EK_LEN] {
        let key = PqKey::from_seed(&[byte; PQ_SEED_LEN]).unwrap();
        *key.encapsulation_key()
    }

    /// The cache keeps its bound, the least recently used key going first,
    /// and forgets whose a key was with it.
    #[test]
    fn the_cache_keeps_its_bound() {
        let mut keys = PeerKeys::new(2);
        let peer = convesso_core::identity::Identity::from_ed25519_seed(&[7; 32])
            .unwrap()
            .peer_id();
        let (a, b, c) = (ek(1), ek(2), ek(3));
        let ha = keys.hold(&a);
        let hb = keys.hold(&b);
        keys.bind(peer, ha);
        assert!(keys.find(&peer, None).is_some());
        // `a` used last: `b` goes.
        let hc = keys.hold(&c);
        assert_eq!(keys.len(), 2);
        assert!(keys.find(&peer, Some(&hb)).is_none());
        assert!(keys.find(&peer, Some(&hc)).is_some());
        // Now `a` is the oldest: it goes, and the peer's binding with it.
        keys.hold(&b);
        assert!(keys.find(&peer, None).is_none());
    }

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap()
    }

    fn bytes(value: &serde_json::Value) -> Vec<u8> {
        let text = value.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The seed `d ‖ z` of a vector's case.
    fn seed(case: &serde_json::Value) -> [u8; PQ_SEED_LEN] {
        [bytes(&case["d"]), bytes(&case["z"])]
            .concat()
            .try_into()
            .unwrap()
    }

    /// Scenario: a key from its seed matches the vectors. Each key-generation
    /// case of NIST's ACVP sample and of convesso's vectors, from its seed
    /// `d ‖ z`, gives the case's keys; and the `pq_key_hash` of each of
    /// convesso's keys is the one its vectors publish for ML-KEM-768.
    #[test]
    fn a_key_from_its_seed_matches_the_vectors() {
        let acvp = json(include_str!(
            "../../convesso-core/vectors/fips203-acvp-768.json"
        ));
        let pq = json(include_str!("../../convesso-core/vectors/pq-v2.json"));
        let cases = acvp["keyGen"].as_array().unwrap();
        let ours = pq["mlkem768"].as_array().unwrap();
        assert_eq!(cases.len() + ours.len(), 8);
        for case in cases.iter().chain(ours) {
            let key = PqKey::from_seed(&seed(case)).unwrap();
            assert_eq!(key.encapsulation_key()[..], bytes(&case["ek"]));
            assert_eq!(key.dk[..], bytes(&case["dk"]));
        }
        let mut hashed = 0;
        for vector in pq["pq_key_hash"].as_array().unwrap() {
            if vector["alg_id"] != u64::from(ALG_ML_KEM_768) {
                continue;
            }
            let case = ours.iter().find(|case| case["ek"] == vector["ek"]).unwrap();
            let key = PqKey::from_seed(&seed(case)).unwrap();
            assert_eq!(key.pq_key_hash()[..], bytes(&vector["hash"]));
            hashed += 1;
        }
        assert_eq!(hashed, 3);
    }

    /// The Debug of a key shows its hash, never its secret.
    #[test]
    fn a_key_prints_its_hash_alone() {
        let key = PqKey::from_seed(&[9; PQ_SEED_LEN]).unwrap();
        let printed = format!("{key:?}");
        let hash: String = key
            .pq_key_hash()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(printed.contains(&hash));
        let dk_start: String = key.dk[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert!(!printed.contains(&dk_start));
    }
}
