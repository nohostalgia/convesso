//! A KEM for tests only, **with no security at all**: its ciphertext carries
//! its coins in the clear. It has ML-KEM-768's sizes and the properties the
//! upgrade's logic relies on: an encapsulation and its decapsulation agree,
//! and a ciphertext made for another key, or changed, decapsulates to an
//! unrelated secret, as ML-KEM's implicit rejection does. It answers
//! [`KemRequest`]s the way a driver would, so that the core's own tests and
//! the fuzz targets run upgrades without ML-KEM. No driver ever uses it
//! (`tests/toy_kem_confined.rs`).

use blake2::Blake2s256;
use blake2::digest::Digest;

use super::{CT_LEN, EK_LEN, KemKey, KemOp, KemRequest, KemResult, KemSecret, OBJECT_AT, SEED_LEN};
use crate::endpoint::{Endpoint, Output, Poll};
use crate::handshake::{Admission, Entropy};
use crate::identity::PeerId;
use crate::pq::{ALG_ML_KEM_768, pq_key_hash};
use crate::storage::Config;
use crate::time::Instant;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// Fills `out` with a stream drawn from `seed` under `label`.
fn expand(label: &[u8], seed: &[u8], out: &mut [u8]) {
    for (counter, chunk) in (0u32..).zip(out.chunks_mut(32)) {
        let block = hash(&[label, seed, &counter.to_le_bytes()]);
        chunk.copy_from_slice(block.get(..chunk.len()).unwrap_or_default());
    }
}

/// The toy key pair of `seed`: its encapsulation key.
#[must_use]
pub fn toy_key(seed: &[u8; SEED_LEN]) -> [u8; EK_LEN] {
    let mut ek = [0u8; EK_LEN];
    expand(b"toy ek", seed, &mut ek);
    ek
}

/// Encapsulates to `ek` with `coins`: the ciphertext and the shared secret.
#[must_use]
pub fn toy_encaps(ek: &[u8; EK_LEN], coins: &[u8; 32]) -> ([u8; CT_LEN], [u8; 32]) {
    let mut ct = [0u8; CT_LEN];
    let (head, tail) = ct.split_at_mut(64);
    head.get_mut(..32)
        .unwrap_or_default()
        .copy_from_slice(coins);
    head.get_mut(32..)
        .unwrap_or_default()
        .copy_from_slice(&hash(&[b"toy check", ek, coins]));
    expand(b"toy pad", coins, tail);
    (ct, hash(&[b"toy shared", ek, coins]))
}

/// Decapsulates `ct` with the key pair of `seed`; a ciphertext made for
/// another key gives an unrelated secret.
#[must_use]
pub fn toy_decaps(seed: &[u8; SEED_LEN], ct: &[u8]) -> [u8; 32] {
    let ek = toy_key(seed);
    let mut coins = [0u8; 32];
    coins.copy_from_slice(ct.get(..32).unwrap_or(&[0; 32]));
    let (expected, shared) = toy_encaps(&ek, &coins);
    if expected[..] == *ct {
        shared
    } else {
        hash(&[b"toy reject", seed, ct])
    }
}

/// How many peers' static keys a [`ToyKem`] holds.
const HELD: usize = 8;

/// A driver's side of the toy KEM: its node's static key pair, and the
/// peers' static keys it has seen, by hash, and by peer when it knows whose.
pub struct ToyKem {
    seed: [u8; SEED_LEN],
    held: [Option<(Option<PeerId>, [u8; EK_LEN])>; HELD],
    /// Whether it answers [`KemKey::Held`] from what it holds; when not, it
    /// always lets the core ask the peer.
    pub cache: bool,
    /// How many operations it ran.
    pub operations: usize,
}

impl ToyKem {
    /// The driver of a node whose static key pair comes from `seed`.
    #[must_use]
    pub const fn new(seed: [u8; SEED_LEN]) -> Self {
        Self {
            seed,
            held: [None; HELD],
            cache: true,
            operations: 0,
        }
    }

    /// This node's static encapsulation key.
    #[must_use]
    pub fn key(&self) -> [u8; EK_LEN] {
        toy_key(&self.seed)
    }

    /// The `pq_key_hash` of this node's static key.
    #[must_use]
    pub fn key_hash(&self) -> [u8; 32] {
        pq_key_hash(ALG_ML_KEM_768, &self.key())
    }

    /// Holds `ek`, a peer's static key, as a driver that learnt it would.
    pub fn hold(&mut self, ek: &[u8; EK_LEN]) {
        self.keep(None, ek);
    }

    /// Holds `ek` as `peer`'s static key, as a driver that learnt whose it
    /// is would.
    pub fn hold_for(&mut self, peer: PeerId, ek: &[u8; EK_LEN]) {
        self.keep(Some(peer), ek);
    }

    fn keep(&mut self, peer: Option<PeerId>, ek: &[u8; EK_LEN]) {
        let hash = pq_key_hash(ALG_ML_KEM_768, ek);
        if let Some(held) = self
            .held
            .iter_mut()
            .flatten()
            .find(|(_, held)| pq_key_hash(ALG_ML_KEM_768, &held[..]) == hash)
        {
            held.0 = held.0.or(peer);
            return;
        }
        if let Some(free) = self.held.iter_mut().find(|slot| slot.is_none()) {
            *free = Some((peer, *ek));
        }
    }

    /// The key held with `hash`, or else for `peer` when no hash is named.
    fn find(&self, peer: &PeerId, hash: Option<&[u8; 32]>) -> Option<[u8; EK_LEN]> {
        self.held
            .iter()
            .flatten()
            .find(|(whose, ek)| match hash {
                Some(hash) => pq_key_hash(ALG_ML_KEM_768, &ek[..]) == *hash,
                None => whose.as_ref() == Some(peer),
            })
            .map(|(_, ek)| *ek)
    }

    /// Runs `request`, its input `input`, writing an object into `frame` at
    /// [`OBJECT_AT`].
    pub fn answer(
        &mut self,
        request: &KemRequest,
        input: Option<&[u8]>,
        frame: &mut [u8],
    ) -> KemResult {
        self.operations += 1;
        let write = |frame: &mut [u8], object: &[u8]| {
            if let Some(field) = frame.get_mut(OBJECT_AT..OBJECT_AT + object.len()) {
                field.copy_from_slice(object);
            }
        };
        match request.op {
            KemOp::Keygen { seed } => {
                write(frame, &toy_key(&seed));
                KemResult::Written
            }
            KemOp::OwnKey => {
                write(frame, &self.key());
                KemResult::Written
            }
            KemOp::Encaps { to, coins } => {
                let ek = match to {
                    KemKey::Given => {
                        let Some(ek) = input.and_then(|input| <[u8; EK_LEN]>::try_from(input).ok())
                        else {
                            return KemResult::Failed;
                        };
                        self.hold(&ek);
                        ek
                    }
                    KemKey::Held { peer, hash } if self.cache => {
                        match self.find(&peer, hash.as_ref()) {
                            Some(ek) => ek,
                            None => return KemResult::NotHeld,
                        }
                    }
                    KemKey::Held { .. } => return KemResult::NotHeld,
                };
                let (ct, shared) = toy_encaps(&ek, &coins);
                write(frame, &ct);
                KemResult::Encapsulated {
                    shared,
                    key_hash: pq_key_hash(ALG_ML_KEM_768, &ek),
                }
            }
            KemOp::Decaps { with } => {
                let Some(ct) = input else {
                    return KemResult::Failed;
                };
                let seed = match with {
                    KemSecret::Static => self.seed,
                    KemSecret::Ephemeral { seed } => seed,
                };
                KemResult::Decapsulated {
                    shared: toy_decaps(&seed, ct),
                }
            }
        }
    }

    /// Answers `request` for `endpoint`, as a driver does between its calls:
    /// reads the input, runs the operation into `frame`, and hands back the
    /// result. Returns what the endpoint made of it.
    pub fn run<C: Config>(
        &mut self,
        endpoint: &mut Endpoint<C>,
        request: &KemRequest,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        frame: &mut [u8],
    ) -> Output<'static> {
        let mut input = [0u8; EK_LEN];
        let len = endpoint.kem_input(request.handle).map(|bytes| {
            let len = bytes.len().min(EK_LEN);
            input
                .get_mut(..len)
                .unwrap_or_default()
                .copy_from_slice(bytes.get(..len).unwrap_or_default());
            len
        });
        let result = self.answer(
            request,
            len.map(|len| input.get(..len).unwrap_or_default()),
            frame,
        );
        endpoint.kem_done(request.handle, &result, now, policy, entropy, frame)
    }

    /// Polls `endpoint`, answering at once each KEM operation it asks for, as
    /// a driver that runs them between its calls: what the endpoint made of
    /// an answer is returned as its poll would have, and [`Poll::Kem`] never
    /// is.
    pub fn poll<C: Config>(
        &mut self,
        endpoint: &mut Endpoint<C>,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Poll {
        loop {
            match endpoint.poll(now, policy, entropy, out) {
                Poll::Kem(request) => match self.run(endpoint, &request, now, policy, entropy, out)
                {
                    Output::Transmit { to, len } => return Poll::Transmit { to, len },
                    Output::Event(event) => return Poll::Event(event),
                    Output::Nothing => {}
                },
                other => return other,
            }
        }
    }
}
