//! The names of the post-quantum upgrade (`PROTOCOL.md §3`): how a side
//! authenticates its peer's static ML-KEM key, and the hash that names such a
//! key.
//!
//! Under the threat the upgrade answers, an attacker who breaks X25519, a
//! [`PeerId`](crate::identity::PeerId) is only a name to route by: what
//! authenticates a peer is the static ML-KEM key its [`BoundPq`] binds. Every
//! decision taken per key carries one, chosen locally and never negotiated.

use blake2::Blake2s256;
use blake2::digest::Digest;

/// The algorithm id of ML-KEM-768, the only one of version 2.
pub const ALG_ML_KEM_768: u8 = 0x01;

/// The context of [`pq_key_hash`]: `convesso pq static v2`.
const STATIC_HASH_CONTEXT: &[u8] = b"convesso pq static v2";

/// The hash that names a static KEM key: BLAKE2s-256 over a context
/// dedicated to version 2, the algorithm id `alg_id` and the encapsulation key
/// `ek`. An application stores and compares these 32 bytes, with the
/// algorithm id, to know a peer's key; it is what [`BoundPq::ExpectedHash`]
/// holds.
#[must_use]
pub fn pq_key_hash(alg_id: u8, ek: &[u8]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    hash.update(STATIC_HASH_CONTEXT);
    hash.update([alg_id]);
    hash.update(ek);
    hash.finalize().into()
}

/// How a side authenticates its peer's static ML-KEM key in the upgrade.
///
/// There is no default, and none is made from a
/// [`PeerId`](crate::identity::PeerId): a binding to a peer, an admission's
/// acceptance and a pinned relay each name theirs, so that the compiler, not
/// the documentation, refuses an unauthenticated binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundPq {
    /// The peer's static key must have this [`pq_key_hash`]: the side
    /// encapsulates to it only after checking, and closes at once when it
    /// differs.
    ExpectedHash([u8; 32]),
    /// The side encapsulates to the peer's static key, whatever it is, and
    /// exposes its hash on the session. The application checks it, then
    /// vouches for the session
    /// ([`Endpoint::vouch`](crate::endpoint::Endpoint::vouch)): the check is
    /// the caller's.
    ///
    /// Until the vouch, who sent what arrives on the session is
    /// authenticated only classically: the peer proved its X25519 key, and a
    /// KEM key nobody has checked yet. Against an attacker who breaks
    /// X25519 (threat B) it may be an impostor. The application uses what
    /// arrives before its vouch only for its own verification, and treats
    /// none of it as the peer's data until it has vouched. The core, and
    /// the stream layer, deliver it all the same.
    VerifyUpperLayer,
    /// The explicit opt-out: the ephemeral exchange alone. The session holds
    /// against a passive attacker, not against an active one who breaks
    /// X25519, and authenticates no one against them.
    EphemeralUnauthenticated,
}

impl BoundPq {
    /// Whether the side authenticates its peer by its static key: under
    /// [`ExpectedHash`](Self::ExpectedHash) and
    /// [`VerifyUpperLayer`](Self::VerifyUpperLayer) alike, it encapsulates to
    /// the peer's static key or asks for it.
    #[must_use]
    pub const fn authenticates(&self) -> bool {
        !matches!(self, Self::EphemeralUnauthenticated)
    }
}
