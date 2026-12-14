//! Who an endpoint is (`PROTOCOL.md §2`).
//!
//! An endpoint is dialled by its [`Address`], an Ed25519 public key. What the
//! handshake authenticates, and what an application admits, refuses and
//! compares, is its [`PeerId`]: the X25519 key converted from the address,
//! `u = (1 + y) / (1 − y)`, accepted only in its one canonical, torsion-free
//! form. That is what makes one private key exactly one identity:
//!
//! - the conversion uses only `y`, so an address and its negation give one
//!   `PeerId`; comparing `PeerId`s, never address bytes, removes that alias;
//! - X25519 ignores bit 255, accepts values at or above `p`, and with a clamped
//!   scalar cannot tell a point from the same point plus one of small order; a
//!   received static key is therefore refused unless bit 255 is clear, it is
//!   below `p`, it is on the curve and its point is torsion-free.
//!
//! The transport key never signs: its Ed25519 form only names an endpoint.

use blake2::Blake2sMac256;
use blake2::digest::{KeyInit, Mac as _};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::montgomery::MontgomeryPoint;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::handshake::{Entropy, Index};

/// The label the index key is derived under (`PROTOCOL.md §3`). It is never
/// on the wire: only this endpoint computes or checks its indices' tags.
const INDEX_LABEL: &[u8] = b"convesso-index";

/// `p = 2^255 − 19`, little-endian.
const P_BYTES: [u8; 32] = {
    let mut p = [0xFF; 32];
    p[0] = 0xED;
    p[31] = 0x7F;
    p
};

/// Whether a 255-bit little-endian value (bit 255 already clear) is at least `p`.
fn at_least_p(value: &[u8; 32]) -> bool {
    // Compare from the most significant byte down.
    for (byte, p) in value.iter().rev().zip(P_BYTES.iter().rev()) {
        if byte != p {
            return byte > p;
        }
    }
    true
}

/// Why 32 bytes are not an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// Not the canonical encoding of a point: `y ≥ p`, or a negative zero.
    NotCanonical,
    /// `y` is not the `y` of a point of the curve.
    NotOnCurve,
    /// The point has small order.
    SmallOrder,
    /// The point is not in the prime-order subgroup.
    NotTorsionFree,
}

impl core::fmt::Display for AddressError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotCanonical => "address is not a canonical point encoding",
            Self::NotOnCurve => "address is not a point of the curve",
            Self::SmallOrder => "address is a point of small order",
            Self::NotTorsionFree => "address is not in the prime-order subgroup",
        })
    }
}

impl core::error::Error for AddressError {}

/// Why 32 bytes received as a static key are not a peer identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticKeyError {
    /// Bit 255 is set: X25519 would ignore it, so it is another encoding.
    Bit255Set,
    /// The value is at least `p`: X25519 would reduce it, so it is another encoding.
    NotCanonical,
    /// The value is not the `u` of a point of the curve (it is on the twist).
    NotOnCurve,
    /// The point has small order.
    SmallOrder,
    /// The point is not in the prime-order subgroup: it is a key plus a point of
    /// small order, which X25519 cannot tell from the key itself.
    NotTorsionFree,
}

impl core::fmt::Display for StaticKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Bit255Set => "static key has bit 255 set",
            Self::NotCanonical => "static key is not reduced modulo p",
            Self::NotOnCurve => "static key is not on the curve",
            Self::SmallOrder => "static key is a point of small order",
            Self::NotTorsionFree => "static key is not in the prime-order subgroup",
        })
    }
}

impl core::error::Error for StaticKeyError {}

/// A peer's identity: its X25519 static key in canonical form.
///
/// Admit, refuse and compare peers by this, never by address bytes: an address
/// and its negation are one `PeerId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId([u8; 32]);

impl PeerId {
    /// The identity a received static key names, if it is in its one canonical
    /// form.
    ///
    /// # Errors
    ///
    /// A [`StaticKeyError`] naming the first defect found.
    pub fn from_static(bytes: [u8; 32]) -> Result<Self, StaticKeyError> {
        if bytes[31] & 0x80 != 0 {
            return Err(StaticKeyError::Bit255Set);
        }
        if at_least_p(&bytes) {
            return Err(StaticKeyError::NotCanonical);
        }
        // Either sign gives a point of the same order; `None` means `u` is not
        // on the curve (or is `−1`, which is not on it either).
        let point = MontgomeryPoint(bytes)
            .to_edwards(0)
            .ok_or(StaticKeyError::NotOnCurve)?;
        if point.is_small_order() {
            return Err(StaticKeyError::SmallOrder);
        }
        if !point.is_torsion_free() {
            return Err(StaticKeyError::NotTorsionFree);
        }
        Ok(Self(bytes))
    }

    /// A `PeerId` for bytes this endpoint did not check, because a party it
    /// authenticated vouches for them: the sender the pinned relay names, or a
    /// key this endpoint itself made into a `PeerId` earlier. Checking costs
    /// about a Diffie-Hellman, which a relayed packet cannot spend. Such a
    /// `PeerId` only labels where a packet came from: every identity that
    /// admission or a session relies on comes from a handshake, checked.
    pub(crate) const fn vouched(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes of the static key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// No peer: what a free slot of a table of peers holds, never read.
impl crate::storage::Empty for PeerId {
    const EMPTY: Self = Self([0; 32]);
}

/// An endpoint's address: an Ed25519 public key, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address {
    bytes: [u8; 32],
    peer_id: PeerId,
}

impl Address {
    /// No address: what an empty dial or fan holds until it is filled. Never
    /// handed out.
    pub(crate) const UNSET: Self = Self {
        bytes: [0; 32],
        peer_id: PeerId([0; 32]),
    };

    /// Parses an address, refusing anything but the canonical encoding of a
    /// point of the prime-order subgroup.
    ///
    /// # Errors
    ///
    /// An [`AddressError`] naming the first defect found.
    pub fn parse(bytes: [u8; 32]) -> Result<Self, AddressError> {
        let mut y = bytes;
        y[31] &= 0x7F;
        let negative = bytes[31] & 0x80 != 0;
        if at_least_p(&y) {
            return Err(AddressError::NotCanonical);
        }
        // x = 0 only for y = 1 and y = p − 1; a set sign bit there is a negative zero.
        let mut p_minus_one = P_BYTES;
        p_minus_one[0] -= 1;
        let mut one = [0u8; 32];
        one[0] = 1;
        if negative && (y == one || y == p_minus_one) {
            return Err(AddressError::NotCanonical);
        }
        let point = CompressedEdwardsY(bytes)
            .decompress()
            .ok_or(AddressError::NotOnCurve)?;
        if point.compress().to_bytes() != bytes {
            return Err(AddressError::NotCanonical);
        }
        if point.is_small_order() {
            return Err(AddressError::SmallOrder);
        }
        if !point.is_torsion_free() {
            return Err(AddressError::NotTorsionFree);
        }
        Ok(Self {
            bytes,
            peer_id: PeerId(convert(&point)),
        })
    }

    /// The identity this address converts to.
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The 32 bytes of the address.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// The Montgomery `u`-coordinate of a point, as 32 canonical bytes.
fn convert(point: &EdwardsPoint) -> [u8; 32] {
    point.to_montgomery().to_bytes()
}

/// A provisioned scalar whose public key is not its address's `PeerId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityMismatch;

impl core::fmt::Display for IdentityMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the X25519 scalar does not belong to the address")
    }
}

impl core::error::Error for IdentityMismatch {}

/// This endpoint's own identity: its address and the X25519 secret of the same key.
pub struct Identity {
    secret: StaticSecret,
    address: Address,
    /// Keyed BLAKE2s-256 of [`INDEX_LABEL`] under the X25519 scalar: what
    /// tags the indices this endpoint issues (`PROTOCOL.md §3`).
    index_key: [u8; 32],
    /// The boot every first contact names, its top bit set for an ordered
    /// epoch; 0 until it is given or drawn (`PROTOCOL.md §3`).
    boot: core::cell::Cell<u64>,
    /// The last stamp a first contact carried.
    stamp: core::cell::Cell<u64>,
}

/// The top bit of a boot: an ordered epoch, rather than a random boot id.
pub(crate) const ORDERED: u64 = 1 << 63;

/// An epoch above 2^63 - 1: it cannot be told from the ordered flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochTooLarge;

impl core::fmt::Display for EpochTooLarge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a boot epoch is below 2^63")
    }
}

impl core::error::Error for EpochTooLarge {}

impl Identity {
    /// An identity from the X25519 scalar of an Ed25519 key (the first 32 bytes
    /// of SHA-512 of its seed, unclamped) and that key's address.
    ///
    /// This is how a microcontroller is provisioned: it never needs SHA-512.
    ///
    /// # Errors
    ///
    /// [`IdentityMismatch`] when the scalar's public key is not the address's
    /// `PeerId`.
    pub fn from_parts(scalar: [u8; 32], address: Address) -> Result<Self, IdentityMismatch> {
        let mut scalar = scalar;
        let secret = StaticSecret::from(scalar);
        if PublicKey::from(&secret).as_bytes() != address.peer_id().as_bytes() {
            scalar.zeroize();
            return Err(IdentityMismatch);
        }
        let mut mac = <Blake2sMac256 as KeyInit>::new(&scalar.into());
        scalar.zeroize();
        mac.update(INDEX_LABEL);
        let index_key = mac.finalize().into_bytes().into();
        Ok(Self {
            secret,
            address,
            index_key,
            boot: core::cell::Cell::new(0),
            stamp: core::cell::Cell::new(0),
        })
    }

    /// Gives this endpoint's boot an ordered epoch: a value greater than at
    /// any earlier start of the same identity, such as the Unix time in
    /// milliseconds at start, or a counter kept across resets. Without one,
    /// the first first contact draws a random boot id. Freshness is judged
    /// on it (`PROTOCOL.md §3`): an epoch that goes back never costs a
    /// connection; its first contacts only give way first when a responder's
    /// table of pending handshakes is full.
    ///
    /// # Errors
    ///
    /// [`EpochTooLarge`] for an epoch of 2^63 or more.
    pub fn set_boot_epoch(&self, epoch: u64) -> Result<(), EpochTooLarge> {
        if epoch & ORDERED != 0 {
            return Err(EpochTooLarge);
        }
        self.boot.set(epoch | ORDERED);
        Ok(())
    }

    /// The freshness of a first contact sent at `now`: the boot (drawn the
    /// first time when no epoch was given), then a stamp above every one
    /// sent before (`PROTOCOL.md §3`).
    pub(crate) fn freshness(
        &self,
        now: crate::time::Instant,
        entropy: &mut impl Entropy,
    ) -> [u8; crate::handshake::FRESHNESS_LEN] {
        if self.boot.get() == 0 {
            let mut id = [0u8; 8];
            entropy.fill(&mut id);
            // A random boot id has its top bit clear, and is never 0, which
            // means "not yet drawn".
            let drawn = u64::from_le_bytes(id) & !ORDERED;
            self.boot.set(drawn.max(1));
        }
        let stamp = now
            .as_millis()
            .saturating_mul(1024)
            .max(self.stamp.get().saturating_add(1));
        self.stamp.set(stamp);
        let mut out = [0u8; crate::handshake::FRESHNESS_LEN];
        out[..8].copy_from_slice(&self.boot.get().to_le_bytes());
        out[8..].copy_from_slice(&stamp.to_le_bytes());
        out
    }

    /// An identity from an Ed25519 seed, deriving its X25519 scalar as RFC 8032
    /// derives the signing scalar.
    ///
    /// # Errors
    ///
    /// [`IdentityMismatch`] if the derived key fails the checks of
    /// [`Self::from_parts`]. A key derived from a seed always passes them; they
    /// are run rather than assumed.
    #[cfg(feature = "ed25519-seed")]
    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Result<Self, IdentityMismatch> {
        let signing = ed25519_dalek::SigningKey::from_bytes(seed);
        let address =
            Address::parse(signing.verifying_key().to_bytes()).map_err(|_| IdentityMismatch)?;
        Self::from_parts(signing.to_scalar_bytes(), address)
    }

    /// This endpoint's address.
    #[must_use]
    pub const fn address(&self) -> &Address {
        &self.address
    }

    /// The index key, for the test that checks it is erased.
    #[cfg(test)]
    pub(crate) const fn index_key(&self) -> &[u8; 32] {
        &self.index_key
    }

    /// This endpoint's identity as peers see it.
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.address.peer_id
    }

    pub(crate) const fn secret(&self) -> &StaticSecret {
        &self.secret
    }

    /// The tag of an index whose random half is `random`: the first 4 bytes
    /// of keyed BLAKE2s-256 of it under the index key.
    fn index_tag(&self, random: [u8; 4]) -> [u8; 4] {
        let mut mac = <Blake2sMac256 as KeyInit>::new(&self.index_key.into());
        mac.update(&random);
        let full: [u8; 32] = mac.finalize().into_bytes().into();
        let mut tag = [0u8; 4];
        tag.copy_from_slice(full.get(..4).unwrap_or(&[0; 4]));
        tag
    }

    /// A new index: 4 random bytes, then their tag, so that this endpoint
    /// recognises it later, after a restart too, with no state
    /// (`PROTOCOL.md §3`).
    pub(crate) fn issue_index(&self, entropy: &mut impl Entropy) -> Index {
        let mut random = [0u8; 4];
        entropy.fill(&mut random);
        let tag = self.index_tag(random);
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&random);
        bytes[4..].copy_from_slice(&tag);
        Index::from_le_bytes(bytes)
    }

    /// Whether this endpoint issued `index`: its tag matches its random half.
    /// A random index passes with probability 2^-32.
    #[must_use]
    pub fn issued(&self, index: Index) -> bool {
        let bytes = index.to_le_bytes();
        let mut random = [0u8; 4];
        random.copy_from_slice(bytes.get(..4).unwrap_or(&[0; 4]));
        bytes.get(4..) == Some(&self.index_tag(random)[..])
    }
}

/// The secret scalar zeroizes itself (`x25519-dalek`'s `zeroize`); the index
/// key derived from it is erased here.
impl Drop for Identity {
    fn drop(&mut self) {
        self.erase();
    }
}

impl Identity {
    /// Overwrites the index key with zeros: what dropping the identity does.
    fn erase(&mut self) {
        self.index_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    /// Scenario: a dropped identity leaves no index key. Dropping it erases
    /// it (`erase`, which `Drop` calls): the key it held is all zeros after.
    #[test]
    fn a_dropped_identity_leaves_no_index_key() {
        let mut identity = test_identity();
        assert_ne!(*identity.index_key(), [0; 32]);
        identity.erase();
        assert_eq!(*identity.index_key(), [0; 32]);
    }

    /// An identity of the committed vectors' first key.
    fn test_identity() -> Identity {
        let hex = |text: &str| -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        };
        let vectors = include_str!("../vectors/identity.json");
        let field = |name: &str| {
            let at = vectors.find(name).unwrap() + name.len();
            let rest = &vectors[at..];
            let start = rest.find('"').unwrap() + 1;
            hex(&rest[start..start + 64])
        };
        Identity::from_parts(
            field("\"x25519_scalar\":"),
            Address::parse(field("\"address\":")).unwrap(),
        )
        .unwrap()
    }
}
