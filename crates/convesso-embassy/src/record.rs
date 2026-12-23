//! The provisioning record: an embedded device is given its identity and its
//! static ML-KEM key, and never makes either (`DESIGN.md §5`).
//!
//! ```text
//! scalar (32)      the X25519 static scalar
//! address (32)     the Ed25519 public key, which peers know the device by
//! pq seed (64)     the static ML-KEM-768 key's seed, FIPS 203's d ‖ z
//! pq key (1,184)   its encapsulation key, derived from the seed
//! ```
//!
//! Written on the host from the tokio driver's key files (the `provision`
//! example of `convesso-tokio`), stored where the integrator chooses, and
//! read at start: flash, for the encapsulation key, which the driver reads
//! where it lies and never copies into RAM. The device derives neither its
//! identity nor its encapsulation key, so it needs neither SHA-512 nor
//! Ed25519 code; it derives its ML-KEM key pair from the seed only for a
//! decapsulation, and checks the encapsulation key it gets against the
//! record's. The record holds two private keys: whoever reads it has the
//! device's identity, and protecting it (read-out protection, a secure
//! element) is the integrator's.

use convesso_core::identity::{Address, Identity};
use convesso_mlkem_native as mlkem;
use zeroize::Zeroizing;

use crate::kem::{EK_LEN, PQ_SEED_LEN, PqKey};

/// Where the ML-KEM seed starts.
const PQ_SEED_AT: usize = 64;
/// Where the encapsulation key starts.
const PQ_KEY_AT: usize = PQ_SEED_AT + PQ_SEED_LEN;

/// The length of a provisioning record.
pub const RECORD_LEN: usize = PQ_KEY_AT + EK_LEN;

/// A record whose two halves do not belong to one key, or whose address is
/// not a valid one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRecord;

impl core::fmt::Display for InvalidRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the provisioning record's scalar and address do not belong to one key")
    }
}

impl core::error::Error for InvalidRecord {}

/// The identity a record gives.
///
/// # Errors
///
/// [`InvalidRecord`] when the address is not a valid one, or the scalar is not
/// that address's.
pub fn identity(record: &[u8; RECORD_LEN]) -> Result<Identity, InvalidRecord> {
    let scalar: [u8; 32] = field(record, 0).ok_or(InvalidRecord)?;
    let address: [u8; 32] = field(record, 32).ok_or(InvalidRecord)?;
    let address = Address::parse(address).map_err(|_| InvalidRecord)?;
    Identity::from_parts(scalar, address).map_err(|_| InvalidRecord)
}

/// The static ML-KEM key a record gives, read where the record lies. Whether
/// a seed was provisioned is checked by [`start`](crate::start).
#[must_use]
pub fn pq_key(record: &[u8; RECORD_LEN]) -> PqKey<'_> {
    let (_, rest) = record.split_at(PQ_SEED_AT);
    let (seed, ek) = rest.split_at(PQ_SEED_LEN);
    // The lengths are the record's own: these never fail.
    match (
        <&[u8; PQ_SEED_LEN]>::try_from(seed),
        <&[u8; EK_LEN]>::try_from(ek),
    ) {
        (Ok(seed), Ok(ek)) => PqKey::new(seed, ek),
        _ => PqKey::new(&[0; PQ_SEED_LEN], &[0; EK_LEN]),
    }
}

/// The record of an identity's parts and of the ML-KEM key of `pq_seed`,
/// whose encapsulation key is derived here: what the provisioning tool
/// writes.
///
/// # Errors
///
/// [`InvalidRecord`] if ML-KEM reports a failure for the seed, which this
/// build never does.
pub fn write(
    scalar: &[u8; 32],
    address: &Address,
    pq_seed: &[u8; PQ_SEED_LEN],
) -> Result<[u8; RECORD_LEN], InvalidRecord> {
    let mut record = [0u8; RECORD_LEN];
    let (identity, pq) = record.split_at_mut(PQ_SEED_AT);
    let (first, second) = identity.split_at_mut(32);
    first.copy_from_slice(scalar);
    second.copy_from_slice(address.as_bytes());
    let (seed, ek) = pq.split_at_mut(PQ_SEED_LEN);
    seed.copy_from_slice(pq_seed);
    let ek = <&mut [u8; EK_LEN]>::try_from(ek).map_err(|_| InvalidRecord)?;
    let mut dk = Zeroizing::new([0u8; mlkem::DECAPSULATION_KEY_LEN]);
    mlkem::keygen_derand(pq_seed, ek, &mut dk).map_err(|_| InvalidRecord)?;
    Ok(record)
}

/// The 32 bytes of `record` at `at`.
fn field(record: &[u8; RECORD_LEN], at: usize) -> Option<[u8; 32]> {
    record.get(at..at + 32)?.try_into().ok()
}

#[cfg(test)]
mod tests;
