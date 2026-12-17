//! ML-KEM-768 (FIPS 203) for convesso: [mlkem-native], at the release
//! pinned in `vendor.sh`, built from its portable C on every target, behind a
//! safe API.
//!
//! Only the deterministic functions: the caller gives the randomness, as a
//! seed for a key pair and as coins for an encapsulation, so that the same
//! inputs give the same key, ciphertext and secret on every target, which is
//! what the vectors check (`tests/vectors.rs`, and the firmware under QEMU).
//!
//! `no_std`, without an allocator. The outputs are written into the caller's
//! buffers: a board writes an encapsulation key or a ciphertext straight into
//! the frame it sends. Each function is `#[inline(never)]`, so that the stack
//! of the C it calls is added at one known call (`scripts/stack.py`).
//!
//! [mlkem-native]: https://github.com/pq-code-package/mlkem-native

#![no_std]

use core::ffi::c_int;

/// Bytes of an encapsulation key.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// Bytes of a decapsulation key, the encapsulation key and its hash included.
pub const DECAPSULATION_KEY_LEN: usize = 2400;
/// Bytes of a ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Bytes of a shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Bytes of a key pair's seed: FIPS 203's `d ‖ z`.
pub const SEED_LEN: usize = 64;
/// Bytes of an encapsulation's coins: FIPS 203's `m`.
pub const COINS_LEN: usize = 32;

/// The library refused a key: an encapsulation key that fails FIPS 203's
/// modulus check (§7.2), or a decapsulation key that fails its hash check
/// (§7.3). The outputs are then zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ML-KEM key refused by FIPS 203's input check")
    }
}

// The symbols of `csrc/convesso_mlkem.c`, under convesso's prefix. Every
// pointer is to an array of the length FIPS 203 gives for ML-KEM-768, and no
// two of them overlap (mlkem-native's API-CONVENTIONS.md).
unsafe extern "C" {
    fn convesso_mlkem_keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> c_int;
    fn convesso_mlkem_enc_derand(
        ct: *mut u8,
        ss: *mut u8,
        pk: *const u8,
        coins: *const u8,
    ) -> c_int;
    fn convesso_mlkem_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
}

/// Generates the key pair of `seed` (ML-KEM.KeyGen_internal, FIPS 203
/// Algorithm 16, with `seed` = `d ‖ z`): the encapsulation key into `ek`, the
/// decapsulation key into `dk`.
///
/// # Errors
///
/// None with this build's configuration; [`Refused`], with both outputs zero,
/// if the library ever reports a failure.
#[inline(never)]
pub fn keygen_derand(
    seed: &[u8; SEED_LEN],
    ek: &mut [u8; ENCAPSULATION_KEY_LEN],
    dk: &mut [u8; DECAPSULATION_KEY_LEN],
) -> Result<(), Refused> {
    // SAFETY: each pointer comes from a reference to an array of the length
    // the function reads or writes; the borrows keep them valid and apart.
    let status =
        unsafe { convesso_mlkem_keypair_derand(ek.as_mut_ptr(), dk.as_mut_ptr(), seed.as_ptr()) };
    if status == 0 {
        Ok(())
    } else {
        ek.fill(0);
        dk.fill(0);
        Err(Refused)
    }
}

/// Encapsulates to `ek` with `coins` (ML-KEM.Encaps_internal, FIPS 203
/// Algorithm 17, after the modulus check of §7.2): the ciphertext into `ct`,
/// the shared secret into `ss`.
///
/// # Errors
///
/// [`Refused`], with both outputs zero, for a key that fails the modulus
/// check.
#[inline(never)]
pub fn enc_derand(
    ek: &[u8; ENCAPSULATION_KEY_LEN],
    coins: &[u8; COINS_LEN],
    ct: &mut [u8; CIPHERTEXT_LEN],
    ss: &mut [u8; SHARED_SECRET_LEN],
) -> Result<(), Refused> {
    // SAFETY: as in `keygen_derand`.
    let status = unsafe {
        convesso_mlkem_enc_derand(
            ct.as_mut_ptr(),
            ss.as_mut_ptr(),
            ek.as_ptr(),
            coins.as_ptr(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        ct.fill(0);
        ss.fill(0);
        Err(Refused)
    }
}

/// Decapsulates `ct` with `dk` (ML-KEM.Decaps, FIPS 203 Algorithm 21, after
/// the hash check of §7.3): the shared secret into `ss`. A ciphertext that
/// was not made for `dk` gives the implicit rejection's secret, never an
/// error.
///
/// # Errors
///
/// [`Refused`], with `ss` zero, for a decapsulation key that fails the hash
/// check.
#[inline(never)]
pub fn dec(
    dk: &[u8; DECAPSULATION_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
    ss: &mut [u8; SHARED_SECRET_LEN],
) -> Result<(), Refused> {
    // SAFETY: as in `keygen_derand`.
    let status = unsafe { convesso_mlkem_dec(ss.as_mut_ptr(), ct.as_ptr(), dk.as_ptr()) };
    if status == 0 {
        Ok(())
    } else {
        ss.fill(0);
        Err(Refused)
    }
}
