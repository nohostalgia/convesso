//! Entropy from the chip's generator: randomness comes from a secure
//! generator, or nothing starts (`DESIGN.md §5`).
//!
//! A microcontroller has no operating system to ask: the core's entropy comes
//! from the chip's hardware generator, through [`SecureRng`]. There is no
//! fallback: a chip without a generator fit for cryptography cannot implement
//! [`SecureRng`] honestly, and must be given a secure element or not use the
//! driver.
//!
//! The core does not draw from the hardware directly, but from a generator
//! over ChaCha20 seeded by it (`DESIGN.md §5`):
//!
//! ```text
//! start     two hardware blocks of 32 bytes, each health-tested -> the key
//! a draw    ChaCha20(key, nonce 0): its first 32 bytes the next key, the
//!           old one overwritten (fast key erasure); the next ones the draw
//! reseed    every 1 KiB drawn, or 256 draws: a hardware block, health-tested,
//!           mixed into the key
//! a block   fails its health test when equal to the one before, all zeros
//!           or all ones, or holding a run of 8 equal bytes
//! ```
//!
//! A block that fails its test, or a hardware read that fails, refuses the
//! start; after it, stops the device: the core is never handed bytes from a
//! generator that stuck.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use convesso_core::handshake::Entropy;
use zeroize::Zeroize;

/// The generator could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngFailed;

impl core::fmt::Display for RngFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the hardware random generator could not be read")
    }
}

impl core::error::Error for RngFailed {}

/// A cryptographically secure generator: the chip's hardware one, or a secure
/// element. Implement it only for a source fit for keys.
pub trait SecureRng {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// [`RngFailed`] when the generator cannot be read, for instance when its
    /// health test fails.
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngFailed>;
}

/// No generator yet: a slot not started. Every read fails, as a generator
/// that fails does, so the core is never handed predictable bytes; but no
/// handle exists to ask for one before the start gives the slot its own.
impl SecureRng for Option<&mut (dyn SecureRng + Send)> {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngFailed> {
        match self {
            Some(rng) => rng.try_fill(dest),
            None => Err(RngFailed),
        }
    }
}

/// Bytes drawn between two reseeds from the hardware.
pub(crate) const RESEED_BYTES: u32 = 1024;
/// Draws between two reseeds from the hardware.
pub(crate) const RESEED_DRAWS: u32 = 256;
/// The repetition count's cutoff (SP 800-90B §4.4.1), over bytes: a block
/// holding this many equal bytes in a row fails.
const REPETITION_CUTOFF: usize = 8;

/// A block of the hardware's output.
type Block = [u8; 32];

/// Whether `block`, read after `previous`, passes the health test: not equal
/// to it, not all zeros nor all ones, and no run of 8 equal bytes.
fn healthy(block: &Block, previous: Option<&Block>) -> bool {
    let mut run = 1;
    let mut longest = 1;
    for pair in block.windows(2) {
        run = if pair.first() == pair.get(1) {
            run + 1
        } else {
            1
        };
        longest = longest.max(run);
    }
    previous != Some(block)
        && block.iter().any(|&b| b != 0)
        && block.iter().any(|&b| b != 0xFF)
        && longest < REPETITION_CUTOFF
}

/// The core's entropy: a generator over ChaCha20, seeded and reseeded from a
/// [`SecureRng`] whose every block is health-tested (the module's text).
pub(crate) struct Checked<R> {
    rng: R,
    key: Block,
    /// The last hardware block, which the next must differ from.
    last: Block,
    /// Bytes and draws left before the next reseed: none in a slot not
    /// started, whose empty state is all zero bytes (`DESIGN.md §2`).
    bytes_left: u32,
    draws_left: u32,
}

impl<R> Checked<R> {
    /// A slot not started: its first draw reseeds, from `rng`.
    pub(crate) const fn unstarted(rng: R) -> Self {
        Self {
            rng,
            key: [0; 32],
            last: [0; 32],
            bytes_left: 0,
            draws_left: 0,
        }
    }
}

impl<R: SecureRng> Checked<R> {
    /// Seeds the generator from two blocks of `rng`, each health-tested.
    ///
    /// # Errors
    ///
    /// [`RngFailed`] when `rng` cannot be read, or a block fails its test: a
    /// generator stuck from the start, or one that repeats itself.
    pub(crate) fn new(rng: R) -> Result<Self, RngFailed> {
        let mut checked = Self::unstarted(rng);
        let mut first = checked.block(None)?;
        let second = checked.block(Some(&first))?;
        for (key, (a, b)) in checked.key.iter_mut().zip(first.iter().zip(&second)) {
            *key = a ^ b;
        }
        first.zeroize();
        checked.bytes_left = RESEED_BYTES;
        checked.draws_left = RESEED_DRAWS;
        Ok(checked)
    }

    /// A block of the hardware, health-tested against `previous`, then
    /// remembered as the last.
    fn block(&mut self, previous: Option<&Block>) -> Result<Block, RngFailed> {
        let mut block = [0u8; 32];
        self.rng.try_fill(&mut block)?;
        if !healthy(&block, previous) {
            block.zeroize();
            return Err(RngFailed);
        }
        self.last = block;
        Ok(block)
    }

    /// Mixes a fresh hardware block into the key.
    fn reseed(&mut self) -> Result<(), RngFailed> {
        let last = self.last;
        let mut fresh = self.block(Some(&last))?;
        for (key, b) in self.key.iter_mut().zip(&fresh) {
            *key ^= b;
        }
        fresh.zeroize();
        self.bytes_left = RESEED_BYTES;
        self.draws_left = RESEED_DRAWS;
        Ok(())
    }
}

impl<R: SecureRng> Entropy for Checked<R> {
    #[allow(
        clippy::panic,
        reason = "a generator that fails after its check must not give the core predictable bytes"
    )]
    #[inline(never)]
    fn fill(&mut self, dest: &mut [u8]) {
        if (self.bytes_left == 0 || self.draws_left == 0) && self.reseed().is_err() {
            panic!("the hardware random generator failed");
        }
        draw(&mut self.key, dest);
        let len = u32::try_from(dest.len()).unwrap_or(u32::MAX);
        self.bytes_left = self.bytes_left.saturating_sub(len);
        self.draws_left = self.draws_left.saturating_sub(1);
    }
}

/// A draw of `dest` under `key`: ChaCha20 under it, nonce 0, whose first 32
/// bytes are the next key, written over it, and the next ones the draw. One
/// copy for every caller: not inlined where the core draws.
#[inline(never)]
fn draw(key: &mut Block, dest: &mut [u8]) {
    let mut cipher = ChaCha20::new(&(*key).into(), &[0u8; 12].into());
    key.zeroize();
    cipher.apply_keystream(key);
    dest.fill(0);
    cipher.apply_keystream(dest);
}

impl<R> Drop for Checked<R> {
    fn drop(&mut self) {
        self.key.zeroize();
        self.last.zeroize();
    }
}

#[cfg(test)]
mod tests;

/// A `rand_core` 0.9 generator marked fit for cryptography, as a
/// [`SecureRng`].
#[cfg(feature = "rand_core")]
pub struct FromRandCore<R>(pub R);

#[cfg(feature = "rand_core")]
impl<R: rand_core::TryCryptoRng> SecureRng for FromRandCore<R> {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngFailed> {
        self.0.try_fill_bytes(dest).map_err(|_| RngFailed)
    }
}
