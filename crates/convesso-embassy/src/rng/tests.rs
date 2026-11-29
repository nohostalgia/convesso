//! The generator over ChaCha20 (`DESIGN.md §5`): its health tests, its
//! reseeds, and its draws against a committed keystream.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::vec::Vec;

use super::*;

/// Hardware that gives `blocks` in turn, then repeats the last one.
struct Hardware {
    blocks: Vec<Block>,
    read: usize,
}

impl Hardware {
    fn new(blocks: Vec<Block>) -> Self {
        Self { blocks, read: 0 }
    }

    /// Distinct, healthy blocks: `n` of them.
    fn healthy(n: usize) -> Self {
        Self::new(
            (0..n)
                .map(|i| core::array::from_fn(|j| (i * 31 + j * 7 + 1) as u8))
                .collect(),
        )
    }
}

impl SecureRng for Hardware {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngFailed> {
        let block = self.blocks[self.read.min(self.blocks.len() - 1)];
        self.read += 1;
        dest.copy_from_slice(&block[..dest.len()]);
        Ok(())
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Scenario: a stuck generator does not start. One that gives the same block
/// twice, all zeros, all ones, or a block holding a run of 8 equal bytes, is
/// refused at start.
#[test]
fn a_stuck_generator_does_not_start() {
    let random: Block = core::array::from_fn(|j| (j * 37 + 11) as u8);
    let mut run = random;
    run[10..18].fill(0x5A);
    let stuck = [
        Hardware::new(std::vec![random]),
        Hardware::new(std::vec![[0; 32]]),
        Hardware::new(std::vec![[0xFF; 32]]),
        Hardware::new(std::vec![run, random]),
    ];
    for hardware in stuck {
        assert_eq!(Checked::new(hardware).err(), Some(RngFailed));
    }
    // A run of 7 is no failure.
    let mut seven = random;
    seven[10..17].fill(0x5A);
    assert!(Checked::new(Hardware::new(std::vec![seven, random])).is_ok());
    // Nor is an unreadable generator a start.
    let none: Option<&mut (dyn SecureRng + Send)> = None;
    assert_eq!(Checked::new(none).err(), Some(RngFailed));
}

/// Scenario: one that sticks later stops the device at the next reseed. A
/// generator that gives two blocks, then repeats the second: 32 draws of 32
/// bytes, 1 KiB, pass; the next one reseeds, finds the block repeated, and
/// stops.
#[test]
fn a_generator_that_sticks_later_stops_at_the_next_reseed() {
    let mut checked = Checked::new(Hardware::healthy(2)).unwrap();
    let mut out = [0u8; 32];
    for _ in 0..32 {
        checked.fill(&mut out);
    }
    let stopped = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        checked.fill(&mut out);
    }));
    assert!(stopped.is_err(), "the reseed stopped it");
}

/// 256 small draws reseed as 1 KiB does; a healthy generator keeps going.
#[test]
fn a_reseed_comes_every_256_draws() {
    let mut checked = Checked::new(Hardware::healthy(4)).unwrap();
    let mut out = [0u8; 1];
    for _ in 0..256 * 2 {
        checked.fill(&mut out);
    }
    assert_eq!(checked.rng.read, 2 + 1, "one reseed, the second due");
    checked.fill(&mut out);
    assert_eq!(checked.rng.read, 2 + 2);
}

/// Scenario: the draws equal a committed ChaCha20 keystream for a committed
/// seed. The key is the two hardware blocks XORed; each draw is the keystream
/// of ChaCha20 under the key (nonce 0, counter 0) past its first 32 bytes,
/// which are the next key. The figures are pyca/cryptography's ChaCha20.
#[test]
fn the_draws_equal_a_committed_keystream() {
    let a: Block = core::array::from_fn(|i| i as u8);
    let b: Block = core::array::from_fn(|i| ((i * 7 + 3) & 0xFF) as u8);
    let mut checked = Checked::new(Hardware::new(std::vec![a, b])).unwrap();
    assert_eq!(
        checked.key.to_vec(),
        hex("030b131b1b232b33334b435b5b536b63636b939b9b838bb3b3aba3dbdbd3cbc3")
    );
    let mut first = [0u8; 32];
    checked.fill(&mut first);
    assert_eq!(
        first.to_vec(),
        hex("6eef8951513a2d6d555665dc87490f672d7bf05dfc49c34a722ddad772e7a280")
    );
    let mut second = [0u8; 16];
    checked.fill(&mut second);
    assert_eq!(second.to_vec(), hex("b878449ff21b5006dc4009347a511953"));
}

/// A slot not started draws nothing: its first draw reseeds from no
/// generator, and stops.
#[test]
fn a_slot_not_started_never_draws() {
    let mut checked: Checked<Option<&mut (dyn SecureRng + Send)>> = Checked::unstarted(None);
    let stopped = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        checked.fill(&mut [0u8; 8]);
    }));
    assert!(stopped.is_err());
}
