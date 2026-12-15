//! Version 2's handshake (`PROTOCOL.md §3`): two endpoints addressed
//! by Ed25519 keys authenticate each other and derive session keys, with the
//! single Noise instance `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`.
//!
//! ```text
//! initiator                                             responder
//!   Dial::start ---- first contact (154 B) ---------------->  mac1, decrypt, canonical s,
//!                                                              Admission::admit(PeerId)
//!               <--- response (69 B): accept | refuse(code) -- Pending (5 s, no event)
//!   Established                                            confirmed later, by the
//!                                                          first transport packet
//! ```
//!
//! Sans-IO: packets, the current [`Instant`](crate::time::Instant) and
//! randomness ([`Entropy`]) come in; packets and deadlines go out.

mod initiator;
pub mod messages;
mod responder;
#[cfg(test)]
mod tests;

use core::num::NonZeroU16;
use core::time::Duration;

pub use initiator::{Dial, DialError, DialEvent, DialPoll, Established};
pub use responder::{
    Access, Claims, Pending, Responder, ResponderError, ResponderOutput, Served, Standing,
};

use crate::identity::PeerId;
use crate::pq::BoundPq;

/// A session index: 8 bytes chosen by the side that receives under it, and
/// echoed by its peer (`PROTOCOL.md §3`).
pub type Index = u64;

/// Length of an [`Index`] on the wire, little-endian.
pub const INDEX_LEN: usize = 8;

/// Length of a first contact: an opening or a renewal, never with a payload.
pub const FIRST_CONTACT_LEN: usize = 154;

/// Length of the freshness every first contact carries first in its Noise
/// payload (`PROTOCOL.md §3`): the initiator's boot and its stamp.
pub const FRESHNESS_LEN: usize = 16;

/// Length of a response.
pub const RESPONSE_LEN: usize = 69;

/// The most a responder writes in answer to a packet: a response (69 bytes), a
/// cookie reply (66) or a "version not supported" (at most 33).
pub const MAX_RESPONDER_OUTPUT: usize = if RESPONSE_LEN > crate::dos::COOKIE_REPLY_LEN {
    RESPONSE_LEN
} else {
    crate::dos::COOKIE_REPLY_LEN
};

/// The longest context an application may bind a handshake to.
pub const MAX_CONTEXT_LEN: usize = 32;

/// The most pending handshakes a responder holds for one `PeerId`.
pub const PENDING_PER_PEER: usize = 2;

/// How long a pending handshake waits for confirmation.
///
/// Sends nothing. Without it, slots taken by replays or abandoned dials would
/// never free.
pub const PENDING_LIFETIME: Duration = Duration::from_secs(5);

/// When an initiator sends a first contact, counted from the start of a dial.
///
/// Every 2 seconds after the first: a peer that becomes reachable at any time
/// during the dial is tried within 2 seconds. Not every second: the responder
/// keeps [`PENDING_PER_PEER`] attempts of a peer, so attempts `t` apart lose a
/// response to a round trip longer than `2t`. Sends at most 8 × 154 bytes per
/// dial, and nothing on an idle device. Without retries, one lost packet would
/// fail the dial.
pub const ATTEMPT_OFFSETS: [Duration; 8] = [
    Duration::from_secs(0),
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(7),
    Duration::from_secs(9),
    Duration::from_secs(11),
    Duration::from_secs(13),
];

/// How many of a dial's newest attempts it keeps, and answers to: an older
/// one the responder has dropped for two newer ones, so no answer to it comes.
pub const ATTEMPTS_KEPT: usize = 4;

/// When an unanswered dial is given up, counted from its start.
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(15);

/// The shortest wait after a BUSY before the next attempt, whatever the
/// responder asked: a BUSY is authenticated by the classical keys alone, so a
/// forged one must not make a dial hammer its peer (`PROTOCOL.md §5`).
pub const BUSY_FLOOR: Duration = Duration::from_millis(250);

/// The longest wait after a BUSY before the next attempt.
pub const BUSY_CEILING: Duration = Duration::from_secs(5);

/// The most jitter added to the wait after a BUSY, in milliseconds, so that
/// initiators told the same wait do not all come back at the same instant.
pub const BUSY_JITTER_MS: u64 = 100;

/// A pre-shared key, mixed in by `psk2`.
pub type Psk = [u8; 32];

/// The PSK used when the application has none: 32 zero bytes.
pub const NO_PSK: Psk = [0; 32];

/// The source of randomness the core draws ephemeral keys and indices from.
///
/// The driver implements it over the operating system's generator or the
/// microcontroller's hardware generator. It must be a cryptographically secure
/// generator: an ephemeral key drawn from anything less breaks the handshake.
pub trait Entropy {
    /// Fills `dest` with random bytes.
    fn fill(&mut self, dest: &mut [u8]);
}

/// Why a handshake was refused, carried in the response.
///
/// `0x0001`–`0x00FF` belong to the library, `0x0100`–`0xFFFF` to the
/// application; `0x0000` is not a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RefusalCode(NonZeroU16);

impl RefusalCode {
    /// The responder holds as many pending handshakes as it can.
    pub const CAPACITY_EXHAUSTED: Self = Self(NonZeroU16::MIN);

    /// The responder is shedding load; also what a dial reports when it gives
    /// up after the peer answered BUSY (`PROTOCOL.md §5`).
    pub const BUSY: Self = match NonZeroU16::new(0x0002) {
        Some(code) => Self(code),
        None => Self(NonZeroU16::MIN),
    };

    /// An application's own code, `0x0100` to `0xFFFF`.
    #[must_use]
    pub const fn application(code: u16) -> Option<Self> {
        if code < 0x0100 {
            return None;
        }
        match NonZeroU16::new(code) {
            Some(code) => Some(Self(code)),
            None => None,
        }
    }

    /// The code a response carries, or `None` for `0x0000`.
    #[must_use]
    pub const fn from_wire(code: u16) -> Option<Self> {
        match NonZeroU16::new(code) {
            Some(code) => Some(Self(code)),
            None => None,
        }
    }

    /// The code as a number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Whether the code belongs to the application.
    #[must_use]
    pub const fn is_application(self) -> bool {
        self.0.get() >= 0x0100
    }
}

/// What an application decides about an initiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Admit it, optionally under the PSK held for it, authenticated in the
    /// upgrade as `pq` says. An acceptance always names how.
    Accept {
        /// The PSK held for this peer, if any.
        psk: Option<Psk>,
        /// How the upgrade authenticates this peer's static ML-KEM key.
        pq: BoundPq,
    },
    /// Refuse it with a code, optionally under the PSK held for it, so that an
    /// initiator configured with that PSK can read the refusal.
    Refuse {
        /// Why.
        code: RefusalCode,
        /// The PSK held for this peer, if any.
        psk: Option<Psk>,
    },
}

/// The application's policy towards peers: whom to admit, and under which PSK
/// to dial whom.
pub trait Admission {
    /// Decides about the initiator `peer` asking for `context`.
    fn admit(&mut self, peer: &PeerId, context: &[u8]) -> Decision;

    /// The PSK to dial `peer` in `context` under, if the application holds one.
    /// None by default.
    fn psk(&mut self, _peer: &PeerId, _context: &[u8]) -> Option<Psk> {
        None
    }

    /// How the upgrade authenticates `peer` when this side dials it in
    /// `context` (`PROTOCOL.md §3`). There is no default: every dial names
    /// one, as every acceptance does. A context bound to `peer` is not asked:
    /// its binding names it.
    fn pq(&mut self, peer: &PeerId, context: &[u8]) -> BoundPq;
}

/// A context longer than [`MAX_CONTEXT_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextTooLong {
    /// The length asked for.
    pub len: usize,
}

impl core::fmt::Display for ContextTooLong {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "context is {} bytes, at most {MAX_CONTEXT_LEN} allowed",
            self.len
        )
    }
}

impl core::error::Error for ContextTooLong {}

/// An application-chosen string a handshake is bound to, through the prologue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Context {
    bytes: [u8; MAX_CONTEXT_LEN],
    len: u8,
}

/// The prologue: `"convesso" || 0x02 || type || len || context`.
const PROLOGUE_MAX: usize = 8 + 1 + 1 + 1 + MAX_CONTEXT_LEN;

impl Context {
    /// The empty context, built at compile time.
    pub(crate) const EMPTY: Self = Self {
        bytes: [0; MAX_CONTEXT_LEN],
        len: 0,
    };

    /// A context, at most [`MAX_CONTEXT_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`ContextTooLong`] beyond that.
    pub fn new(context: &[u8]) -> Result<Self, ContextTooLong> {
        let too_long = ContextTooLong { len: context.len() };
        let len = u8::try_from(context.len()).map_err(|_| too_long)?;
        let mut bytes = [0u8; MAX_CONTEXT_LEN];
        bytes
            .get_mut(..context.len())
            .ok_or(too_long)?
            .copy_from_slice(context);
        Ok(Self { bytes, len })
    }

    /// The context's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// Writes the prologue for this context and a first contact of type
    /// `kind` (its byte 1) into `out`, returning it. The type is in the
    /// prologue so that the handshake authenticates it: a type changed in
    /// transit fails to decrypt, where `mac1`, which anyone who knows the
    /// responder's address can compute, would not stop it
    /// (`PROTOCOL.md §3`).
    fn prologue<'a>(&self, kind: u8, out: &'a mut [u8; PROLOGUE_MAX]) -> &'a [u8] {
        let context = self.as_bytes();
        out[..8].copy_from_slice(b"convesso");
        out[8] = crate::wire::Version::V2.get();
        out[9] = kind;
        out[10] = self.len;
        let end = 11 + context.len();
        if let Some(field) = out.get_mut(11..end) {
            field.copy_from_slice(context);
        }
        out.get(..end).unwrap_or_default()
    }
}

/// The value both sides of a handshake share and neither chooses: the Noise
/// handshake hash.
pub type ChannelBinding = [u8; 32];

/// A response to `first`, an opening or a renewal in `context`, with
/// `decision` under `psk`, as anyone holding the responder's X25519 `scalar`
/// can write it.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) fn forged_response(
    first: &[u8],
    scalar: &[u8; 32],
    context: &Context,
    psk: &Psk,
    decision: [u8; 3],
) -> alloc::vec::Vec<u8> {
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = context.prologue(first[1], &mut prologue);
    let params: snow::params::NoiseParams =
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let mut responder = snow::Builder::new(params)
        .local_private_key(scalar)
        .unwrap()
        .prologue(prologue)
        .unwrap()
        .psk(2, psk)
        .unwrap()
        .build_responder()
        .unwrap();
    let mut read = [0u8; 256];
    responder
        .read_message(&first[10..first.len() - 32], &mut read)
        .unwrap();
    let mut noise = [0u8; 256];
    let n = responder.write_message(&decision, &mut noise).unwrap();
    let mut response = alloc::vec![0x02, 0x02];
    response.extend_from_slice(&7u64.to_le_bytes());
    response.extend_from_slice(&first[2..10]);
    response.extend_from_slice(&noise[..n]);
    response
}
