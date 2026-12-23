//! The post-quantum upgrade (`PROTOCOL.md §3`): after the Noise handshake,
//! an ML-KEM-768 exchange under the handshake's keys (the *classical keys*)
//! gives the session keys.
//!
//! ```text
//! initiator                                       responder
//!   0x01 ek_eph [, 0x03 ct to R's static], state  ->
//!                <-  0x81 ct_eph [, 0x82 R's static key] [, 0x83 ct to I's static], state
//!   [0x03, when R's key came late]                ->
//!   session keys  ->  (the first packet under them confirms)
//! ```
//!
//! The core runs no KEM operation inside its calls: each one is a
//! [`KemRequest`] the driver answers ([`Endpoint::kem_done`]). An object to
//! send is written by the driver into the frame that carries it, at
//! [`OBJECT_AT`], and sealed there; an object received waits for its operation
//! in its upgrade's slot, which the driver reads through
//! [`Endpoint::kem_input`]. The core keeps each object only as its hash.
//!
//! [`Endpoint::kem_done`]: crate::endpoint::Endpoint::kem_done
//! [`Endpoint::kem_input`]: crate::endpoint::Endpoint::kem_input

use core::time::Duration;

use blake2::Blake2s256;
use blake2::digest::Digest;
use zeroize::Zeroize;

use crate::handshake::Index;
use crate::identity::PeerId;
use crate::noise::hkdf3;
use crate::pq::{ALG_ML_KEM_768, BoundPq, pq_key_hash};
use crate::session::KeyPair;
use crate::storage::Maybe;
use crate::time::Instant;
use crate::transport::{self, ReplayWindow, inner};

#[cfg(test)]
mod tests;
#[cfg(any(test, feature = "toy-kem"))]
pub mod toy;

/// How long a driver has to hand back an operation it was asked for: past
/// it, the upgrade fails (D7).
pub const OPERATION_DEADLINE: Duration = Duration::from_secs(5);

/// How long the initiator waits, from the last packet of the upgrade it
/// received, before it sends its state again: longer than a board's KEM
/// operation between two objects of a burst. The wait doubles at each retry,
/// up to [`RETRY_MAX`]; the first one also covers the first round trip.
pub(crate) const RETRY_FIRST: Duration = Duration::from_millis(250);

/// The longest wait between two retries.
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(2);

/// The length of an ML-KEM-768 encapsulation key.
pub const EK_LEN: usize = 1184;

/// The length of an ML-KEM-768 ciphertext.
pub const CT_LEN: usize = 1088;

/// The length of a shared secret.
pub const SHARED_LEN: usize = 32;

/// The length of the seed an ephemeral key pair is generated from.
pub const SEED_LEN: usize = 64;

/// The length of the coins an encapsulation draws.
pub const COINS_LEN: usize = 32;

/// The length of an upgrade state.
pub const STATE_LEN: usize = 3;

/// Where, in the frame that carries it, an object begins: after the
/// transport header, the inner type and the kind.
pub const OBJECT_AT: usize = transport::DATA_AT + 1;

/// The longest packet the initiator keeps until it can open it: the
/// responder's confirmation, a keepalive, with room.
pub(crate) const EARLY_LEN: usize = 64;

/// A packet carrying an encapsulation key: 1,220 bytes.
pub const KEY_PACKET_LEN: usize = transport::OVERHEAD + 1 + EK_LEN;

/// A packet carrying a ciphertext: 1,124 bytes.
pub const CIPHERTEXT_PACKET_LEN: usize = transport::OVERHEAD + 1 + CT_LEN;

/// The kinds of upgrade object (`PROTOCOL.md §3`).
pub mod kind {
    /// The initiator's ephemeral encapsulation key.
    pub const EPHEMERAL_KEY: u8 = 0x01;
    /// The initiator's static encapsulation key, when the responder asks.
    pub const INITIATOR_STATIC_KEY: u8 = 0x02;
    /// The initiator's encapsulation to the responder's static key.
    pub const TO_RESPONDER_STATIC: u8 = 0x03;
    /// The responder's encapsulation to the ephemeral key.
    pub const TO_EPHEMERAL: u8 = 0x81;
    /// The responder's static encapsulation key, when the initiator asks.
    pub const RESPONDER_STATIC_KEY: u8 = 0x82;
    /// The responder's encapsulation to the initiator's static key.
    pub const TO_INITIATOR_STATIC: u8 = 0x83;
}

/// The flag of an upgrade state asking the other side for its static key.
pub const NEED_STATIC: u8 = 0x01;

/// The flag of an upgrade state whose sender holds the other side's state:
/// what the other side sent before that state and this one lacks was lost,
/// and is sent again.
pub const HAVE_STATE: u8 = 0x02;

const TRANSCRIPT_LABEL: &[u8] = b"convesso v2 transcript";
const UPGRADE_LABEL: &[u8] = b"convesso v2 upgrade";
const BINDING_LABEL: &[u8] = b"convesso v2 binding";
const RESUME_LABEL: &[u8] = b"convesso v2 resume";

/// What a side sends, by the bit that names it in a state: its ephemeral
/// object, its static key, its static ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Ephemeral,
    StaticKey,
    StaticCiphertext,
}

impl Part {
    const fn bit(self) -> u8 {
        match self {
            Self::Ephemeral => 0b001,
            Self::StaticKey => 0b010,
            Self::StaticCiphertext => 0b100,
        }
    }

    /// The kind of this part when `responder` sends it.
    const fn kind(self, responder: bool) -> u8 {
        let base = if responder { 0x80 } else { 0x00 };
        base | match self {
            Self::Ephemeral => 0x01,
            Self::StaticKey => 0x02,
            Self::StaticCiphertext => 0x03,
        }
    }

    /// The length of this part's object, when `responder` sends it.
    const fn len(self, responder: bool) -> usize {
        match (self, responder) {
            (Self::Ephemeral, false) | (Self::StaticKey, _) => EK_LEN,
            (Self::Ephemeral, true) | (Self::StaticCiphertext, _) => CT_LEN,
        }
    }

    /// The sender and part a kind names.
    const fn of(kind: u8) -> Option<(bool, Self)> {
        let part = match kind & 0x7F {
            0x01 => Self::Ephemeral,
            0x02 => Self::StaticKey,
            0x03 => Self::StaticCiphertext,
            _ => return None,
        };
        Some((kind & 0x80 != 0, part))
    }
}

/// Every bit a kinds byte may hold.
const PARTS: u8 = 0b111;

/// An upgrade object or state that breaks the layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// Decodes an upgrade object (inner type `0x09`): its kind and its bytes,
/// whose length the kind fixes.
///
/// # Errors
///
/// [`Malformed`] for an unknown kind or a length the kind does not have.
pub fn decode_object(data: &[u8]) -> Result<(u8, &[u8]), Malformed> {
    let (&kind, object) = data.split_first().ok_or(Malformed)?;
    let (responder, part) = Part::of(kind).ok_or(Malformed)?;
    if object.len() != part.len(responder) {
        return Err(Malformed);
    }
    Ok((kind, object))
}

/// An upgrade state (inner type `0x0A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// The kinds the sender sends in this upgrade.
    pub sent: u8,
    /// The kinds it has received from the other side.
    pub received: u8,
    /// Flags: [`NEED_STATIC`], [`HAVE_STATE`].
    pub flags: u8,
}

impl State {
    /// Decodes a state: three bytes, with no bit outside the kinds and the
    /// flag, and the ephemeral object always among the kinds sent.
    ///
    /// # Errors
    ///
    /// [`Malformed`] otherwise.
    pub fn decode(data: &[u8]) -> Result<Self, Malformed> {
        let &[sent, received, flags] = data else {
            return Err(Malformed);
        };
        if sent & !PARTS != 0
            || sent & Part::Ephemeral.bit() == 0
            || received & !PARTS != 0
            || flags & !(NEED_STATIC | HAVE_STATE) != 0
        {
            return Err(Malformed);
        }
        Ok(Self {
            sent,
            received,
            flags,
        })
    }

    /// The state's three bytes.
    #[must_use]
    pub const fn encode(&self) -> [u8; STATE_LEN] {
        [self.sent, self.received, self.flags]
    }
}

/// The position of a kind among the objects the transcript holds, in
/// canonical order: `0x01`, `0x03`, `0x81`, `0x83`.
const fn transcript_slot(kind: u8) -> Option<usize> {
    match kind {
        kind::EPHEMERAL_KEY => Some(0),
        kind::TO_RESPONDER_STATIC => Some(1),
        kind::TO_EPHEMERAL => Some(2),
        kind::TO_INITIATOR_STATIC => Some(3),
        _ => None,
    }
}

const TRANSCRIPT_KINDS: [u8; 4] = [
    kind::EPHEMERAL_KEY,
    kind::TO_RESPONDER_STATIC,
    kind::TO_EPHEMERAL,
    kind::TO_INITIATOR_STATIC,
];

fn blake2s(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// What the transcript holds of an upgrade (D3): each object by its hash,
/// and the hash of each static key encapsulated to.
#[derive(Clone, Copy)]
pub(crate) struct Transcript {
    objects: [Option<[u8; 32]>; 4],
    /// The `pq_key_hash` of the responder's static key, then the initiator's,
    /// when encapsulated to.
    statics: [Option<[u8; 32]>; 2],
}

impl Transcript {
    const EMPTY: Self = Self {
        objects: [None; 4],
        statics: [None; 2],
    };

    /// `T`: BLAKE2s-256 over the label, the Noise handshake hash `h`, both
    /// indices, each object present as its kind and its hash in canonical
    /// order, and the static keys' hashes, the responder's first.
    pub(crate) fn hash(&self, h: &[u8; 32], initiator: Index, responder: Index) -> [u8; 32] {
        let mut hash = Blake2s256::new();
        hash.update(TRANSCRIPT_LABEL);
        hash.update(h);
        hash.update(initiator.to_le_bytes());
        hash.update(responder.to_le_bytes());
        for (kind, object) in TRANSCRIPT_KINDS.iter().zip(self.objects.iter()) {
            if let Some(object) = object {
                hash.update([*kind]);
                hash.update(object);
            }
        }
        for hashed in self.statics.iter().flatten() {
            hash.update(hashed);
        }
        hash.finalize().into()
    }
}

/// The session keys and the resumption secret (D3): Noise's chaining key
/// `ck` with each shared secret mixed in, in order, then the transcript `t`.
/// Returns the initiator's key, the responder's key and the resumption secret.
pub(crate) fn derive(ck: &[u8; 32], shared: &[[u8; 32]], t: &[u8; 32]) -> [[u8; 32]; 3] {
    let mut ck = *ck;
    for secret in shared {
        let mut out = hkdf3(&ck, secret);
        ck = out[0];
        out.zeroize();
    }
    let mut out = hkdf3(&ck, t);
    ck = out[0];
    out.zeroize();
    let keys = hkdf3(&ck, UPGRADE_LABEL);
    ck.zeroize();
    keys
}

/// The channel binding of an upgrade: BLAKE2s-256 over its label and `T`.
pub(crate) fn binding(t: &[u8; 32]) -> [u8; 32] {
    blake2s(&[BINDING_LABEL, t])
}

/// The pre-shared key of a renewal (D9): from the session's resumption
/// secret and the application's pre-shared key for the peer (32 zero bytes
/// when there is none).
#[must_use]
pub fn renewal_psk(resumption: &[u8; 32], app_psk: &[u8; 32]) -> [u8; 32] {
    let mut ikm = [0u8; 32 + RESUME_LABEL.len()];
    let (psk, label) = ikm.split_at_mut(32);
    psk.copy_from_slice(app_psk);
    label.copy_from_slice(RESUME_LABEL);
    let mut out = hkdf3(resumption, &ikm);
    ikm.zeroize();
    let key = out[0];
    out.zeroize();
    key
}

/// A session's resumption secret, which chains its renewals to it: each
/// upgrade derives one, and a renewal's pre-shared key comes from it. Erased
/// when dropped, and shown by `Debug` as nothing but its name.
#[derive(Clone)]
pub struct Resumption([u8; 32]);

impl Resumption {
    pub(crate) const fn new(secret: [u8; 32]) -> Self {
        Self(secret)
    }

    /// The pre-shared key of a renewal under this secret and the
    /// application's pre-shared key ([`renewal_psk`]).
    #[must_use]
    pub fn psk(&self, app_psk: &[u8; 32]) -> [u8; 32] {
        renewal_psk(&self.0, app_psk)
    }

    #[cfg(test)]
    pub(crate) const fn secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for Resumption {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for Resumption {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Resumption(..)")
    }
}

/// Names a KEM operation the core asked for, so that its answer finds the
/// upgrade it belongs to. Opaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemHandle {
    pub(crate) index: Index,
    pub(crate) op: Op,
}

/// A KEM operation the core asks of its driver (D7). The driver runs it
/// between the core's calls and answers with
/// [`Endpoint::kem_done`](crate::endpoint::Endpoint::kem_done).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KemRequest {
    /// What the answer names.
    pub handle: KemHandle,
    /// The operation.
    pub op: KemOp,
}

impl core::fmt::Debug for KemRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemRequest")
            .field("handle", &self.handle)
            .field("op", &self.op)
            .finish()
    }
}

/// A KEM operation. Its input, when it has one beyond what is named here, is
/// [`Endpoint::kem_input`](crate::endpoint::Endpoint::kem_input); its object,
/// when it makes one, goes into the frame at [`OBJECT_AT`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KemOp {
    /// Generate the ephemeral key pair from `seed` (ML-KEM's `d ‖ z`), and
    /// write its encapsulation key into the frame. Answered
    /// [`KemResult::Written`].
    Keygen {
        /// The seed: the same for every request of one dial.
        seed: [u8; SEED_LEN],
    },
    /// Encapsulate to `to` with `coins`, and write the ciphertext into the
    /// frame. Answered [`KemResult::Encapsulated`], or [`KemResult::NotHeld`]
    /// for a key the driver does not hold.
    Encaps {
        /// The key.
        to: KemKey,
        /// The coins.
        coins: [u8; COINS_LEN],
    },
    /// Decapsulate the ciphertext of
    /// [`Endpoint::kem_input`](crate::endpoint::Endpoint::kem_input) with
    /// `with`. Answered [`KemResult::Decapsulated`].
    Decaps {
        /// The secret key.
        with: KemSecret,
    },
    /// Write this node's static encapsulation key into the frame. Answered
    /// [`KemResult::Written`].
    OwnKey,
}

impl core::fmt::Debug for KemOp {
    /// Seeds and coins are secrets: never printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Keygen { .. } => f.write_str("Keygen"),
            Self::Encaps { to, .. } => f.debug_struct("Encaps").field("to", to).finish(),
            Self::Decaps { with } => f.debug_struct("Decaps").field("with", with).finish(),
            Self::OwnKey => f.write_str("OwnKey"),
        }
    }
}

/// The key an encapsulation goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemKey {
    /// The key in [`Endpoint::kem_input`](crate::endpoint::Endpoint::kem_input),
    /// received in the upgrade.
    Given,
    /// The peer's static key, as the driver holds it: the one with `hash`
    /// when given. Answered [`KemResult::NotHeld`] when it holds none, and the
    /// core then asks the peer for its key.
    Held {
        /// The peer.
        peer: PeerId,
        /// The `pq_key_hash` the key must have, if the policy names one.
        hash: Option<[u8; 32]>,
    },
}

/// The secret key a decapsulation uses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KemSecret {
    /// This node's static secret, kept by the driver.
    Static,
    /// The dial's ephemeral secret, generated again from its seed.
    Ephemeral {
        /// The seed of [`KemOp::Keygen`].
        seed: [u8; SEED_LEN],
    },
}

impl core::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Static => f.write_str("Static"),
            Self::Ephemeral { .. } => f.write_str("Ephemeral"),
        }
    }
}

/// The driver's answer to a [`KemRequest`]. The core copies the secrets it
/// carries; the driver zeroes its own copy.
#[derive(Clone, PartialEq, Eq)]
pub enum KemResult {
    /// The object is in the frame at [`OBJECT_AT`]: a key generated, or this
    /// node's static key.
    Written,
    /// The ciphertext is in the frame at [`OBJECT_AT`].
    Encapsulated {
        /// The shared secret.
        shared: [u8; SHARED_LEN],
        /// The `pq_key_hash` of the key encapsulated to.
        key_hash: [u8; 32],
    },
    /// The shared secret of a decapsulation.
    Decapsulated {
        /// The shared secret.
        shared: [u8; SHARED_LEN],
    },
    /// The driver holds no such key ([`KemKey::Held`]).
    NotHeld,
    /// The operation failed: the upgrade fails.
    Failed,
}

impl core::fmt::Debug for KemResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Written => "Written",
            Self::Encapsulated { .. } => "Encapsulated",
            Self::Decapsulated { .. } => "Decapsulated",
            Self::NotHeld => "NotHeld",
            Self::Failed => "Failed",
        })
    }
}

impl Drop for KemResult {
    fn drop(&mut self) {
        match self {
            Self::Encapsulated { shared, .. } | Self::Decapsulated { shared } => shared.zeroize(),
            _ => {}
        }
    }
}

/// Why an upgrade failed (`PROTOCOL.md §3`). The session closes, and no data
/// is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeError {
    /// The peer's static key does not have the hash the policy expects.
    KeyMismatch,
    /// The peer did not send the static key this side asked for.
    KeyWithheld,
    /// The peer broke the exchange: a second, different object of one kind,
    /// or an object or plan the exchange does not allow.
    Violation,
    /// A KEM operation failed, or this side has no static key where the
    /// exchange needs one.
    Kem,
    /// The upgrade did not complete in time.
    NoCompletion,
    /// No room was left for another upgrade in flight.
    Busy,
    /// The peer closed the session during the upgrade, with this code.
    Closed(u16),
}

impl core::fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KeyMismatch => f.write_str("the peer's static KEM key did not match"),
            Self::KeyWithheld => f.write_str("the peer withheld its static KEM key"),
            Self::Violation => f.write_str("the peer broke the upgrade"),
            Self::Kem => f.write_str("a KEM operation failed"),
            Self::NoCompletion => f.write_str("the upgrade did not complete in time"),
            Self::Busy => f.write_str("no room for another upgrade"),
            Self::Closed(code) => write!(f, "the peer closed during the upgrade, code {code:#06x}"),
        }
    }
}

impl core::error::Error for UpgradeError {}

/// An operation in flight, as its handle names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    /// The initiator's ephemeral key.
    Keygen,
    /// The responder's encapsulation to the ephemeral key.
    EncapsEphemeral,
    /// An encapsulation to the peer's static key, held by the driver.
    EncapsHeld,
    /// An encapsulation to the peer's static key, received.
    EncapsGiven,
    /// The initiator's decapsulation of `0x81`.
    DecapsEphemeral,
    /// A decapsulation of a ciphertext to this node's static key.
    DecapsStatic,
    /// This node's static key, asked for.
    OwnKey,
}

impl Op {
    /// Whether its result is an object to send.
    const fn sends(self) -> bool {
        matches!(
            self,
            Self::Keygen
                | Self::EncapsEphemeral
                | Self::EncapsHeld
                | Self::EncapsGiven
                | Self::OwnKey
        )
    }

    /// Whether it is a KEM operation, which draws on the rate of upgrades
    /// (`PROTOCOL.md §4`): all but writing this node's static key.
    const fn costs(self) -> bool {
        !matches!(self, Self::OwnKey)
    }

    /// Whether its input waits in the upgrade's slot.
    const fn takes_input(self) -> bool {
        matches!(
            self,
            Self::EncapsEphemeral | Self::EncapsGiven | Self::DecapsEphemeral | Self::DecapsStatic
        )
    }
}

/// An object received that waits for its operation: one per upgrade, for
/// the time of the operation (D7). Its empty state is all zero bytes
/// (`DESIGN.md §2`): an `Option` would mark `None` in a spare value of
/// [`Op`]'s tag.
struct KemSlot {
    /// The operation it waits for.
    op: Maybe<Op>,
    len: usize,
    bytes: [u8; EK_LEN],
}

impl KemSlot {
    const EMPTY: Self = Self {
        op: Maybe::None,
        len: 0,
        bytes: [0; EK_LEN],
    };

    /// The object waiting for the operation `op`.
    fn input(&self, op: Op) -> Option<&[u8]> {
        if self.op != Maybe::Some(op) {
            return None;
        }
        self.bytes.get(..self.len)
    }

    /// Takes `object` for the operation `op`: false when the slot holds
    /// another.
    fn take(&mut self, op: Op, object: &[u8]) -> bool {
        if self.op.is_some() {
            return false;
        }
        let Some(field) = self.bytes.get_mut(..object.len()) else {
            return false;
        };
        field.copy_from_slice(object);
        self.len = object.len();
        self.op = Maybe::Some(op);
        true
    }

    /// Frees the slot, erasing what it held.
    /// Whether it holds no object.
    const fn is_free(&self) -> bool {
        self.op.is_none()
    }

    fn release(&mut self) {
        if self.op.is_some() {
            self.bytes.zeroize();
            self.len = 0;
            self.op = Maybe::None;
        }
    }
}

/// What a packet under the classical keys did to the upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Received {
    /// Taken, or dropped: nothing to tell.
    Nothing,
    /// The upgrade failed: the session closes.
    Failed(UpgradeError),
}

/// What an upgrade wants done next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    /// Ask the driver for this operation.
    Kem(KemRequest),
    /// Send the state sealed in the first `len` bytes of the buffer.
    Send(usize),
    /// Every object is in: derive the session keys.
    Complete,
    /// Nothing until a packet or an answer.
    Wait,
    /// The upgrade failed: tell the peer with a close when the flag says so,
    /// then drop it.
    Failed(UpgradeError, bool),
    /// Its keys derived, the upgrade waited past its deadline for the first
    /// packet under them: what it holds is erased.
    Expired,
}

/// What an upgrade would do next, as [`Upgrade::step`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Ask(Op),
    State,
    /// The responder's confirmation, again.
    Confirm,
    /// The initiator's retry is due.
    Retry,
    Complete,
    Wait,
    Expired,
    Failed(UpgradeError, bool),
}

/// What an upgrade gives the session.
pub(crate) struct Finished<W> {
    /// The session keys, under the classical keys' indices.
    pub(crate) keys: KeyPair<W>,
    pub(crate) binding: [u8; 32],
    pub(crate) resumption: Resumption,
    /// The `pq_key_hash` of the peer's static key, when this side
    /// encapsulated to it.
    pub(crate) peer_pq_hash: Option<[u8; 32]>,
}

/// How an upgrade starts: what the handshake and the endpoint give it.
pub(crate) struct Start<W> {
    pub(crate) classical: KeyPair<W>,
    pub(crate) responder: bool,
    pub(crate) peer: PeerId,
    /// Whether the handshake opens the session: only an opening exchanges
    /// static keys.
    pub(crate) opens: bool,
    /// Whether it is a renewal answered as an opening (`02 00 00`) of a
    /// session that authenticated the peer by its static key: `pq` pins
    /// that key, and the session's vouch stays as it was (`PROTOCOL.md §3`).
    pub(crate) keeps: bool,
    pub(crate) pq: BoundPq,
    /// This node's static key's hash, if it has one.
    pub(crate) own_key: Option<[u8; 32]>,
    pub(crate) chaining_key: [u8; 32],
    pub(crate) handshake_hash: [u8; 32],
    pub(crate) deadline: Instant,
    /// How long the handshake's round trip took, as the initiator saw it:
    /// its first retry waits for it too.
    pub(crate) round_trip: Duration,
}

/// One side's upgrade in flight (D3, D4, D7): the classical keys, and the
/// exchange as this side holds it, each object as its hash.
pub(crate) struct Upgrade<W> {
    pub(crate) classical: KeyPair<W>,
    responder: bool,
    pub(crate) peer: PeerId,
    pub(crate) opens: bool,
    /// A renewal answered as an opening, pinned to the static key the
    /// session authenticated ([`Start::keeps`]).
    keeps: bool,
    /// Whether this side authenticates the peer by its static key.
    authenticates: bool,
    expected: Option<[u8; 32]>,
    own_key: Option<[u8; 32]>,
    ck: [u8; 32],
    h: [u8; 32],
    /// The initiator's ephemeral seed; the responder's coins to the
    /// ephemeral key in its first 32 bytes.
    seed: [u8; SEED_LEN],
    /// The coins of the encapsulation to the peer's static key.
    coins: [u8; COINS_LEN],
    transcript: Transcript,
    /// The ephemeral secret, the one to the responder's static key, the one
    /// to the initiator's.
    shared: [Option<[u8; 32]>; 3],
    /// The `pq_key_hash` of the static key the peer sent, when it did.
    peer_key: Option<[u8; 32]>,
    /// This side's parts sent, and the peer's received.
    sent: u8,
    received: u8,
    /// The parts the peer sends, from its state.
    peer_plan: Option<u8>,
    /// The peer asked for this side's static key.
    asked: bool,
    /// This side asks for the peer's static key.
    asking: bool,
    /// This side's first burst ended with its state.
    stated: bool,
    /// This side's parts the peer's last state said it lacks: rebuilt, from
    /// the seed or the coins, and sent again.
    resend: u8,
    /// This side's parts sent since its last state: a state of the peer's,
    /// which answers that one or an earlier one, cannot show them yet.
    unstated: u8,
    /// A state is owed: the initiator's retry, the responder's answer to the
    /// initiator's state, or a static key asked for again.
    owe_state: bool,
    /// The responder owes its confirmation again: the initiator's state came
    /// after it derived.
    owe_confirmation: bool,
    /// The static key this side encapsulated to is no longer held: the
    /// ciphertext is rebuilt when the peer sends the key again.
    rekey: bool,
    /// The initiator's next retry, and the wait after it.
    retry_at: Instant,
    backoff: Duration,
    /// The first wait: [`RETRY_FIRST`] and the handshake's round trip.
    first_wait: Duration,
    in_flight: Option<Op>,
    /// When the operation in flight is due back.
    operation_due: Instant,
    /// The operation whose input waits in the slot.
    waiting: Option<Op>,
    slot: KemSlot,
    /// An operation of this side's own found no token: it waits until then.
    throttled: Option<Instant>,
    pub(crate) deadline: Instant,
    /// The session keys, derived, until the first packet under them.
    pub(crate) derived: Option<KeyPair<W>>,
    /// The session keys were derived: what is left is the classical keys,
    /// until the first packet under the session keys.
    done: bool,
    /// The binding, the peer's key hash and the resumption secret, kept
    /// with [`Self::derived`] until the first packet under them.
    pub(crate) result: Option<([u8; 32], Option<[u8; 32]>, Resumption)>,
    /// A packet that arrived before the initiator derived the keys it may
    /// open under: the responder's confirmation.
    early: Option<(usize, [u8; EARLY_LEN])>,
    /// Why the upgrade failed, once it did; and whether the close that tells
    /// the peer is still owed.
    pub(crate) failure: Option<(UpgradeError, bool)>,
}

impl<W> Drop for Upgrade<W> {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.seed.zeroize();
        self.coins.zeroize();
        for secret in self.shared.iter_mut().flatten() {
            secret.zeroize();
        }
        self.slot.release();
    }
}

impl<W: ReplayWindow> Upgrade<W> {
    /// An upgrade, its seed and coins drawn by the caller: the initiator's
    /// ephemeral seed, or the responder's coins to the ephemeral key in its
    /// first 32 bytes; and the coins to the peer's static key.
    pub(crate) fn new(start: Start<W>, seed: [u8; SEED_LEN], coins: [u8; COINS_LEN]) -> Self {
        let authenticates = start.opens && start.pq.authenticates();
        let expected = match start.pq {
            BoundPq::ExpectedHash(hash) => Some(hash),
            _ => None,
        };
        Self {
            classical: start.classical,
            responder: start.responder,
            peer: start.peer,
            opens: start.opens,
            keeps: start.keeps,
            authenticates,
            expected,
            own_key: start.own_key,
            ck: start.chaining_key,
            h: start.handshake_hash,
            seed,
            coins,
            transcript: Transcript::EMPTY,
            shared: [None; 3],
            peer_key: None,
            sent: 0,
            received: 0,
            peer_plan: None,
            asked: false,
            asking: false,
            stated: false,
            resend: 0,
            unstated: 0,
            owe_state: false,
            owe_confirmation: false,
            rekey: false,
            retry_at: start.deadline,
            backoff: RETRY_FIRST,
            first_wait: RETRY_FIRST.saturating_add(start.round_trip.min(RETRY_MAX)),
            in_flight: None,
            operation_due: start.deadline,
            waiting: None,
            slot: KemSlot::EMPTY,
            throttled: None,
            deadline: start.deadline,
            derived: None,
            done: false,
            result: None,
            early: None,
            failure: None,
        }
    }

    /// The local index of the classical keys, which the session keys keep.
    pub(crate) const fn index(&self) -> Index {
        self.classical.local_index
    }

    /// Whether the operation `op` is in flight, its answer awaited.
    pub(crate) fn awaits(&self, op: Op) -> bool {
        self.in_flight == Some(op)
    }

    /// The object waiting for the operation `op`, when it has one.
    pub(crate) fn kem_input(&self, op: Op) -> Option<&[u8]> {
        self.slot.input(op)
    }

    /// Whether it is a renewal answered as an opening, pinned to the static
    /// key the session authenticated: the session's vouch stays as it was,
    /// neither given nor taken (`PROTOCOL.md §3`, §5).
    pub(crate) const fn keeps(&self) -> bool {
        self.keeps
    }

    /// Whether it authenticates the peer against an expected hash: once
    /// confirmed, the session is vouched for by itself (`PROTOCOL.md §5`).
    pub(crate) const fn vouches(&self) -> bool {
        self.authenticates && self.expected.is_some()
    }

    /// Whether it authenticates the peer for the application to verify: the
    /// session waits for the application's vouch (`PROTOCOL.md §5`).
    pub(crate) const fn awaits_vouch(&self) -> bool {
        self.authenticates && self.expected.is_none()
    }

    /// Whether the side is the responder.
    pub(crate) const fn is_responder(&self) -> bool {
        self.responder
    }

    /// When the upgrade has something to do with no packet arriving: its
    /// deadline, the operation in flight's, the initiator's next retry, or
    /// the token an operation waits for.
    pub(crate) fn wakes_at(&self) -> Instant {
        let at = if self.failure.is_some() {
            self.deadline
        } else if self.in_flight.is_some() {
            self.deadline.min(self.operation_due)
        } else if !self.responder && self.stated {
            self.deadline.min(self.retry_at)
        } else {
            self.deadline
        };
        match self.throttled {
            Some(token) if self.failure.is_none() => at.min(token),
            _ => at,
        }
    }

    /// Whether the session keys were derived.
    pub(crate) const fn is_done(&self) -> bool {
        self.done
    }

    /// Keeps `packet`, which opened under none of the session's keys, when
    /// the initiator has not derived yet and keeps nothing else: the
    /// responder's confirmation may arrive before the operation that derives
    /// the keys to open it is answered.
    pub(crate) fn keep_early(&mut self, packet: &[u8]) {
        if self.responder || self.done || self.early.is_some() {
            return;
        }
        let mut bytes = [0u8; EARLY_LEN];
        if let Some(field) = bytes.get_mut(..packet.len()) {
            field.copy_from_slice(packet);
            self.early = Some((packet.len(), bytes));
        }
    }

    /// The packet kept by [`Self::keep_early`], once.
    pub(crate) fn take_early(&mut self) -> Option<(usize, [u8; EARLY_LEN])> {
        self.early.take()
    }

    /// Seals the responder's confirmation, a keepalive under the session
    /// keys it derived: the initiator uses them only once it opens one.
    pub(crate) fn seal_confirmation(&mut self, out: &mut [u8]) -> Option<usize> {
        let pair = self.derived.as_mut()?;
        let len = transport::seal(
            &pair.send,
            pair.remote_index,
            pair.next_counter,
            inner::KEEPALIVE,
            &[],
            out,
        )
        .ok()?;
        pair.next_counter += 1;
        Some(len)
    }

    /// The parts this side sends in this upgrade, as its state says.
    fn plan(&self) -> u8 {
        let mut plan = Part::Ephemeral.bit();
        if self.asked {
            plan |= Part::StaticKey.bit();
        }
        if self.authenticates {
            plan |= Part::StaticCiphertext.bit();
        }
        plan
    }

    /// Where the shared secret to a static key goes when `responder`
    /// encapsulates to it: 1, to the responder's key, or 2, to the
    /// initiator's. The key's hash goes to the transcript's statics one below.
    const fn static_slot(responder: bool) -> usize {
        if responder { 2 } else { 1 }
    }

    /// An object or a state opened under the classical keys. A close ends the
    /// upgrade as it ends a session: the caller handles it before. An object
    /// whose operation `token` refuses is dropped, the upgrade unchanged, for
    /// the peer to send again (`PROTOCOL.md §4`).
    pub(crate) fn receive(
        &mut self,
        inner_type: u8,
        data: &[u8],
        now: Instant,
        token: &mut impl FnMut() -> bool,
    ) -> Received {
        let outcome = match inner_type {
            inner::UPGRADE_OBJECT => self.object(data, now, token),
            inner::UPGRADE_STATE => self.state(data, now),
            _ => Ok(()),
        };
        match outcome {
            Ok(()) => Received::Nothing,
            Err(error) => Received::Failed(error),
        }
    }

    /// Something of the peer's came at `now`: the retry waits from it, as
    /// short as at first, so that a slow sender is not taken for a lossy
    /// path.
    fn heard(&mut self, now: Instant) {
        self.backoff = RETRY_FIRST;
        if self.stated {
            self.retry_at = now.saturating_add(RETRY_FIRST);
        }
    }

    /// An object the peer sent again, the same as the first: the responder
    /// rebuilds its ephemeral ciphertext for the initiator's ephemeral key,
    /// whose hash equals the one kept, and a side rebuilds its ciphertext to
    /// a static key no longer held when the peer sends that key again. Each
    /// rebuild uses the coins of the first, so it gives the same bytes.
    fn again(&mut self, part: Part, object: &[u8], token: &mut impl FnMut() -> bool) {
        let op = match part {
            Part::Ephemeral if self.responder && self.sent & Part::Ephemeral.bit() != 0 => {
                Op::EncapsEphemeral
            }
            Part::StaticKey if self.rekey => Op::EncapsGiven,
            _ => return,
        };
        if !self.admit(op, object, token) {
            return;
        }
        if op == Op::EncapsGiven {
            self.rekey = false;
        }
        self.waiting = Some(op);
    }

    /// Takes `object` into the slot for `op`: false, and nothing taken, when
    /// the slot holds another or the operation finds no token.
    fn admit(&mut self, op: Op, object: &[u8], token: &mut impl FnMut() -> bool) -> bool {
        self.slot.is_free() && (!op.costs() || token()) && self.slot.take(op, object)
    }

    fn object(
        &mut self,
        data: &[u8],
        now: Instant,
        token: &mut impl FnMut() -> bool,
    ) -> Result<(), UpgradeError> {
        let Ok((kind, object)) = decode_object(data) else {
            return Ok(());
        };
        let Some((from_responder, part)) = Part::of(kind) else {
            return Ok(());
        };
        // An object of this side's own direction: not the peer's to send.
        if from_responder == self.responder {
            return Ok(());
        }
        let hash = if part == Part::StaticKey {
            pq_key_hash(ALG_ML_KEM_768, object)
        } else {
            blake2s(&[object])
        };
        // Each kind is written once: the same bytes again are a
        // retransmission, other bytes an attack.
        let held = match part {
            Part::StaticKey => self.peer_key,
            _ => transcript_slot(kind).and_then(|at| self.transcript.objects.get(at).copied()?),
        };
        if let Some(held) = held {
            if held != hash {
                return Err(UpgradeError::Violation);
            }
            self.again(part, object, token);
            return Ok(());
        }
        if part != Part::StaticKey
            && let Some(plan) = self.peer_plan
            && plan & part.bit() == 0
        {
            return Err(UpgradeError::Violation);
        }
        let op = match part {
            Part::Ephemeral if self.responder => Op::EncapsEphemeral,
            Part::Ephemeral => Op::DecapsEphemeral,
            Part::StaticCiphertext => {
                if self.own_key.is_none() {
                    return Err(UpgradeError::Kem);
                }
                Op::DecapsStatic
            }
            Part::StaticKey => {
                // A key no one asked for is dropped: only a key asked for
                // is encapsulated to.
                if !self.asking && !self.rekey {
                    return Ok(());
                }
                if self.expected.is_some_and(|expected| expected != hash) {
                    return Err(UpgradeError::KeyMismatch);
                }
                // A key asked for again must be the one encapsulated to.
                if self.rekey && self.encapsulated_to() != Some(hash) {
                    return Err(UpgradeError::Violation);
                }
                Op::EncapsGiven
            }
        };
        // One object waits for its operation at a time, and only with a
        // token for it; another is dropped and sent again by the peer.
        if !self.admit(op, object, token) {
            return Ok(());
        }
        match part {
            Part::StaticKey => self.peer_key = Some(hash),
            _ => {
                if let Some(field) =
                    transcript_slot(kind).and_then(|at| self.transcript.objects.get_mut(at))
                {
                    *field = Some(hash);
                }
            }
        }
        self.received |= part.bit();
        self.waiting = Some(op);
        if op == Op::EncapsGiven {
            self.rekey = false;
        }
        self.heard(now);
        Ok(())
    }

    /// The hash of the static key this side encapsulated to, once it did.
    fn encapsulated_to(&self) -> Option<[u8; 32]> {
        let at = Self::static_slot(self.responder).saturating_sub(1);
        self.transcript.statics.get(at).copied().flatten()
    }

    fn state(&mut self, data: &[u8], now: Instant) -> Result<(), UpgradeError> {
        let Ok(state) = State::decode(data) else {
            return Ok(());
        };
        let plan = match self.peer_plan {
            // A later state may add the static key this side asked for.
            Some(plan)
                if (plan | Part::StaticKey.bit()) != (state.sent | Part::StaticKey.bit()) =>
            {
                return Err(UpgradeError::Violation);
            }
            Some(plan) => plan | state.sent,
            None => state.sent,
        };
        // What came before the plan must be in it.
        if self.received & !Part::StaticKey.bit() & !plan != 0 {
            return Err(UpgradeError::Violation);
        }
        // A static ciphertext to a side without a static key cannot be
        // decapsulated.
        if plan & Part::StaticCiphertext.bit() != 0 && self.own_key.is_none() {
            return Err(UpgradeError::Kem);
        }
        if state.flags & NEED_STATIC != 0 {
            if self.own_key.is_none() {
                return Err(UpgradeError::Kem);
            }
            self.asked = true;
        }
        // The initiator asked for the responder's key, and the responder's
        // plan, which follows the initiator's state, leaves it out.
        if !self.responder && self.asking && plan & Part::StaticKey.bit() == 0 {
            return Err(UpgradeError::KeyWithheld);
        }
        self.peer_plan = Some(plan);
        // What this side sent before its state and the peer, holding that
        // state, lacks goes again, rebuilt; the responder's ephemeral
        // ciphertext only for the initiator's key sent again, whose hash it
        // checks. A peer without this side's state may not have had the
        // time to receive what came before it.
        let mut lacking = 0;
        if state.flags & HAVE_STATE != 0 {
            lacking = self.sent & !state.received & !self.unstated;
            if self.responder {
                lacking &= !Part::Ephemeral.bit();
            }
        }
        if state.flags & NEED_STATIC != 0 {
            lacking |= Part::StaticKey.bit();
        }
        self.resend |= lacking;
        // The initiator drives the retries: the responder answers each of
        // its states, with its own or, once it derived, its confirmation.
        // A confirmation only when the initiator holds this side's state and
        // every part of it: otherwise the initiator cannot derive, and this
        // side's state lets it say what it lacks, parts sent since included.
        if self.responder {
            let holds_all = state.flags & HAVE_STATE != 0 && self.sent & !state.received == 0;
            if self.done && holds_all {
                self.owe_confirmation = true;
            } else if self.stated {
                self.owe_state = true;
            }
        }
        self.heard(now);
        Ok(())
    }

    /// Fails the upgrade: the next step says so, after a close to the peer
    /// when `tell` (never in answer to the peer's own close).
    pub(crate) fn fail(&mut self, error: UpgradeError, tell: bool) {
        if self.failure.is_none() {
            self.failure = Some((error, tell));
        }
    }

    /// What [`Self::next`] would do at `now`, without doing it. While
    /// `link_busy`, nothing that sends: the transport takes the objects of a
    /// burst one at a time, and each is computed only once the last has left.
    pub(crate) fn step(&self, now: Instant, link_busy: bool) -> Step {
        let step = self.due(now);
        // An operation of this side's own waits for its token.
        if let Step::Ask(op) = step
            && op.costs()
            && !op.takes_input()
            && self.throttled.is_some_and(|token| now < token)
        {
            return Step::Wait;
        }
        let sends = match step {
            Step::Ask(op) => op.sends(),
            Step::State | Step::Confirm => true,
            // The responder's completion sends its confirmation.
            Step::Complete => self.responder,
            _ => false,
        };
        if link_busy && sends { Step::Wait } else { step }
    }

    fn due(&self, now: Instant) -> Step {
        if let Some((error, tell)) = self.failure {
            return Step::Failed(error, tell);
        }
        if now >= self.deadline {
            // The initiator that heard no confirmation by then has no
            // session: its keys may not agree with the responder's.
            return if self.done && self.responder {
                Step::Expired
            } else {
                Step::Failed(UpgradeError::NoCompletion, true)
            };
        }
        if self.in_flight.is_some() {
            // An operation the driver never hands back fails the upgrade.
            return if now >= self.operation_due {
                Step::Failed(UpgradeError::Kem, true)
            } else {
                Step::Wait
            };
        }
        if let Some(op) = self.waiting {
            return Step::Ask(op);
        }
        if !self.stated {
            return self.burst();
        }
        // Sent again: the objects the peer lacks, then the state.
        if let Some(op) = self.rebuild() {
            return Step::Ask(op);
        }
        if self.owe_state {
            return Step::State;
        }
        // Not while a key is asked for again: the initiator lacks the
        // ciphertext to it.
        if self.owe_confirmation && self.done && !self.rekey {
            return Step::Confirm;
        }
        if !self.done && self.complete() {
            return Step::Complete;
        }
        if !self.responder && now >= self.retry_at {
            return Step::Retry;
        }
        Step::Wait
    }

    /// The first burst: this side's objects, in order of kind, then its
    /// state.
    fn burst(&self) -> Step {
        if self.responder {
            // The responder's burst follows the initiator's plan and its own
            // ephemeral ciphertext.
            if self.peer_plan.is_none() || self.sent & Part::Ephemeral.bit() == 0 {
                return Step::Wait;
            }
        } else if self.sent & Part::Ephemeral.bit() == 0 {
            return Step::Ask(Op::Keygen);
        }
        if self.asked && self.sent & Part::StaticKey.bit() == 0 {
            return Step::Ask(Op::OwnKey);
        }
        if self.authenticates
            && self.sent & Part::StaticCiphertext.bit() == 0
            && !self.asking
            && self.peer_key.is_none()
        {
            return Step::Ask(Op::EncapsHeld);
        }
        Step::State
    }

    /// The operation that rebuilds the first of this side's parts the peer
    /// lacks. The responder's ephemeral ciphertext is never among them: it
    /// is rebuilt only for the initiator's key sent again. A ciphertext to a
    /// static key no longer held waits for the peer to send the key again.
    fn rebuild(&self) -> Option<Op> {
        let owed = |part: Part| self.resend & part.bit() != 0;
        if owed(Part::Ephemeral) && !self.responder {
            Some(Op::Keygen)
        } else if owed(Part::StaticKey) {
            Some(Op::OwnKey)
        } else if owed(Part::StaticCiphertext) && !self.rekey {
            Some(Op::EncapsHeld)
        } else {
            None
        }
    }

    /// The next step: an operation to ask for, a state or a confirmation to
    /// send (sealed into `out`), completion, or nothing yet. An operation of
    /// this side's own takes a token from `token`, or waits until the time it
    /// says (`PROTOCOL.md §4`); one on an object received took it then.
    pub(crate) fn next(
        &mut self,
        now: Instant,
        link_busy: bool,
        token: &mut impl FnMut() -> Result<(), Instant>,
        out: &mut [u8],
    ) -> Next {
        match self.step(now, link_busy) {
            Step::Ask(op) => {
                if op.costs() && !op.takes_input() {
                    if let Err(at) = token() {
                        self.throttled = Some(at);
                        return Next::Wait;
                    }
                    self.throttled = None;
                }
                self.waiting = None;
                self.ask(op, now)
            }
            Step::State => {
                // The flag asks for a static key this side still needs.
                let needs =
                    (self.asking && self.received & Part::StaticKey.bit() == 0) || self.rekey;
                let mut flags = if needs { NEED_STATIC } else { 0 };
                if self.peer_plan.is_some() {
                    flags |= HAVE_STATE;
                }
                let state = State {
                    sent: self.plan(),
                    received: self.received,
                    flags,
                };
                if !self.stated && !self.responder {
                    self.retry_at = now.saturating_add(self.first_wait);
                }
                self.stated = true;
                self.owe_state = false;
                self.unstated = 0;
                match self.seal(inner::UPGRADE_STATE, &state.encode(), out) {
                    Some(len) => Next::Send(len),
                    None => Next::Wait,
                }
            }
            Step::Confirm => {
                self.owe_confirmation = false;
                match self.seal_confirmation(out) {
                    Some(len) => Next::Send(len),
                    None => Next::Wait,
                }
            }
            Step::Retry => {
                // Nothing came for a while: the state again, which the
                // responder answers, and the ephemeral key with it while the
                // responder's ciphertext to it has not come.
                self.backoff = self.backoff.saturating_mul(2).min(RETRY_MAX);
                self.retry_at = now.saturating_add(self.backoff);
                if self.received & Part::Ephemeral.bit() == 0 {
                    self.resend |= Part::Ephemeral.bit();
                }
                self.owe_state = true;
                self.next(now, link_busy, token, out)
            }
            Step::Complete => Next::Complete,
            Step::Wait => Next::Wait,
            Step::Expired => Next::Expired,
            Step::Failed(error, tell) => {
                // The close is owed once.
                self.failure = Some((error, false));
                Next::Failed(error, tell)
            }
        }
    }

    fn ask(&mut self, op: Op, now: Instant) -> Next {
        let kem = match op {
            Op::Keygen => KemOp::Keygen { seed: self.seed },
            Op::EncapsEphemeral => {
                let mut coins = [0u8; COINS_LEN];
                coins.copy_from_slice(self.seed.get(..COINS_LEN).unwrap_or(&[0; COINS_LEN]));
                KemOp::Encaps {
                    to: KemKey::Given,
                    coins,
                }
            }
            Op::EncapsHeld => KemOp::Encaps {
                to: KemKey::Held {
                    peer: self.peer,
                    // A rebuild names the key of the first encapsulation.
                    hash: self.encapsulated_to().or(self.expected),
                },
                coins: self.coins,
            },
            Op::EncapsGiven => KemOp::Encaps {
                to: KemKey::Given,
                coins: self.coins,
            },
            Op::DecapsEphemeral => KemOp::Decaps {
                with: KemSecret::Ephemeral { seed: self.seed },
            },
            Op::DecapsStatic => KemOp::Decaps {
                with: KemSecret::Static,
            },
            Op::OwnKey => KemOp::OwnKey,
        };
        // A part owed again is rebuilt by this operation.
        let part = match op {
            Op::Keygen | Op::EncapsEphemeral => Part::Ephemeral.bit(),
            Op::OwnKey => Part::StaticKey.bit(),
            Op::EncapsHeld | Op::EncapsGiven => Part::StaticCiphertext.bit(),
            Op::DecapsEphemeral | Op::DecapsStatic => 0,
        };
        self.resend &= !part;
        self.in_flight = Some(op);
        self.operation_due = now.saturating_add(OPERATION_DEADLINE);
        Next::Kem(KemRequest {
            handle: KemHandle {
                index: self.index(),
                op,
            },
            op: kem,
        })
    }

    /// Whether every object is in and every one of this side's is sent.
    fn complete(&self) -> bool {
        let Some(plan) = self.peer_plan else {
            return false;
        };
        if !self.stated || self.in_flight.is_some() || self.waiting.is_some() {
            return false;
        }
        let [ephemeral, to_responder, to_initiator] = self.shared;
        let (peer_static, own_static) = if self.responder {
            (to_initiator, to_responder)
        } else {
            (to_responder, to_initiator)
        };
        ephemeral.is_some()
            && self.sent & Part::Ephemeral.bit() != 0
            && (plan & Part::StaticCiphertext.bit() == 0 || own_static.is_some())
            && (!self.authenticates
                || (peer_static.is_some() && self.sent & Part::StaticCiphertext.bit() != 0))
            && (!self.asked || self.sent & Part::StaticKey.bit() != 0)
    }

    /// The driver's answer to the operation `op`. An object it wrote into
    /// `frame` is sealed there: returns its length, to send.
    pub(crate) fn kem_done(
        &mut self,
        op: Op,
        result: &KemResult,
        frame: &mut [u8],
    ) -> Result<Option<usize>, UpgradeError> {
        if self.in_flight != Some(op) {
            return Ok(None);
        }
        self.in_flight = None;
        if op.takes_input() {
            self.slot.release();
        }
        let responder = self.responder;
        match (op, result) {
            (_, KemResult::Failed) => Err(UpgradeError::Kem),
            (Op::Keygen, KemResult::Written) => self.send_object(Part::Ephemeral, frame),
            (Op::OwnKey, KemResult::Written) => {
                let key = frame
                    .get(OBJECT_AT..OBJECT_AT + EK_LEN)
                    .ok_or(UpgradeError::Kem)?;
                if Some(pq_key_hash(ALG_ML_KEM_768, key)) != self.own_key {
                    return Err(UpgradeError::Kem);
                }
                self.send_object(Part::StaticKey, frame)
            }
            (Op::EncapsEphemeral, KemResult::Encapsulated { shared, .. }) => {
                self.shared[0] = Some(*shared);
                self.send_object(Part::Ephemeral, frame)
            }
            (Op::EncapsHeld | Op::EncapsGiven, KemResult::Encapsulated { shared, key_hash }) => {
                let key_hash = match op {
                    Op::EncapsGiven => self.peer_key.ok_or(UpgradeError::Kem)?,
                    _ => *key_hash,
                };
                // A rebuild is to the key of the first encapsulation.
                if self.expected.is_some_and(|expected| expected != key_hash)
                    || self
                        .encapsulated_to()
                        .is_some_and(|first| first != key_hash)
                {
                    return Err(UpgradeError::KeyMismatch);
                }
                // The static secret to the peer's key, and its hash: the
                // responder's first in the transcript.
                let at = Self::static_slot(responder);
                self.set_static(at, *shared, Some(key_hash));
                self.send_object(Part::StaticCiphertext, frame)
            }
            // A rebuild finds the key gone: the peer is asked for it again.
            (Op::EncapsHeld, KemResult::NotHeld)
                if self.sent & Part::StaticCiphertext.bit() != 0 =>
            {
                self.rekey = true;
                self.owe_state = true;
                Ok(None)
            }
            (Op::EncapsHeld, KemResult::NotHeld) => {
                self.asking = true;
                Ok(None)
            }
            (Op::DecapsEphemeral, KemResult::Decapsulated { shared }) => {
                self.shared[0] = Some(*shared);
                Ok(None)
            }
            (Op::DecapsStatic, KemResult::Decapsulated { shared }) => {
                let at = Self::static_slot(!responder);
                self.set_static(at, *shared, self.own_key);
                Ok(None)
            }
            _ => Err(UpgradeError::Kem),
        }
    }

    /// Seals this side's object of `part`, its bytes at [`OBJECT_AT`] in
    /// `frame`, and adds it to the transcript.
    fn send_object(&mut self, part: Part, frame: &mut [u8]) -> Result<Option<usize>, UpgradeError> {
        let kind = part.kind(self.responder);
        let len = part.len(self.responder);
        let object = frame
            .get(OBJECT_AT..OBJECT_AT + len)
            .ok_or(UpgradeError::Kem)?;
        if let Some(at) = transcript_slot(kind) {
            let hash = blake2s(&[object]);
            if let Some(field) = self.transcript.objects.get_mut(at) {
                // An object rebuilt is the one first sent, or the driver
                // answered wrong.
                if field.is_some_and(|first| first != hash) {
                    return Err(UpgradeError::Kem);
                }
                *field = Some(hash);
            }
        }
        let field = frame.get_mut(transport::DATA_AT).ok_or(UpgradeError::Kem)?;
        *field = kind;
        let pair = &mut self.classical;
        let sealed = transport::seal_in_place(
            &pair.send,
            pair.remote_index,
            pair.next_counter,
            inner::UPGRADE_OBJECT,
            1 + len,
            frame,
        )
        .map_err(|_| UpgradeError::Kem)?;
        pair.next_counter += 1;
        self.sent |= part.bit();
        self.unstated |= part.bit();
        Ok(Some(sealed))
    }

    /// Keeps the secret of the encapsulation to a static key at `at`, as
    /// [`Self::static_slot`] says, and the key's hash in the transcript.
    fn set_static(&mut self, at: usize, shared: [u8; 32], key_hash: Option<[u8; 32]>) {
        if let Some(field) = self.shared.get_mut(at) {
            *field = Some(shared);
        }
        if let Some(field) = self.transcript.statics.get_mut(at.saturating_sub(1)) {
            *field = key_hash;
        }
    }

    /// Seals `data` as an `inner_type` packet under the classical keys.
    pub(crate) fn seal(&mut self, inner_type: u8, data: &[u8], out: &mut [u8]) -> Option<usize> {
        let pair = &mut self.classical;
        let len = transport::seal(
            &pair.send,
            pair.remote_index,
            pair.next_counter,
            inner_type,
            data,
            out,
        )
        .ok()?;
        pair.next_counter += 1;
        Some(len)
    }

    /// Seals a close under the classical keys, the upgrade failed.
    pub(crate) fn seal_close(&mut self, code: u16, out: &mut [u8]) -> Option<usize> {
        self.seal(inner::CLOSE, &code.to_le_bytes(), out)
    }

    /// Derives the session keys from everything in (D3), at `now`.
    pub(crate) fn finish(&mut self, now: Instant) -> Finished<W> {
        self.done = true;
        let t = self
            .transcript
            .hash(&self.h, self.initiator_index(), self.responder_index());
        let mut shared = [[0u8; 32]; 3];
        let mut count = 0;
        for secret in self.shared.iter().flatten() {
            if let Some(field) = shared.get_mut(count) {
                *field = *secret;
                count += 1;
            }
        }
        let [mut send_i, mut send_r, mut secret] =
            derive(&self.ck, shared.get(..count).unwrap_or_default(), &t);
        shared.zeroize();
        let resumption = Resumption::new(secret);
        secret.zeroize();
        let keys = if self.responder {
            (send_r, send_i)
        } else {
            (send_i, send_r)
        };
        send_i.zeroize();
        send_r.zeroize();
        let pair = KeyPair::new(
            keys,
            self.classical.local_index,
            self.classical.remote_index,
            now,
            !self.responder,
        );
        // The responder's key first: the peer's is the responder's for the
        // initiator.
        let peer_pq_hash = self
            .transcript
            .statics
            .get(usize::from(self.responder))
            .copied()
            .flatten();
        Finished {
            keys: pair,
            binding: binding(&t),
            resumption,
            peer_pq_hash: if self.authenticates {
                peer_pq_hash
            } else {
                None
            },
        }
    }

    /// `T`, for the tests that compare it with the vectors'.
    #[cfg(test)]
    pub(crate) fn transcript_hash(&self) -> [u8; 32] {
        self.transcript
            .hash(&self.h, self.initiator_index(), self.responder_index())
    }

    const fn initiator_index(&self) -> Index {
        if self.responder {
            self.classical.remote_index
        } else {
            self.classical.local_index
        }
    }

    const fn responder_index(&self) -> Index {
        if self.responder {
            self.classical.local_index
        } else {
            self.classical.remote_index
        }
    }
}
