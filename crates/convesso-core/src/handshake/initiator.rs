//! The initiator's side of version 1's handshake: a [`Dial`].
//!
//! A dial sends a first contact at its start and, while nothing has answered,
//! a new one with a fresh ephemeral key and index at each of
//! [`ATTEMPT_OFFSETS`](super::ATTEMPT_OFFSETS); it gives up at
//! [`GIVE_UP_AFTER`](super::GIVE_UP_AFTER). A response to any of its
//! [`ATTEMPTS_KEPT`](super::ATTEMPTS_KEPT) newest attempts completes it. Anything that does not decrypt under an attempt is ignored, so a forged
//! response cannot end a dial; a genuine refusal, or a genuine "version not
//! supported", does.
//!
//! A responder under load answers with a cookie reply instead
//! (`PROTOCOL.md §4`). A dial keeps a cookie that decrypts under the
//! dialled address and an attempt's `mac1` for [`COOKIE_LIFETIME`], and puts
//! the matching `mac2` in its next scheduled first contacts. It never sends
//! sooner because of a cookie.
//!
//! A dial can carry a payload in its first contacts (type `0x05`), for a
//! responder whose context accepts one. The dial does not keep it: the caller
//! gives it again at each step, so that a retry carries it under a fresh
//! ephemeral key without the dial holding a buffer.

use core::time::Duration;

/// How often an attempt draws its index before it gives up on a collision
/// with the attempts kept.
const INDEX_DRAWS: usize = 8;

use x25519_dalek::StaticSecret;
use zeroize::Zeroize;

use super::messages::{self, INITIATION_NOISE_LEN, RESPONSE_NOISE_LEN, WireDecision};
use super::{
    ATTEMPT_OFFSETS, ATTEMPTS_KEPT, ChannelBinding, Context, ContextTooLong, Entropy,
    GIVE_UP_AFTER, Index, MAX_PAYLOAD, NO_PSK, PROLOGUE_MAX, Psk, RefusalCode,
};
use crate::dos::{self, COOKIE_LIFETIME, Cookie};
use crate::identity::{Address, Identity, PeerId};
use crate::noise::{self, Completed, InitiatorAwaiting};
use crate::storage::Maybe;
use crate::time::Instant;
use crate::wire::{
    self, Classified, Mac, Mac1Key, PendingFirstContact, UnsupportedVersion, Version,
    VersionNotSupported,
};

/// Why a dial ended without a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialError {
    /// The context is longer than allowed.
    ContextTooLong(ContextTooLong),
    /// The responder refused, with this code.
    Refused(RefusalCode),
    /// Nothing answered within [`GIVE_UP_AFTER`](super::GIVE_UP_AFTER). A PSK
    /// that does not match the responder's looks like this too.
    NoResponse,
    /// The payload is longer than [`MAX_PAYLOAD`](super::MAX_PAYLOAD), or the
    /// output buffer cannot hold the first contact.
    PayloadTooLong,
    /// The responder does not speak version 1; it names what it speaks.
    UnsupportedVersion(UnsupportedVersion),
}

impl core::fmt::Display for DialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ContextTooLong(error) => error.fmt(f),
            Self::Refused(code) => write!(f, "refused by the peer with code {:#06x}", code.get()),
            Self::NoResponse => f.write_str("the peer did not answer"),
            Self::PayloadTooLong => write!(
                f,
                "a first contact carries at most {MAX_PAYLOAD} bytes of payload"
            ),
            Self::UnsupportedVersion(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for DialError {}

/// What a dial wants done next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialPoll {
    /// Send the first `n` bytes of the output buffer to the peer.
    Send(usize),
    /// Call again at this instant, or when a packet arrives.
    Wait(Instant),
    /// The dial is over.
    Failed(DialError),
}

/// What a received packet did to a dial.
pub enum DialEvent {
    /// Nothing: not for this dial, forged, or too late.
    Ignored,
    /// The responder accepted.
    Established(Established),
    /// The dial is over.
    Failed(DialError),
}

/// A completed handshake on the initiator's side.
pub struct Established {
    peer: PeerId,
    local_index: Index,
    remote_index: Index,
    context: Context,
    completed: Completed,
    opens: bool,
    taken: bool,
}

impl Established {
    /// The responder's identity.
    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// This initiator's index for the session.
    #[must_use]
    pub const fn local_index(&self) -> Index {
        self.local_index
    }

    /// The responder's index for the session.
    #[must_use]
    pub const fn remote_index(&self) -> Index {
        self.remote_index
    }

    /// The context the handshake is bound to.
    #[must_use]
    pub const fn context(&self) -> &Context {
        &self.context
    }

    /// The channel binding, equal to the responder's.
    #[must_use]
    pub const fn channel_binding(&self) -> &ChannelBinding {
        &self.completed.handshake_hash
    }

    /// Whether the handshake opens a session, rather than renew it: always
    /// for an opening, and for a renewal the responder accepted as a new
    /// session (`02 00 00`), having no keys to renew.
    #[must_use]
    pub const fn opens(&self) -> bool {
        self.opens
    }

    /// Whether the responder took the payload the attempt carried: not when
    /// it answered `00 01 00`, its first contact being stale. A payload not
    /// taken is still to send, under the session's keys.
    #[must_use]
    pub const fn payload_taken(&self) -> bool {
        self.taken
    }

    #[cfg(test)]
    pub(crate) fn completed_mut(&mut self) -> &mut Completed {
        &mut self.completed
    }

    /// The keys this handshake gives the session: the initiator sends with the
    /// first `Split()` output and receives with the second.
    pub(crate) fn keys(&self) -> Option<([u8; 32], [u8; 32])> {
        Some((
            self.completed.transport.send.key()?,
            self.completed.transport.recv.key()?,
        ))
    }
}

struct Attempt {
    index: Index,
    mac1: Mac,
    awaiting: InitiatorAwaiting,
    /// Whether this attempt carried a payload: only then may the answer
    /// say it did not take it.
    carried: bool,
}

/// A dial in progress towards one address.
pub struct Dial {
    remote: Address,
    mac1_key: Mac1Key,
    context: Context,
    psk: Psk,
    started: Instant,
    attempts: [Maybe<Attempt>; ATTEMPTS_KEPT],
    sent: usize,
    /// Whether it is in progress: opened, not yet over. False in an empty
    /// dial, which sends nothing (`DESIGN.md §2`).
    live: bool,
    cookie: Option<(Cookie, Instant)>,
    /// The next attempt is due at this instant instead of at its offset: the
    /// peer was given new address hints (`PROTOCOL.md §3`).
    hurry: Option<Instant>,
    /// Whether it renews keys the initiator holds: its first contacts are of
    /// type `0x06`, and carry no payload.
    renewal: bool,
    /// A "version not supported" that matched an attempt: what the dial
    /// reports if it gives up without a response (`PROTOCOL.md §2`). Anyone
    /// who saw a first contact can send one, so it ends nothing by itself.
    unsupported: Maybe<UnsupportedVersion>,
}

impl crate::storage::Empty for Dial {
    /// A dial to nobody, not live: what the dials' table makes in its own
    /// room before [`Dial::open`] fills it. It sends nothing, and is all zero
    /// bytes (`DESIGN.md §2`).
    const EMPTY: Self = Self {
        remote: Address::UNSET,
        mac1_key: Mac1Key::EMPTY,
        context: Context::EMPTY,
        psk: NO_PSK,
        started: Instant::from_millis(0),
        attempts: [const { Maybe::None }; ATTEMPTS_KEPT],
        sent: 0,
        live: false,
        cookie: None,
        hurry: None,
        renewal: false,
        unsupported: Maybe::None,
    };
}

impl Dial {
    /// Starts a dial to `remote` at `now`, writing the first contact into
    /// `out`, which must hold at least
    /// [`FIRST_CONTACT_LEN`](super::FIRST_CONTACT_LEN) bytes, and returning its
    /// length.
    ///
    /// # Errors
    ///
    /// [`DialError::ContextTooLong`] when the context is too long; nothing is
    /// sent then.
    pub fn start(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        psk: Option<Psk>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        Self::start_with_payload(identity, remote, context, psk, &[], now, entropy, out)
    }

    /// [`Self::start`], with a first contact carrying `payload` (type `0x05`)
    /// when it is not empty. `out` must hold
    /// `FIRST_CONTACT_LEN + payload.len()` bytes.
    ///
    /// # Errors
    ///
    /// [`DialError::ContextTooLong`], or [`DialError::PayloadTooLong`] for a
    /// payload beyond [`MAX_PAYLOAD`] or an `out` too small for it; nothing is
    /// sent then.
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a dial, and its payload"
    )]
    pub fn start_with_payload(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        psk: Option<Psk>,
        payload: &[u8],
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        Self::begin(
            identity, remote, context, psk, payload, false, now, entropy, out,
        )
    }

    /// Starts a dial that renews keys the initiator still holds for `remote`
    /// in `context`: its first contacts are renewals (type `0x06`), and carry
    /// no payload (`PROTOCOL.md §3`). As [`Self::start`] otherwise.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn renew(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        psk: Option<Psk>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        Self::begin(identity, remote, context, psk, &[], true, now, entropy, out)
    }

    /// Whether this dial renews keys the initiator holds.
    #[must_use]
    pub const fn is_renewal(&self) -> bool {
        self.renewal
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a dial, its payload and its kind"
    )]
    fn begin(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        psk: Option<Psk>,
        payload: &[u8],
        renewal: bool,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        if !Self::fits(payload.len(), out.len()) {
            return Err(DialError::PayloadTooLong);
        }
        let context = Context::new(context).map_err(DialError::ContextTooLong)?;
        let mut dial = <Self as crate::storage::Empty>::EMPTY;
        dial.open(remote, context, psk, renewal, now);
        let len = dial.first_attempt(identity, payload, now, entropy, out);
        Ok((dial, len))
    }

    /// Whether a first contact with a payload of `payload` bytes fits
    /// [`MAX_PAYLOAD`] and an output of `out` bytes.
    pub(crate) const fn fits(payload: usize, out: usize) -> bool {
        payload <= MAX_PAYLOAD && out >= super::FIRST_CONTACT_LEN + payload
    }

    /// Makes this dial, in place, one to `remote` in `context` that has sent
    /// nothing yet; [`Self::first_attempt`] sends its first contact.
    pub(crate) fn open(
        &mut self,
        remote: &Address,
        context: Context,
        psk: Option<Psk>,
        renewal: bool,
        now: Instant,
    ) {
        self.remote = *remote;
        self.mac1_key = Mac1Key::for_address(remote.as_bytes());
        self.context = context;
        self.psk = psk.unwrap_or(NO_PSK);
        self.started = now;
        self.attempts = [const { Maybe::None }; ATTEMPTS_KEPT];
        self.sent = 0;
        self.live = true;
        self.cookie = None;
        self.hurry = None;
        self.renewal = renewal;
        self.unsupported = Maybe::None;
    }

    /// Writes the first contact of a dial made by [`Self::unsent`] in
    /// `out[..len]`, carrying `payload` unless it is a renewal, and returns
    /// `len`. The payload and `out` are those [`Self::fits`] accepted.
    pub(crate) fn first_attempt(
        &mut self,
        identity: &Identity,
        payload: &[u8],
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> usize {
        self.send_attempt(identity, payload, now, entropy, out)
    }

    /// What to do at `now`: send a retry, wait, or give up.
    pub fn poll(
        &mut self,
        identity: &Identity,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> DialPoll {
        self.poll_with_payload(identity, &[], now, entropy, out)
    }

    /// [`Self::poll`], with a retry carrying `payload` when it is not empty and
    /// fits [`MAX_PAYLOAD`] and `out`; otherwise the retry carries none.
    pub fn poll_with_payload(
        &mut self,
        identity: &Identity,
        payload: &[u8],
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> DialPoll {
        let give_up = self.started.saturating_add(GIVE_UP_AFTER);
        if !self.live || now >= give_up {
            self.finish();
            return DialPoll::Failed(match self.unsupported.get() {
                Some(error) => DialError::UnsupportedVersion(error),
                None => DialError::NoResponse,
            });
        }
        if let Some(offset) = ATTEMPT_OFFSETS.get(self.sent) {
            let due = self.attempt_due(*offset);
            if now >= due {
                return match self.send_attempt(identity, payload, now, entropy, out) {
                    0 => DialPoll::Wait(give_up),
                    len => DialPoll::Send(len),
                };
            }
            return DialPoll::Wait(due.min(give_up));
        }
        DialPoll::Wait(give_up)
    }

    /// Handles a packet received at `now`.
    pub fn handle(&mut self, identity: &Identity, packet: &[u8], now: Instant) -> DialEvent {
        if !self.live {
            return DialEvent::Ignored;
        }
        if now >= self.started.saturating_add(GIVE_UP_AFTER) {
            self.finish();
            return DialEvent::Ignored;
        }
        match wire::classify(packet) {
            Classified::VersionNotSupported => self.version_not_supported(packet),
            Classified::Version(Version::V1) if packet.get(1) == Some(&dos::TYPE_COOKIE_REPLY) => {
                self.cookie_reply(packet, now)
            }
            Classified::Version(Version::V1) => self.response(identity, packet),
            Classified::Version(_) | Classified::Drop => DialEvent::Ignored,
        }
    }

    fn response(&mut self, identity: &Identity, packet: &[u8]) -> DialEvent {
        let Ok(response) = messages::parse_response(packet) else {
            return DialEvent::Ignored;
        };
        let Some(attempt) = self
            .attempts
            .iter()
            .flatten()
            .find(|attempt| attempt.index == response.initiator_index)
        else {
            return DialEvent::Ignored;
        };
        let mut buffer: [u8; RESPONSE_NOISE_LEN] = *response.noise;
        let Ok((completed, len)) =
            noise::read_response(&attempt.awaiting, identity.secret(), &self.psk, &mut buffer)
        else {
            return DialEvent::Ignored;
        };
        let Some(plaintext) = buffer.get(32..32 + len) else {
            return DialEvent::Ignored;
        };
        // `02 00 00` answers only a renewal; to an opening it is malformed.
        // `02 00 00` answers only a renewal, `00 01 00` only an attempt that
        // carried a payload; to anything else either is malformed.
        let (opens, taken) = match messages::decode_decision(plaintext) {
            Ok(WireDecision::Accept) => (!self.renewal, true),
            Ok(WireDecision::AcceptNotTaken) if attempt.carried => (!self.renewal, false),
            Ok(WireDecision::AcceptAsNew) if self.renewal => (true, true),
            Ok(WireDecision::Refuse(code)) => {
                self.finish();
                return DialEvent::Failed(DialError::Refused(code));
            }
            Ok(WireDecision::AcceptAsNew | WireDecision::AcceptNotTaken) | Err(_) => {
                return DialEvent::Ignored;
            }
        };
        let established = Established {
            peer: self.remote.peer_id(),
            local_index: attempt.index,
            remote_index: response.responder_index,
            context: self.context,
            completed,
            opens,
            taken,
        };
        self.finish();
        DialEvent::Established(established)
    }

    /// Keeps the cookie a genuine cookie reply carries. Sends nothing: the next
    /// scheduled attempt carries the `mac2`.
    fn cookie_reply(&mut self, packet: &[u8], now: Instant) -> DialEvent {
        let Ok(reply) = dos::parse_cookie_reply(packet) else {
            return DialEvent::Ignored;
        };
        let Some(attempt) = self
            .attempts
            .iter()
            .flatten()
            .find(|attempt| attempt.index == reply.initiator_index)
        else {
            return DialEvent::Ignored;
        };
        if let Some(cookie) = dos::open_cookie_reply(&reply, self.remote.as_bytes(), &attempt.mac1)
        {
            self.cookie = Some((cookie, now));
        }
        DialEvent::Ignored
    }

    /// The cookie this dial would use at `now`, if it holds one younger than
    /// [`COOKIE_LIFETIME`].
    #[must_use]
    pub fn cookie_at(&self, now: Instant) -> Option<&Cookie> {
        self.cookie
            .as_ref()
            .filter(|(_, received)| now < received.saturating_add(COOKIE_LIFETIME))
            .map(|(cookie, _)| cookie)
    }

    fn version_not_supported(&mut self, packet: &[u8]) -> DialEvent {
        let Ok(answer) = VersionNotSupported::decode(packet) else {
            return DialEvent::Ignored;
        };
        let mut pending = [PendingFirstContact {
            version: Version::V1,
            mac1: [0; 16],
        }; ATTEMPTS_KEPT];
        let mut count = 0;
        for (slot, attempt) in pending.iter_mut().zip(self.attempts.iter().flatten()) {
            slot.mac1 = attempt.mac1;
            count += 1;
        }
        // Recorded, and the dial goes on: a response that arrives still
        // completes it; one that never does gives up with this error.
        if let Some((_, error)) =
            wire::match_answer(&answer, pending.get(..count).unwrap_or_default())
        {
            self.unsupported = Maybe::Some(error);
        }
        DialEvent::Ignored
    }

    /// Writes a new first contact with a fresh ephemeral key and index, carrying
    /// `payload` if it is not empty and fits, returning its length, or 0 when
    /// none could be written.
    fn send_attempt(
        &mut self,
        identity: &Identity,
        payload: &[u8],
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> usize {
        // A renewal carries no payload, whatever the retry is handed.
        let payload = if self.renewal { &[][..] } else { payload };
        self.hurry = None;
        let fits =
            payload.len() <= MAX_PAYLOAD && out.len() >= super::FIRST_CONTACT_LEN + payload.len();
        let payload = if fits { payload } else { &[] };
        let attempt = self.sent;
        if attempt >= ATTEMPT_OFFSETS.len() {
            return 0;
        }
        self.sent += 1;

        // A generator that repeats would find the same index forever: a
        // bounded number of draws, as the responder's, and no attempt when
        // all collide (the dial keeps its schedule and gives up at its time).
        let Some(index) = (0..INDEX_DRAWS)
            .map(|_| identity.issue_index(entropy))
            .find(|index| !self.attempts.iter().flatten().any(|a| a.index == *index))
        else {
            return 0;
        };
        let mut ephemeral = [0u8; 32];
        entropy.fill(&mut ephemeral);
        let e = StaticSecret::from(ephemeral);
        ephemeral.zeroize();

        // The type the first contact will carry, as `write_first_contact_into`
        // chooses it: the prologue binds it.
        let kind = match (self.renewal, payload.is_empty()) {
            (true, _) => messages::TYPE_RENEWAL,
            (false, true) => messages::TYPE_INITIATION,
            (false, false) => messages::TYPE_INITIATION_PAYLOAD,
        };
        let mut prologue = [0u8; PROLOGUE_MAX];
        let prologue = self.context.prologue(kind, &mut prologue);
        // The Noise payload: the freshness, then the application's payload,
        // written straight into the message.
        let fresh = identity.freshness(now, entropy);
        let mut noise_out = [0u8; INITIATION_NOISE_LEN + MAX_PAYLOAD];
        let Ok((awaiting, noise_len)) = noise::write_initiation_with_head(
            identity.secret(),
            self.remote.peer_id().as_bytes(),
            e,
            prologue,
            &fresh,
            payload,
            &mut noise_out,
        ) else {
            return 0;
        };
        let cookie = self.cookie_at(now).copied();
        let Some(len) = noise_out.get(..noise_len).and_then(|noise| {
            messages::write_first_contact_into(
                out,
                index,
                noise,
                self.renewal,
                &self.mac1_key,
                cookie.as_ref(),
            )
        }) else {
            return 0;
        };
        let Some(mac1) = out.get(..len).and_then(wire::carried_mac1) else {
            return 0;
        };
        // The newest attempts are kept: this one takes the place of the one
        // `ATTEMPTS_KEPT` back.
        if let Some(slot) = self.attempts.get_mut(attempt % ATTEMPTS_KEPT) {
            *slot = Maybe::Some(Attempt {
                index,
                mac1,
                awaiting,
                carried: !payload.is_empty(),
            });
        }
        len
    }

    /// Marks the dial over. Its attempts stay, so that whoever holds the dial
    /// can still free the indices they registered when it discards it; a dial
    /// that is over handles nothing.
    fn finish(&mut self) {
        self.live = false;
    }

    /// When the dial started.
    #[must_use]
    pub const fn started(&self) -> Instant {
        self.started
    }

    /// The index of the attempt the next one will take the place of, if any:
    /// whoever registered it releases it once the next attempt is sent.
    pub(crate) fn index_replaced_next(&self) -> Option<Index> {
        if self.sent >= ATTEMPT_OFFSETS.len() {
            return None;
        }
        match self.attempts.get(self.sent % ATTEMPTS_KEPT) {
            Some(Maybe::Some(attempt)) => Some(attempt.index),
            _ => None,
        }
    }

    /// The indices its attempts registered, which responses name: kept once
    /// the dial is over, until whoever holds it discards it.
    pub(crate) fn attempt_indices(&self) -> impl Iterator<Item = Index> + '_ {
        self.attempts.iter().flatten().map(|attempt| attempt.index)
    }

    /// The address being dialled.
    pub(crate) const fn remote(&self) -> &Address {
        &self.remote
    }

    /// When [`Self::poll`] next has something to do, or `None` once the dial is
    /// over. Asking changes nothing.
    pub(crate) fn next_due(&self) -> Option<Instant> {
        if !self.live {
            return None;
        }
        let give_up = self.started.saturating_add(GIVE_UP_AFTER);
        Some(
            ATTEMPT_OFFSETS
                .get(self.sent)
                .map_or(give_up, |offset| self.attempt_due(*offset).min(give_up)),
        )
    }

    /// Sends the next attempt at `now` rather than at its offset: the peer has
    /// new address hints, which the attempt will reach, or its relay said
    /// the peer arrived. The attempts after it keep their offsets; a dial with
    /// all its attempts sent sends nothing more.
    pub(crate) fn hurry(&mut self, now: Instant) {
        if self.live && self.sent > 0 && self.sent < ATTEMPT_OFFSETS.len() {
            self.hurry = Some(now);
        }
    }

    /// When the attempt at `offset` is due: then, or sooner when hurried.
    fn attempt_due(&self, offset: Duration) -> Instant {
        let due = self.started.saturating_add(offset);
        self.hurry.map_or(due, |hurry| hurry.min(due))
    }

    /// Whether one of this dial's attempts carried `mac1`: what a "version not
    /// supported" echoes.
    pub(crate) fn sent_mac1(&self, mac1: &Mac) -> bool {
        self.attempts
            .iter()
            .flatten()
            .any(|attempt| attempt.mac1 == *mac1)
    }
}
