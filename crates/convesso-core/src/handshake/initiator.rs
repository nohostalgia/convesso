//! The initiator's side of version 2's handshake: a [`Dial`].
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

use core::time::Duration;

/// How often an attempt draws its index before it gives up on a collision
/// with the attempts kept.
const INDEX_DRAWS: usize = 8;

use x25519_dalek::StaticSecret;
use zeroize::Zeroize;

use super::messages::{self, INITIATION_NOISE_LEN, RESPONSE_NOISE_LEN, WireDecision};
use super::{
    ATTEMPT_OFFSETS, ATTEMPTS_KEPT, BUSY_CEILING, BUSY_FLOOR, BUSY_JITTER_MS, Context,
    ContextTooLong, Entropy, GIVE_UP_AFTER, Index, NO_PSK, PROLOGUE_MAX, Psk, RefusalCode,
};
use crate::dos::{self, COOKIE_LIFETIME, Cookie};
use crate::identity::{Address, Identity, PeerId};
use crate::noise::{self, Completed, InitiatorAwaiting};
use crate::pq::BoundPq;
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
    /// The output buffer cannot hold a first contact.
    BufferTooSmall,
    /// The responder does not speak version 2; it names what it speaks.
    UnsupportedVersion(UnsupportedVersion),
    /// The handshake completed and its post-quantum upgrade failed: no
    /// session results. A renewal answered `02 00 00` whose upgrade found
    /// another static key also closes the session it renewed
    /// (`PROTOCOL.md §3`).
    Upgrade(crate::upgrade::UpgradeError),
}

impl core::fmt::Display for DialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ContextTooLong(error) => error.fmt(f),
            Self::Refused(code) => write!(f, "refused by the peer with code {:#06x}", code.get()),
            Self::NoResponse => f.write_str("the peer did not answer"),
            Self::BufferTooSmall => write!(
                f,
                "the output buffer cannot hold a first contact of {} bytes",
                super::FIRST_CONTACT_LEN
            ),
            Self::UnsupportedVersion(error) => error.fmt(f),
            Self::Upgrade(error) => write!(f, "the upgrade failed: {error}"),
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
#[allow(
    clippy::large_enum_variant,
    reason = "the core allocates nothing to box into; the event is moved once a packet"
)]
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
    round_trip: Duration,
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

    /// The Noise handshake hash, equal to the responder's. It is not the channel
    /// binding: in version 2 the binding covers the upgrade too
    /// (`PROTOCOL.md §3`).
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; 32] {
        &self.completed.handshake_hash
    }

    /// The Noise chaining key after the response, from which the upgrade
    /// derives the session keys.
    pub(crate) const fn chaining_key(&self) -> &[u8; 32] {
        &self.completed.chaining_key
    }

    /// Whether the handshake opens a session, rather than renew it: always
    /// for an opening, and for a renewal the responder accepted as a new
    /// session (`02 00 00`), having no keys to renew.
    #[must_use]
    pub const fn opens(&self) -> bool {
        self.opens
    }

    /// From the first contact answered to its response: the handshake's
    /// round trip, not the dial's time, which may cover a peer away.
    pub(crate) const fn round_trip(&self) -> Duration {
        self.round_trip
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

/// What a response that completes nothing says.
enum Answer {
    /// A genuine refusal: the dial is over.
    Refused(RefusalCode),
    /// A genuine BUSY with its wait: the dial goes on, later.
    Busy(u16),
    /// Nothing that decrypts and reads: ignored.
    None,
}

struct Attempt {
    index: Index,
    mac1: Mac,
    awaiting: InitiatorAwaiting,
    sent_at: Instant,
}

/// A dial in progress towards one address.
pub struct Dial {
    remote: Address,
    mac1_key: Mac1Key,
    context: Context,
    /// The application's pre-shared key for the peer.
    psk: Psk,
    /// A renewal's pre-shared key, chained to the session it renews; the
    /// response is read under it first.
    chained: Psk,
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
    /// The peer answered BUSY: the next attempt is due at this instant, and
    /// none before it, whatever the offsets say (`PROTOCOL.md §5`).
    busy: Option<Instant>,
    /// The peer answered BUSY at least once: a dial that gives up says so.
    told_busy: bool,
    /// Whether it renews keys the initiator holds: its first contacts are of
    /// type `0x06`.
    renewal: bool,
    /// A "version not supported" that matched an attempt: what the dial
    /// reports if it gives up without a response (`PROTOCOL.md §2`). Anyone
    /// who saw a first contact can send one, so it ends nothing by itself.
    unsupported: Maybe<UnsupportedVersion>,
    /// How the upgrade that follows authenticates the peer, as the endpoint
    /// chose when it dialled.
    pq: Maybe<BoundPq>,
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
        chained: NO_PSK,
        started: Instant::from_millis(0),
        attempts: [const { Maybe::None }; ATTEMPTS_KEPT],
        sent: 0,
        live: false,
        cookie: None,
        hurry: None,
        busy: None,
        told_busy: false,
        renewal: false,
        unsupported: Maybe::None,
        pq: Maybe::None,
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
    /// [`DialError::ContextTooLong`] when the context is too long, or
    /// [`DialError::BufferTooSmall`] when `out` cannot hold a first contact;
    /// nothing is sent then.
    pub fn start(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        psk: Option<Psk>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        Self::begin(identity, remote, context, psk, None, now, entropy, out)
    }

    /// Starts a dial that renews keys the initiator still holds for `remote`
    /// in `context`: its first contacts are renewals (type `0x06`), and the
    /// response is read under `chained`, the pre-shared key chained to the
    /// session by its resumption secret, then under the application's `psk`
    /// alone (`PROTOCOL.md §3`). As [`Self::start`] otherwise.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a dial, and its two keys"
    )]
    pub fn renew(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        chained: Psk,
        psk: Option<Psk>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        Self::begin(
            identity,
            remote,
            context,
            psk,
            Some(chained),
            now,
            entropy,
            out,
        )
    }

    /// Whether this dial renews keys the initiator holds.
    #[must_use]
    pub const fn is_renewal(&self) -> bool {
        self.renewal
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a dial, and its kind"
    )]
    fn begin(
        identity: &Identity,
        remote: &Address,
        context: &[u8],
        psk: Option<Psk>,
        chained: Option<Psk>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<(Self, usize), DialError> {
        if !Self::fits(out.len()) {
            return Err(DialError::BufferTooSmall);
        }
        let context = Context::new(context).map_err(DialError::ContextTooLong)?;
        let mut dial = <Self as crate::storage::Empty>::EMPTY;
        dial.open(remote, context, psk, chained, now);
        let len = dial.first_attempt(identity, now, entropy, out);
        Ok((dial, len))
    }

    /// Whether an output of `out` bytes holds a first contact.
    pub(crate) const fn fits(out: usize) -> bool {
        out >= super::FIRST_CONTACT_LEN
    }

    /// Makes this dial, in place, one to `remote` in `context` that has sent
    /// nothing yet; [`Self::first_attempt`] sends its first contact. A dial
    /// given a `chained` key renews.
    pub(crate) fn open(
        &mut self,
        remote: &Address,
        context: Context,
        psk: Option<Psk>,
        chained: Option<Psk>,
        now: Instant,
    ) {
        self.remote = *remote;
        self.mac1_key = Mac1Key::for_address(remote.as_bytes());
        self.context = context;
        self.psk = psk.unwrap_or(NO_PSK);
        self.chained = chained.unwrap_or(NO_PSK);
        let renewal = chained.is_some();
        self.started = now;
        self.attempts = [const { Maybe::None }; ATTEMPTS_KEPT];
        self.sent = 0;
        self.live = true;
        self.cookie = None;
        self.hurry = None;
        self.busy = None;
        self.told_busy = false;
        self.renewal = renewal;
        self.unsupported = Maybe::None;
        self.pq = Maybe::None;
    }

    /// Names how the upgrade after this dial authenticates the peer.
    pub(crate) fn set_pq(&mut self, pq: BoundPq) {
        self.pq = Maybe::Some(pq);
    }

    /// How the upgrade after this dial authenticates the peer, once named.
    pub(crate) fn pq(&self) -> Option<BoundPq> {
        match self.pq {
            Maybe::Some(pq) => Some(pq),
            Maybe::None => None,
        }
    }

    /// Writes the first contact of a dial made by [`Self::open`] in
    /// `out[..len]`, and returns `len`, or 0 when `out`, which
    /// [`Self::fits`] should have accepted, cannot hold it.
    pub(crate) fn first_attempt(
        &mut self,
        identity: &Identity,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> usize {
        self.send_attempt(identity, now, entropy, out)
    }

    /// What to do at `now`: send a retry, wait, or give up.
    pub fn poll(
        &mut self,
        identity: &Identity,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> DialPoll {
        let give_up = self.started.saturating_add(GIVE_UP_AFTER);
        if !self.live || now >= give_up {
            self.finish();
            return DialPoll::Failed(match self.unsupported.get() {
                Some(error) => DialError::UnsupportedVersion(error),
                None if self.told_busy => DialError::Refused(RefusalCode::BUSY),
                None => DialError::NoResponse,
            });
        }
        if let Some(busy) = self.busy {
            if now < busy {
                return DialPoll::Wait(busy.min(give_up));
            }
            return match self.send_attempt(identity, now, entropy, out) {
                0 => DialPoll::Wait(give_up),
                len => DialPoll::Send(len),
            };
        }
        if let Some(offset) = ATTEMPT_OFFSETS.get(self.sent) {
            let due = self.attempt_due(*offset);
            if now >= due {
                return match self.send_attempt(identity, now, entropy, out) {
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
            Classified::Version(Version::V2) if packet.get(1) == Some(&dos::TYPE_COOKIE_REPLY) => {
                self.cookie_reply(packet, now)
            }
            Classified::Version(Version::V2) => self.response(identity, packet, now),
            Classified::Version(_) | Classified::Drop => DialEvent::Ignored,
        }
    }

    fn response(&mut self, identity: &Identity, packet: &[u8], now: Instant) -> DialEvent {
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
        // The response under `psk`, if it opens under it: the handshake and
        // the decision.
        let read = |psk: &Psk| {
            let mut buffer: [u8; RESPONSE_NOISE_LEN] = *response.noise;
            let (completed, len) =
                noise::read_response(&attempt.awaiting, identity.secret(), psk, &mut buffer)
                    .ok()?;
            let decision = messages::decode_decision(buffer.get(32..32 + len)?);
            Some((completed, decision))
        };
        // An opening takes `00 00 00`. A renewal takes `00 00 00` under the
        // chained key alone, and `02 00 00` under the application's alone:
        // that key may be known to anyone, and a renewal never completes on
        // X25519 alone. Any other pairing is malformed.
        let accepted = if self.renewal {
            match read(&self.chained) {
                Some((completed, Ok(WireDecision::Accept))) => Ok((completed, false)),
                None => match read(&self.psk) {
                    Some((completed, Ok(WireDecision::AcceptAsNew))) => Ok((completed, true)),
                    Some((_, Ok(WireDecision::Refuse(code)))) => Err(Answer::Refused(code)),
                    Some((_, Ok(WireDecision::Busy(wait)))) => Err(Answer::Busy(wait)),
                    _ => Err(Answer::None),
                },
                Some((_, Ok(WireDecision::Refuse(code)))) => Err(Answer::Refused(code)),
                Some((_, Ok(WireDecision::Busy(wait)))) => Err(Answer::Busy(wait)),
                Some(_) => Err(Answer::None),
            }
        } else {
            match read(&self.psk) {
                Some((completed, Ok(WireDecision::Accept))) => Ok((completed, true)),
                Some((_, Ok(WireDecision::Refuse(code)))) => Err(Answer::Refused(code)),
                Some((_, Ok(WireDecision::Busy(wait)))) => Err(Answer::Busy(wait)),
                _ => Err(Answer::None),
            }
        };
        let (completed, opens) = match accepted {
            Ok(accepted) => accepted,
            Err(Answer::Refused(code)) => {
                self.finish();
                return DialEvent::Failed(DialError::Refused(code));
            }
            Err(Answer::Busy(wait)) => {
                self.busy_for(wait, attempt.index, now);
                return DialEvent::Ignored;
            }
            Err(Answer::None) => return DialEvent::Ignored,
        };
        let established = Established {
            peer: self.remote.peer_id(),
            local_index: attempt.index,
            remote_index: response.responder_index,
            context: self.context,
            completed,
            opens,
            round_trip: Duration::from_millis(
                now.as_millis().saturating_sub(attempt.sent_at.as_millis()),
            ),
        };
        self.finish();
        DialEvent::Established(established)
    }

    /// The peer answered BUSY, asking for `wait` milliseconds, to the
    /// attempt `index`: the next attempt goes after that wait, held between
    /// [`BUSY_FLOOR`] and [`BUSY_CEILING`], plus up to [`BUSY_JITTER_MS`]
    /// drawn from the attempt's random index and scaled by the share of the
    /// dial's time left: dials told the same wait come back apart, and the
    /// one that has waited longer is likelier to come first, so that no dial
    /// is outrun at every turn until it gives up. The dial goes on, within
    /// [`GIVE_UP_AFTER`] from its start; a later BUSY replaces the wait.
    fn busy_for(&mut self, wait: u16, index: Index, now: Instant) {
        let wait = Duration::from_millis(u64::from(wait)).clamp(BUSY_FLOOR, BUSY_CEILING);
        let life = u64::try_from(GIVE_UP_AFTER.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let left = self
            .started
            .saturating_add(GIVE_UP_AFTER)
            .as_millis()
            .saturating_sub(now.as_millis())
            .min(life);
        let drawn = index % (BUSY_JITTER_MS + 1);
        let jitter = Duration::from_millis(drawn.saturating_mul(left) / life);
        self.busy = Some(now.saturating_add(wait).saturating_add(jitter));
        self.told_busy = true;
        self.hurry = None;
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
            version: Version::V2,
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

    /// Writes a new first contact with a fresh ephemeral key and index,
    /// returning its length, or 0 when none could be written.
    fn send_attempt(
        &mut self,
        identity: &Identity,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> usize {
        self.hurry = None;
        let busy = self.busy.take().is_some();
        if !Self::fits(out.len()) {
            return 0;
        }
        // An attempt after a BUSY goes even once the offsets are spent: the
        // floor bounds them within the dial's life.
        let attempt = self.sent;
        if attempt >= ATTEMPT_OFFSETS.len() && !busy {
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
        let kind = if self.renewal {
            messages::TYPE_RENEWAL
        } else {
            messages::TYPE_INITIATION
        };
        let mut prologue = [0u8; PROLOGUE_MAX];
        let prologue = self.context.prologue(kind, &mut prologue);
        // The Noise payload: the freshness alone.
        let fresh = identity.freshness(now, entropy);
        let mut noise_out = [0u8; INITIATION_NOISE_LEN];
        let Ok((awaiting, INITIATION_NOISE_LEN)) = noise::write_initiation_with_head(
            identity.secret(),
            self.remote.peer_id().as_bytes(),
            e,
            prologue,
            &fresh,
            &[],
            &mut noise_out,
        ) else {
            return 0;
        };
        let cookie = self.cookie_at(now).copied();
        let Some(len) = messages::write_first_contact_into(
            out,
            index,
            &noise_out,
            self.renewal,
            &self.mac1_key,
            cookie.as_ref(),
        ) else {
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
                sent_at: now,
            });
        }
        len
    }

    /// Marks the dial over. Its attempts stay, so that whoever holds the dial
    /// can still free the indices they registered when it discards it; a dial
    /// that is over handles nothing.
    fn finish(&mut self) {
        self.live = false;
        self.psk.zeroize();
        self.chained.zeroize();
    }

    /// When the dial started.
    #[must_use]
    pub const fn started(&self) -> Instant {
        self.started
    }

    /// The index of the attempt the next one will take the place of, if any:
    /// whoever registered it releases it once the next attempt is sent.
    pub(crate) fn index_replaced_next(&self) -> Option<Index> {
        if self.sent >= ATTEMPT_OFFSETS.len() && self.busy.is_none() {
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
        if let Some(busy) = self.busy {
            return Some(busy.min(give_up));
        }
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
        // A BUSY's wait is a floor: no hint hurries past it.
        if self.live && self.sent > 0 && self.sent < ATTEMPT_OFFSETS.len() && self.busy.is_none() {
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
