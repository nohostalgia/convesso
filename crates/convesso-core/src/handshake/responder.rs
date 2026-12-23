//! The responder's side of version 2's handshake.
//!
//! Every check that can fail without a Diffie-Hellman comes first, and any
//! failure before admission is met with silence and leaves no state:
//!
//! 1. byte 0: an unknown version is answered by the wire invariants, or not;
//! 2. the first contact's length and type;
//! 3. `mac1`, for the cost of a hash;
//! 4. the ephemeral key: an exact replay of a recent first contact stops here;
//! 5. the load bucket: under load, `mac2` must be valid for the packet's
//!    source, or the answer is a cookie reply; then the source's rate
//!    (`PROTOCOL.md §4`);
//! 6. one `es` Diffie-Hellman, then decryption under each context served;
//! 7. the initiator's static key in its one canonical, torsion-free form;
//! 8. a context bound to one `PeerId` meets every other with silence;
//! 9. the application's admission decision, by `PeerId`.
//!
//! A first contact never carries a payload in version 2: version 1's type
//! `0x05` is not a first contact, and meets silence.
//!
//! An accepted handshake becomes [`Pending`]: keys exist, no event is raised,
//! and nothing replaces a confirmed session until the initiator's first
//! transport packet confirms it (`PROTOCOL.md §5`). Pending handshakes are
//! bounded per `PeerId` and in total, and expire after [`PENDING_LIFETIME`].

use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, Zeroizing};

use super::messages::{self, DECISION_LEN, INITIATION_NOISE_LEN, RESPONSE_NOISE_LEN, WireDecision};
use super::{
    Admission, Context, ContextTooLong, Decision, Entropy, FRESHNESS_LEN, Index, NO_PSK,
    PENDING_LIFETIME, PENDING_PER_PEER, PROLOGUE_MAX, RESPONSE_LEN, RefusalCode,
};
use crate::dos::{self, Bucket, CookieSecret, Source, SourceKey};
use crate::identity::{Identity, PeerId};
use crate::noise::{self, Completed};
use crate::pq::BoundPq;
use crate::storage::{Config, Maybe, Table};
use crate::time::Instant;
use crate::upgrade::Resumption;
use crate::wire::{self, Classified, Mac1Key, Version};

/// How often a responder draws a new index before giving up on a collision.
const INDEX_DRAWS: usize = 8;

/// Why a context could not be served, or changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderError {
    /// A context is longer than allowed.
    ContextTooLong(ContextTooLong),
    /// The storage profile's contexts table is full.
    TooManyContexts {
        /// How many contexts the profile serves, the relay's included.
        capacity: usize,
    },
    /// The context is served already.
    AlreadyServed,
    /// The relay context, which only pinning a relay, or a relay, serves.
    RelayContext,
    /// The context is not one this responder serves.
    NotServed,
    /// The endpoint was started already, with an identity of its own.
    Started,
}

impl core::fmt::Display for ResponderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ContextTooLong(error) => error.fmt(f),
            Self::TooManyContexts { capacity } => write!(
                f,
                "the contexts table is full: the storage profile serves at most {capacity} \
                 contexts, the relay's included"
            ),
            Self::AlreadyServed => f.write_str("the context is served already"),
            Self::RelayContext => {
                f.write_str("the relay context is served only by pinning a relay, or by a relay")
            }
            Self::NotServed => f.write_str("the context is not served"),
            Self::Started => f.write_str("the endpoint is started already"),
        }
    }
}

/// Who may reach this endpoint in a context it serves.
///
/// Its tag is a byte of its own, `0` for [`Access::Policy`]: the empty state
/// of a context served is all zero bytes (`DESIGN.md §2`), where the compiler
/// would mark `Policy` in a spare value of [`BoundPq`]'s tag. That zero is a
/// free slot's, never a context's access by default: `Access` has no
/// `Default`, and each context served names its own.
///
/// ```compile_fail,E0599
/// let _ = convesso_core::handshake::Access::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    /// Whoever the application's [`Admission`] accepts, asked for each first
    /// contact.
    Policy = 0,
    /// This peer alone: a first contact from any other is met with silence,
    /// and admission is not asked. The `PeerId` only names the peer to route
    /// to; the upgrade authenticates it as `pq` says.
    Bound {
        /// The peer.
        peer: PeerId,
        /// How the upgrade authenticates the peer's static ML-KEM key.
        pq: BoundPq,
    } = 1,
}

/// A context served: who may reach it.
#[derive(Debug, Clone, Copy)]
pub struct Served {
    access: Access,
}

impl crate::storage::Empty for Served {
    const EMPTY: Self = Self {
        access: Access::Policy,
    };
}

impl core::error::Error for ResponderError {}

/// Where this side stands with the initiator of a first contact, in its
/// context, as the endpoint knows it (`PROTOCOL.md §3`).
#[derive(Debug, Clone)]
pub enum Standing {
    /// No live keys: a renewal is answered `02 00 00`, under the
    /// application's pre-shared key alone.
    NoKeys,
    /// Live keys, and the session's resumption secret: a renewal renews
    /// them, and is answered under the pre-shared key chained to it.
    LiveKeys(Resumption),
    /// This side's own opening to the peer crossed this one, and wins: the
    /// first contact is met with silence, and the peer's dial yields.
    Ignore,
    /// No keys, and no room for a session: an admitted initiator is answered
    /// BUSY, to try again after this many milliseconds (`PROTOCOL.md §5`).
    Busy(u16),
}

/// The handshakes a responder holds pending that open a session, other than
/// the one it answers, for an endpoint to count against its room
/// (`PROTOCOL.md §5`): it visits the peer and context of each, once a key,
/// fresh ones alone.
pub type Claims<'a> = &'a dyn Fn(&mut dyn FnMut(&PeerId, &Context));

/// What a responder does with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderOutput {
    /// Nothing: no answer, and no state kept.
    Silent,
    /// Send the first `n` bytes of the output buffer back to the sender.
    Send(usize),
}

/// An accepted handshake, not yet confirmed.
pub struct Pending {
    peer: PeerId,
    initiator_index: Index,
    responder_index: Index,
    context: Context,
    expires_at: Instant,
    accepted: u64,
    completed: Completed,
    opens: bool,
    /// Whether it is a renewal answered `02 00 00`: it opens the session,
    /// and keeps the static key the session authenticated (`PROTOCOL.md §3`).
    answered_as_new: bool,
    /// Whether its first contact was fresh: a stale one never displaces a
    /// fresh one, and is the first to give way (`PROTOCOL.md §3`).
    fresh: bool,
    /// How the upgrade authenticates the initiator: as its context's binding
    /// says, or the application's acceptance.
    pq: Maybe<BoundPq>,
}

impl crate::storage::Empty for Pending {
    /// What a free slot of the pending handshakes holds, never read.
    const EMPTY: Self = Self {
        peer: crate::identity::Address::UNSET.peer_id(),
        initiator_index: 0,
        responder_index: 0,
        context: Context::EMPTY,
        expires_at: Instant::from_millis(0),
        accepted: 0,
        completed: Completed::EMPTY,
        opens: false,
        answered_as_new: false,
        fresh: false,
        pq: Maybe::None,
    };
}

/// What a responder remembers of a peer's freshness: the newest ordered
/// `(epoch, stamp)`, and the newest stamp of each of the two random boot ids
/// seen last (`PROTOCOL.md §3`). All zeros when empty (`DESIGN.md §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Freshness {
    /// The newest ordered `(boot, stamp)`; a boot of 0, which no ordered boot
    /// is (its top bit is set), for none.
    ordered: (u64, u64),
    /// The newest stamp of each of the two random boot ids seen last; an id
    /// of 0, which no endpoint draws, for none.
    random: [(u64, u64); 2],
    /// When it was last fresh, in the order the responder keeps.
    seen: u64,
}

impl crate::storage::Empty for Freshness {
    const EMPTY: Self = Self {
        ordered: (0, 0),
        random: [(0, 0); 2],
        seen: 0,
    };
}

impl Freshness {
    /// Whether a first contact of `boot` and `stamp` is fresh, and if so
    /// remembers it.
    fn judge(&mut self, boot: u64, stamp: u64) -> bool {
        if boot & crate::identity::ORDERED != 0 {
            // An empty record's (0, 0) is below every ordered boot.
            let fresh = (boot, stamp) > self.ordered;
            if fresh {
                self.ordered = (boot, stamp);
            }
            return fresh;
        }
        match self
            .random
            .iter_mut()
            .find(|(id, _)| *id == boot && boot != 0)
        {
            Some((_, last)) if stamp > *last => {
                *last = stamp;
                true
            }
            Some(_) => false,
            None => {
                // A boot not remembered: fresh, in place of the older one.
                self.random = [(boot, stamp), self.random[0]];
                true
            }
        }
    }
}

impl Pending {
    /// The initiator's identity.
    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The initiator's index.
    #[must_use]
    pub const fn initiator_index(&self) -> Index {
        self.initiator_index
    }

    /// This responder's index for the handshake.
    #[must_use]
    pub const fn responder_index(&self) -> Index {
        self.responder_index
    }

    /// The context the handshake is bound to.
    #[must_use]
    pub const fn context(&self) -> &Context {
        &self.context
    }

    /// When the handshake is discarded unless confirmed.
    #[must_use]
    pub const fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// The Noise handshake hash, equal to the initiator's. It is not the channel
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

    /// Whether the handshake opens a session, rather than renew one: as the
    /// initiator said, or as this responder answered a renewal it had no
    /// keys for (`02 00 00`).
    #[must_use]
    pub const fn opens(&self) -> bool {
        self.opens
    }

    /// Whether it is a renewal this responder answered `02 00 00`, having no
    /// keys to renew: it opens the session, which keeps the peer's static key
    /// (`PROTOCOL.md §3`).
    pub(crate) const fn answered_as_new(&self) -> bool {
        self.answered_as_new
    }

    #[cfg(test)]
    pub(crate) fn completed_mut(&mut self) -> &mut Completed {
        &mut self.completed
    }

    /// How the upgrade authenticates the initiator.
    pub(crate) fn pq(&self) -> Option<BoundPq> {
        match self.pq {
            Maybe::Some(pq) => Some(pq),
            Maybe::None => None,
        }
    }

    /// Whether its first contact was fresh.
    #[cfg(test)]
    pub(crate) const fn is_fresh(&self) -> bool {
        self.fresh
    }

    /// When the handshake completed: its keys expire 180 s after this.
    pub(crate) fn completed_at(&self) -> Instant {
        Instant::from_millis(
            self.expires_at
                .as_millis()
                .saturating_sub(u64::try_from(PENDING_LIFETIME.as_millis()).unwrap_or(0)),
        )
    }

    /// The keys this handshake would give a session: the responder receives
    /// with the first `Split()` output and sends with the second.
    pub(crate) fn keys(&self) -> Option<([u8; 32], [u8; 32])> {
        Some((
            self.completed.transport.send.key()?,
            self.completed.transport.recv.key()?,
        ))
    }
}

/// The responder's side: answers first contacts addressed to this identity.
pub struct Responder<C: Config> {
    /// `None` until started: a responder without one answers nothing.
    identity: Option<Identity>,
    mac1_key: Mac1Key,
    contexts: C::Contexts<Context, Served>,
    pending: C::Pending<Index, Pending>,
    accepted: u64,
    load: Option<Bucket>,
    /// Under load, the first contacts with a valid `mac2` over all sources.
    load_cap: Option<Bucket>,
    cookie_secret: CookieSecret,
    recent: C::RecentEphemerals<[u8; 32], Instant>,
    rates: C::SourceRates<SourceKey, Bucket>,
    /// Each admitted peer's freshness; and, on a profile that keeps an
    /// index, the same peers by when they were last fresh, so that a full
    /// table forgets the oldest first. A bounded profile finds the oldest
    /// by a walk of its few entries, and keeps no such table.
    fresh: C::Peers<PeerId, Freshness>,
    fresh_order: C::Indices<u64, PeerId>,
    fresh_seq: u64,
    /// On a profile that keeps an index, where each pending handshake came
    /// from, counted as its rate is: the share of one source is counted
    /// over the upgrades a responder answers and those about to begin. A
    /// bounded profile, with its few pending handshakes, keeps none.
    pending_sources: C::Indices<Index, SourceKey>,
    #[cfg(test)]
    pub(crate) diffie_hellmans: usize,
}

impl<C: Config> Responder<C> {
    /// A responder for `identity`, serving `contexts` under [`Access::Policy`].
    /// With none, it answers no first contact until it serves one.
    ///
    /// # Errors
    ///
    /// As [`Self::serve`].
    pub fn new(identity: Identity, contexts: &[&[u8]]) -> Result<Self, ResponderError> {
        let mut responder = Self::EMPTY;
        responder.start(identity);
        for context in contexts {
            responder.serve(context, Access::Policy)?;
        }
        Ok(responder)
    }

    /// A responder with no identity, built at compile time: it answers
    /// nothing until [`Self::start`] gives it one.
    pub const EMPTY: Self = Self {
        identity: None,
        mac1_key: Mac1Key::EMPTY,
        contexts: <C::Contexts<Context, Served> as Table<Context, Served>>::EMPTY,
        pending: <C::Pending<Index, Pending> as Table<Index, Pending>>::EMPTY,
        accepted: 0,
        load: None,
        load_cap: None,
        cookie_secret: CookieSecret::EMPTY,
        recent: <C::RecentEphemerals<[u8; 32], Instant> as Table<[u8; 32], Instant>>::EMPTY,
        rates: <C::SourceRates<SourceKey, Bucket> as Table<SourceKey, Bucket>>::EMPTY,
        fresh: <C::Peers<PeerId, Freshness> as Table<PeerId, Freshness>>::EMPTY,
        fresh_order: <C::Indices<u64, PeerId> as Table<u64, PeerId>>::EMPTY,
        fresh_seq: 0,
        pending_sources: <C::Indices<Index, SourceKey> as Table<Index, SourceKey>>::EMPTY,
        #[cfg(test)]
        diffie_hellmans: 0,
    };

    /// Gives the responder its identity, in place.
    pub(crate) fn start(&mut self, identity: Identity) {
        self.mac1_key = Mac1Key::for_address(identity.address().as_bytes());
        self.identity = Some(identity);
    }

    /// Makes room in its tables for the sizes given, once, before it serves
    /// anything: for tables sized when the endpoint starts
    /// ([`crate::storage::BootTable`]); others ignore it.
    pub fn reserve(&mut self, sizes: &crate::storage::Sizes) {
        self.contexts.reserve(sizes.contexts);
        self.pending.reserve(sizes.pending);
        self.recent.reserve(sizes.recent_ephemerals);
        self.rates.reserve(sizes.source_rates);
        self.fresh.reserve(sizes.peers);
    }

    /// Serves `context`, reached under `access`. A first contact in a context
    /// not served meets silence.
    ///
    /// # Errors
    ///
    /// A [`ResponderError`] when the context is too long, is served already,
    /// or would be one more than the storage profile's contexts table holds.
    pub fn serve(&mut self, context: &[u8], access: Access) -> Result<(), ResponderError> {
        let context = Context::new(context).map_err(ResponderError::ContextTooLong)?;
        if self.contexts.get(&context).is_some() {
            return Err(ResponderError::AlreadyServed);
        }
        let served = Served { access };
        self.contexts
            .insert(context, served)
            .map(|_| ())
            .map_err(|full| ResponderError::TooManyContexts {
                capacity: full.capacity,
            })
    }

    /// Whether `context` is served.
    #[must_use]
    pub fn serves(&self, context: &Context) -> bool {
        self.contexts.get(context).is_some()
    }

    /// The access of `context`, if it is served.
    #[must_use]
    pub fn access(&self, context: &Context) -> Option<Access> {
        self.contexts.get(context).map(|served| served.access)
    }

    /// Changes the access of a context served. Pending handshakes and sessions
    /// are not judged again here: the endpoint does that.
    ///
    /// # Errors
    ///
    /// [`ResponderError::NotServed`] for a context not served.
    pub fn set_access(&mut self, context: &Context, access: Access) -> Result<(), ResponderError> {
        let served = self
            .contexts
            .get_mut(context)
            .ok_or(ResponderError::NotServed)?;
        served.access = access;
        Ok(())
    }

    /// Stops serving `context`, freeing its entry; returns whether it was
    /// served. Its pending handshakes are not discarded here: the endpoint
    /// does that.
    pub fn stop_serving(&mut self, context: &Context) -> bool {
        self.contexts.remove(context).is_some()
    }

    /// Puts the responder under load at `now`: its load bucket empty, as
    /// after its burst of first contacts, without their Diffie-Hellmans.
    #[cfg(test)]
    pub(crate) fn overload(&mut self, now: Instant) {
        self.load = Some(Bucket::full(0, now));
    }

    /// How many contexts are served, the relay's included.
    #[must_use]
    pub fn contexts_served(&self) -> usize {
        self.contexts.len()
    }

    /// Handles a packet received at `now` from `source`. When it says
    /// [`ResponderOutput::Send`], the answer is in `out`, which must hold at
    /// least [`MAX_RESPONDER_OUTPUT`](super::MAX_RESPONDER_OUTPUT) bytes.
    pub fn handle(
        &mut self,
        packet: &[u8],
        source: Source<'_>,
        now: Instant,
        admission: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> ResponderOutput {
        let standing = |_: &PeerId, _: &Context, _: bool, _: Claims<'_>| Standing::NoKeys;
        self.handle_with(packet, source, now, admission, standing, entropy, out)
    }

    /// [`Self::handle`], with `standing` saying where this side stands with
    /// the initiator, in the context, for a renewal (`true`) or an opening: a
    /// renewal of keys it does not hold is answered `02 00 00`, as opening a
    /// session, and a first contact this side's own crossing opening wins
    /// against meets silence (`PROTOCOL.md §3`). [`Self::handle`] stands
    /// with no keys.
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a first contact, and the endpoint's keys"
    )]
    pub fn handle_with(
        &mut self,
        packet: &[u8],
        source: Source<'_>,
        now: Instant,
        admission: &mut impl Admission,
        standing: impl FnMut(&PeerId, &Context, bool, Claims<'_>) -> Standing,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> ResponderOutput {
        // Without an identity, nothing is answered: not even a `mac1` under
        // the empty key.
        if self.identity.is_none() {
            return ResponderOutput::Silent;
        }
        match wire::classify(packet) {
            Classified::Version(Version::V2) => {
                self.first_contact(packet, source, now, admission, standing, entropy, out)
            }
            Classified::Version(_) => {
                match wire::answer_unknown_version(packet, &self.mac1_key, &[Version::V2], out) {
                    Some(len) => ResponderOutput::Send(len),
                    None => ResponderOutput::Silent,
                }
            }
            Classified::Drop | Classified::VersionNotSupported => ResponderOutput::Silent,
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a first contact, and the endpoint's keys"
    )]
    fn first_contact(
        &mut self,
        packet: &[u8],
        source: Source<'_>,
        now: Instant,
        admission: &mut impl Admission,
        mut standing: impl FnMut(&PeerId, &Context, bool, Claims<'_>) -> Standing,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> ResponderOutput {
        use ResponderOutput::Silent;

        let Ok(first) = messages::parse_first_contact(packet) else {
            return Silent;
        };
        if !self.mac1_key.verify(packet) {
            return Silent;
        }
        let Some(source) = source.key() else {
            return Silent;
        };
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(first.noise.get(..32).unwrap_or(&[0; 32]));
        if dos::seen_recently(&self.recent, &ephemeral_public, now) {
            return Silent;
        }
        let load = self
            .load
            .get_or_insert_with(|| Bucket::full(C::LOAD_BURST, now));
        if !load.take(C::LOAD_RATE_PER_SECOND, C::LOAD_BURST, now) {
            // Under load: only a sender that received a cookie for its source
            // gets a Diffie-Hellman, and then only within its source's rate.
            let cookie = dos::cookie(self.cookie_secret.at(now, entropy), &source);
            if !dos::verify_mac2(&cookie, packet) {
                return self.cookie_reply(packet, first.initiator_index, &cookie, entropy, out);
            }
            // Its source's rate, the source an IP prefix whatever its ports,
            // and the cap over all sources (`PROTOCOL.md §4`). The cap is only
            // looked at first, so that a first contact its source refuses
            // spends none of it.
            let cap = self
                .load_cap
                .get_or_insert_with(|| Bucket::full(C::LOAD_CAP_BURST, now));
            if !cap.ready(C::LOAD_CAP_PER_SECOND, C::LOAD_CAP_BURST, now) {
                return Silent;
            }
            if !dos::take_source_token(
                &mut self.rates,
                source.rate_key(),
                C::SOURCE_RATE_PER_SECOND,
                C::SOURCE_BURST,
                now,
            ) {
                return Silent;
            }
            if let Some(cap) = self.load_cap.as_mut() {
                cap.take(C::LOAD_CAP_PER_SECOND, C::LOAD_CAP_BURST, now);
            }
        }

        dos::remember(&mut self.recent, ephemeral_public, now);
        #[cfg(test)]
        {
            self.diffie_hellmans += 1;
        }
        let Some(identity) = self.identity.as_ref() else {
            return Silent;
        };
        let Ok((re, es)) = noise::initiation_es(identity.secret(), first.noise) else {
            return Silent;
        };
        // The initiator's static key and its freshness, decrypted: erased
        // however the call returns.
        let mut initiation = Zeroizing::new([0u8; INITIATION_NOISE_LEN]);
        let kind = packet.get(1).copied().unwrap_or_default();
        let Some((read, context, access)) =
            self.decrypt_under_a_context(kind, first.noise, &re, &es, &mut initiation)
        else {
            return Silent;
        };
        let Ok(peer) = PeerId::from_static(*read.remote_static()) else {
            return Silent;
        };
        if let Access::Bound { peer: bound, .. } = access
            && bound != peer
        {
            return Silent;
        }
        self.expire(now);
        // The other fresh openings pending, the newest of each key.
        let pending = &self.pending;
        let claims = |visit: &mut dyn FnMut(&PeerId, &Context)| {
            pending.for_each(|_, held| {
                if !held.fresh || !held.opens || (held.peer == peer && held.context == context) {
                    return;
                }
                let mut newer = false;
                pending.for_each(|_, other| {
                    newer |= other.peer == held.peer
                        && other.context == held.context
                        && other.accepted > held.accepted;
                });
                if !newer {
                    visit(&held.peer, &held.context);
                }
            });
        };
        let stands = standing(&peer, &context, first.renewal, &claims);
        if matches!(stands, Standing::Ignore) {
            return Silent;
        }

        let (mut decision, psk, accepted_pq) = match admission.admit(&peer, context.as_bytes()) {
            Decision::Accept { psk, pq } => (WireDecision::Accept, psk, Some(pq)),
            Decision::Refuse { code, psk } => (WireDecision::Refuse(code), psk, None),
        };
        // Admitted, with no room for its session: BUSY, under the same key a
        // refusal would be, and nothing kept.
        if let Standing::Busy(wait) = stands
            && decision == WireDecision::Accept
        {
            decision = WireDecision::Busy(wait);
        }
        // A context bound to the peer names how it is authenticated; any
        // other, the acceptance.
        let pq = match access {
            Access::Bound { pq, .. } => Some(pq),
            Access::Policy => accepted_pq,
        };
        let mut psk = Zeroizing::new(psk.unwrap_or(NO_PSK));

        // Freshness is judged once the peer is admitted (`PROTOCOL.md §3`):
        // a stale first contact is answered, so that no clock refuses
        // anyone, and has no effect before its confirmation.
        let fresh = decision != WireDecision::Accept || {
            let mut boot = [0u8; 8];
            let mut stamp = [0u8; 8];
            boot.copy_from_slice(initiation.get(80..88).unwrap_or(&[0; 8]));
            stamp.copy_from_slice(initiation.get(88..96).unwrap_or(&[0; 8]));
            self.judge(&peer, u64::from_le_bytes(boot), u64::from_le_bytes(stamp))
        };
        let mut responder_index = draw_index(self.identity.as_ref(), entropy);
        if decision == WireDecision::Accept {
            let bound = matches!(access, Access::Bound { .. });
            match self.make_room(&peer, &context, bound, fresh, entropy) {
                Room::Index(index) => responder_index = index,
                Room::Refuse => decision = WireDecision::Refuse(RefusalCode::CAPACITY_EXHAUSTED),
                // A stale first contact never takes a fresh one's place, nor
                // is refused: a refusal would end a dial whose newer attempts
                // are pending.
                Room::Drop => return Silent,
            }
        }
        // A renewal of keys this side does not hold opens a session, and the
        // initiator is told so (`PROTOCOL.md §3`).
        // A renewal of live keys is answered under the key chained to the
        // session, whatever the decision.
        match &stands {
            Standing::LiveKeys(resumption) if first.renewal => {
                *psk = resumption.psk(&psk);
            }
            _ if decision == WireDecision::Accept && first.renewal => {
                decision = WireDecision::AcceptAsNew;
            }
            _ => {}
        }
        let accepted = matches!(decision, WireDecision::Accept | WireDecision::AcceptAsNew);

        let mut ephemeral = [0u8; 32];
        entropy.fill(&mut ephemeral);
        let e = StaticSecret::from(ephemeral);
        ephemeral.zeroize();

        let plaintext: [u8; DECISION_LEN] = messages::encode_decision(decision);
        let mut noise_out = [0u8; RESPONSE_NOISE_LEN];
        let Ok((completed, RESPONSE_NOISE_LEN)) =
            noise::write_response(read, &e, &psk, &plaintext, &mut noise_out)
        else {
            return Silent;
        };
        let response = messages::write_response(responder_index, first.initiator_index, &noise_out);
        let Some(out) = out.get_mut(..RESPONSE_LEN) else {
            return Silent;
        };

        if accepted {
            self.accepted = self.accepted.wrapping_add(1);
            let pending = Pending {
                peer,
                initiator_index: first.initiator_index,
                responder_index,
                context,
                expires_at: now.saturating_add(PENDING_LIFETIME),
                accepted: self.accepted,
                completed,
                opens: !first.renewal || decision == WireDecision::AcceptAsNew,
                answered_as_new: first.renewal && decision == WireDecision::AcceptAsNew,
                fresh,
                pq: pq.into(),
            };
            // Room was made above; an acceptance is never sent without its state.
            if self.pending.insert(responder_index, pending).is_err() {
                return Silent;
            }
            if C::INDEXED {
                // Unbounded: an index always finds room.
                let _ = self
                    .pending_sources
                    .insert(responder_index, source.rate_key());
            }
        }
        out.copy_from_slice(&response);
        ResponderOutput::Send(RESPONSE_LEN)
    }

    /// Answers a first contact without a valid `mac2` under load: its cookie,
    /// encrypted to whoever knows this address and bound to that first
    /// contact's `mac1`. 66 bytes, against the first contact's 154.
    fn cookie_reply(
        &self,
        packet: &[u8],
        initiator_index: Index,
        cookie: &dos::Cookie,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> ResponderOutput {
        let Some(mac1) = wire::carried_mac1(packet) else {
            return ResponderOutput::Silent;
        };
        let Some(identity) = self.identity.as_ref() else {
            return ResponderOutput::Silent;
        };
        let mut nonce = [0u8; 24];
        entropy.fill(&mut nonce);
        let (Some(reply), Some(out)) = (
            dos::write_cookie_reply(
                identity.address().as_bytes(),
                initiator_index,
                &nonce,
                cookie,
                &mac1,
            ),
            out.get_mut(..dos::COOKIE_REPLY_LEN),
        ) else {
            return ResponderOutput::Silent;
        };
        out.copy_from_slice(&reply);
        ResponderOutput::Send(dos::COOKIE_REPLY_LEN)
    }

    /// Tries each served context with the one `es` result; the first that
    /// decrypts wins, and must decrypt to the freshness alone. Returns the
    /// context and its access, the freshness left in `buffer`.
    ///
    /// A wrong context fails at the initiator's static key, before `ss`: each
    /// costs a hash and an AEAD, never a Diffie-Hellman.
    fn decrypt_under_a_context(
        &self,
        kind: u8,
        message: &[u8; INITIATION_NOISE_LEN],
        re: &[u8; 32],
        es: &[u8; 32],
        buffer: &mut [u8; INITIATION_NOISE_LEN],
    ) -> Option<(noise::ResponderRead, Context, Access)> {
        let identity = self.identity.as_ref()?;
        let mut found = None;
        let mut done = false;
        self.contexts.for_each(|context, served| {
            if done {
                return;
            }
            let mut prologue = [0u8; PROLOGUE_MAX];
            let prologue = context.prologue(kind, &mut prologue);
            buffer.copy_from_slice(message);
            match noise::read_initiation(identity.secret(), prologue, re, es, buffer) {
                Ok((read, FRESHNESS_LEN)) => {
                    found = Some((read, *context, served.access));
                    done = true;
                }
                // Anything but the freshness: no context will do better.
                Ok(_) => done = true,
                Err(_) => {}
            }
        });
        found
    }

    /// Makes room for one more pending handshake from `peer` in `context` and
    /// returns a free responder index, or `None` when the responder is full.
    /// A context `bound` to one peer, the pinned relay's on a client, is never
    /// refused for room: it takes the place of the oldest pending handshake of
    /// another context (`PROTOCOL.md §6`).
    fn make_room(
        &mut self,
        peer: &PeerId,
        context: &Context,
        bound: bool,
        fresh: bool,
        entropy: &mut impl Entropy,
    ) -> Room {
        let full = self
            .pending
            .capacity()
            .is_some_and(|capacity| self.pending.len() >= capacity);
        // The oldest pending handshake that `take` allows, a stale one first.
        let oldest = |pending_table: &C::Pending<Index, Pending>,
                      take: &dyn Fn(&Pending) -> bool| {
            let mut oldest: Option<(bool, u64, Index)> = None;
            pending_table.for_each(|index, pending| {
                if take(pending)
                    && oldest.is_none_or(|(was_fresh, accepted, _)| {
                        (pending.fresh, pending.accepted) < (was_fresh, accepted)
                    })
                {
                    oldest = Some((pending.fresh, pending.accepted, *index));
                }
            });
            oldest
        };
        if bound && full {
            let other =
                |pending: &Pending| pending.context != *context && (fresh || !pending.fresh);
            if let Some((_, _, index)) = oldest(&self.pending, &other) {
                self.pending.remove(&index);
            }
        }
        let mut from_peer = 0;
        self.pending.for_each(|_, pending| {
            if pending.peer == *peer {
                from_peer += 1;
            }
        });
        let full = self
            .pending
            .capacity()
            .is_some_and(|capacity| self.pending.len() >= capacity);
        if from_peer >= PENDING_PER_PEER {
            let same = |pending: &Pending| pending.peer == *peer && (fresh || !pending.fresh);
            match oldest(&self.pending, &same) {
                Some((_, _, index)) => {
                    self.pending.remove(&index);
                }
                None => return Room::Drop,
            }
        } else if full {
            // A fresh first contact takes the place of the oldest stale one;
            // a stale one takes none.
            let stale = |pending: &Pending| !pending.fresh;
            match oldest(&self.pending, &stale) {
                Some((_, _, index)) if fresh => {
                    self.pending.remove(&index);
                }
                _ if fresh => return Room::Refuse,
                _ => return Room::Drop,
            }
        }
        match (0..INDEX_DRAWS)
            .map(|_| draw_index(self.identity.as_ref(), entropy))
            .find(|index| self.pending.get(index).is_none())
        {
            Some(index) => Room::Index(index),
            None => Room::Refuse,
        }
    }

    /// Whether a first contact of `peer` carrying `boot` and `stamp` is
    /// fresh, remembering it when it is (`PROTOCOL.md §3`). A peer not
    /// remembered is fresh, and takes the place of the peer least recently
    /// fresh when the table is full.
    fn judge(&mut self, peer: &PeerId, boot: u64, stamp: u64) -> bool {
        self.fresh_seq += 1;
        let seq = self.fresh_seq;
        if let Some(record) = self.fresh.get_mut(peer) {
            if !record.judge(boot, stamp) {
                return false;
            }
            let previous = core::mem::replace(&mut record.seen, seq);
            if C::INDEXED {
                self.fresh_order.remove(&previous);
                let _ = self.fresh_order.insert(seq, *peer);
            }
            return true;
        }
        let full = self
            .fresh
            .capacity()
            .is_some_and(|capacity| self.fresh.len() >= capacity);
        if full {
            let forgotten = if C::INDEXED {
                let oldest = self.fresh_order.first().map(|(&at, &peer)| (at, peer));
                if let Some((at, _)) = oldest {
                    self.fresh_order.remove(&at);
                }
                oldest.map(|(_, peer)| peer)
            } else {
                let mut oldest: Option<(u64, PeerId)> = None;
                self.fresh.for_each(|peer, record| {
                    if oldest.is_none_or(|(seen, _)| record.seen < seen) {
                        oldest = Some((record.seen, *peer));
                    }
                });
                oldest.map(|(_, peer)| peer)
            };
            if let Some(forgotten) = forgotten {
                self.fresh.remove(&forgotten);
            }
        }
        let mut record = <Freshness as crate::storage::Empty>::EMPTY;
        record.judge(boot, stamp);
        record.seen = seq;
        if self.fresh.insert(*peer, record).is_ok() && C::INDEXED {
            let _ = self.fresh_order.insert(seq, *peer);
        }
        true
    }

    /// Discards every pending handshake whose expiry has passed. Sends nothing.
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, pending| pending.expires_at > now);
        let pending = &self.pending;
        self.pending_sources
            .retain(|index, _| pending.get(index).is_some());
    }

    /// How many handshakes are pending from `source`, counted as its rate
    /// is; none on a bounded profile, which does not keep where they came
    /// from.
    pub(crate) fn pending_from(&self, source: &SourceKey) -> usize {
        let source = source.rate_key();
        let mut count = 0;
        self.pending_sources.for_each(|index, from| {
            if *from == source && self.pending.get(index).is_some() {
                count += 1;
            }
        });
        count
    }

    /// The next instant at which a pending handshake expires, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        self.pending.for_each(|_, pending| {
            if next.is_none_or(|n| pending.expires_at < n) {
                next = Some(pending.expires_at);
            }
        });
        next
    }

    /// The pending handshake under a responder index.
    #[must_use]
    pub fn pending(&self, responder_index: Index) -> Option<&Pending> {
        self.pending.get(&responder_index)
    }

    /// How many handshakes are pending.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// How many handshakes are pending for `peer`.
    #[must_use]
    pub fn pending_for(&self, peer: &PeerId) -> usize {
        let mut count = 0;
        self.pending.for_each(|_, pending| {
            if pending.peer == *peer {
                count += 1;
            }
        });
        count
    }

    /// Whether a renewal from `peer` in `context` is pending: a handshake
    /// that, once confirmed, keeps the session it renews.
    pub(crate) fn renewal_pending(&self, peer: &PeerId, context: &Context) -> bool {
        let mut found = false;
        self.pending.for_each(|_, pending| {
            found |= pending.peer == *peer
                && pending.context == *context
                && (!pending.opens || pending.answered_as_new);
        });
        found
    }

    /// Whether a handshake from `peer` in `context` is pending.
    #[must_use]
    pub fn pending_in(&self, peer: &PeerId, context: &Context) -> bool {
        let mut found = false;
        self.pending.for_each(|_, pending| {
            found |= pending.peer == *peer && pending.context == *context;
        });
        found
    }

    #[cfg(test)]
    pub(crate) fn pending_mut(&mut self, responder_index: Index) -> Option<&mut Pending> {
        self.pending.get_mut(&responder_index)
    }

    /// Takes a pending handshake out, to promote it: its first transport packet
    /// opened.
    pub(crate) fn take_pending(&mut self, responder_index: Index) -> Option<Pending> {
        self.pending.remove(&responder_index)
    }

    /// Discards every pending handshake from `peer`: revocation reaches them.
    pub(crate) fn discard_peer(&mut self, peer: &PeerId) {
        self.pending.retain(|_, pending| pending.peer != *peer);
    }

    /// Keeps only the pending handshakes for which `keep` returns `true`.
    pub(crate) fn retain_pending(&mut self, mut keep: impl FnMut(&Pending) -> bool) {
        self.pending.retain(|_, pending| keep(pending));
    }

    /// This responder's identity, which a dial from the same endpoint uses;
    /// `None` until started.
    pub(crate) const fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }
}

/// Where a new pending handshake goes.
enum Room {
    /// Under this index.
    Index(Index),
    /// Nowhere: refused for capacity, as a fresh first contact is when every
    /// pending handshake is fresh.
    Refuse,
    /// Nowhere, and silently: a stale first contact that would have to take
    /// a fresh one's place.
    Drop,
}

/// A new index issued by `identity`, or 0 without one, which answers nothing.
fn draw_index(identity: Option<&Identity>, entropy: &mut impl Entropy) -> Index {
    identity.map_or(0, |identity| identity.issue_index(entropy))
}
