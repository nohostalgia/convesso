//! An endpoint: one sans-IO object that answers first contacts, dials peers,
//! and carries datagrams over sessions (`PROTOCOL.md §5`).
//!
//! ```text
//! packets, time, entropy, policy  -->  Endpoint  -->  packets to send, events, deadlines
//! ```
//!
//! One call returns one [`Output`] (or [`Poll`]). The caller drains with
//! [`Endpoint::poll`] until it says [`Poll::Wait`] or [`Poll::Idle`]; that is
//! how several packets leave (a queue flushing after a handshake) without a
//! buffer per packet. [`Poll::Idle`] means no deadline at all: what an endpoint
//! whose sessions are all dormant returns, and why an idle device sends
//! nothing.

use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use crate::dos::{Source, SourceKey};
use crate::handshake::messages::{TYPE_RESPONSE, is_first_contact_type};
use crate::handshake::{
    Access, Admission, ChannelBinding, Claims, Context, ContextTooLong, Decision, Dial, DialError,
    DialEvent, DialPoll, Entropy, Established, INDEX_LEN, Index, Responder, ResponderError,
    ResponderOutput, Standing,
};
use crate::identity::{Address, Identity, PeerId};
use crate::paths::PathKind;
use crate::relay::{self, Link};
use crate::session::{KeyPair, QueueFull, Session};
use crate::storage::{Config, Maybe, Table};
use crate::time::Instant;
use crate::transport::{self, OVERHEAD, ReplayWindow, TYPE_TRANSPORT, inner};
use crate::upgrade::{
    COINS_LEN, Finished, KemHandle, KemRequest, KemResult, Next, Received, SEED_LEN, Start,
    Upgrade, UpgradeError,
};
use crate::wire::{self, Classified, Version, VersionNotSupported};

mod direct;
mod index;
mod queues;
mod relayed;
mod upgrades;

pub use direct::ExcludeError;
use index::{Look, Sessions};
use queues::Queues;
pub use relayed::{
    ASK_ADDRESS_AT, BACKOFF_CAP, BACKOFF_FIRST, BRING_FORWARD_EVERY, HintError, HintTooLong,
    KeepAliveTooShort, LINK_ANSWER_WITHIN, LINK_BACKOFF_CAP, LINK_PROBE_AFTER, LINK_PROBE_WITHIN,
    LinkFailure, MAX_HINTS, MIN_KEEPALIVE, RELAY_AFTER_HINTS, RelayError, RelayPath,
    UDP_PROBE_EVERY, UDP_PROVEN_FOR,
};
use relayed::{Answer, RelayClient};
use upgrades::{Due, Upgrades};

type Key = (PeerId, Context);
type SessionOf<C> = Session<<C as Config>::ReplayWindow>;
type UpgradeOf<C> = Maybe<Upgrade<<C as Config>::ReplayWindow>>;

/// What an index names: a dial's attempt, or a session's key pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// An attempt of the dial to this peer, in this context.
    Dial(PeerId, Context),
    /// A key pair of the session with this peer, in this context.
    Session(PeerId, Context),
}

impl crate::storage::Empty for Owner {
    /// What a free slot of the indices holds, never read.
    const EMPTY: Self = Self::Dial(crate::identity::Address::UNSET.peer_id(), Context::EMPTY);
}

/// The library's close code for a session closed to make room for another
/// (`PROTOCOL.md §5`), sent as `02 00`.
pub const CLOSE_TO_MAKE_ROOM: u16 = 0x0002;

/// The library's close code for an upgrade that failed (`PROTOCOL.md §3`),
/// sent under the classical keys as `03 00`.
pub const CLOSE_UPGRADE_FAILED: u16 = 0x0003;

/// The close code of a session opened under
/// [`BoundPq::VerifyUpperLayer`](crate::pq::BoundPq::VerifyUpperLayer) that
/// the application did not vouch for within [`VOUCH_WITHIN`]
/// (`PROTOCOL.md §5`).
pub const CLOSE_NOT_VOUCHED: u16 = 0x0004;

/// A close with its inner type and code: what an eviction sends.
const FAREWELL_LEN: usize = OVERHEAD + 2;

/// A session closed to make room: its close, sealed when it was evicted, and
/// the event the application is owed once the close left.
pub(crate) struct Farewell {
    peer: PeerId,
    context: Context,
    close: [u8; FAREWELL_LEN],
    /// The close's length; 0 when the session had no keys to seal it with.
    len: u8,
    /// The path the session last took to the peer, where the close goes.
    last_source: Maybe<SourceKey>,
    sent: bool,
    /// The close's code, which the application is told.
    code: u16,
}

impl crate::storage::Empty for Farewell {
    const EMPTY: Self = Self {
        peer: crate::identity::Address::UNSET.peer_id(),
        context: Context::EMPTY,
        close: [0; FAREWELL_LEN],
        len: 0,
        last_source: Maybe::None,
        sent: false,
        code: 0,
    };
}

/// Which of the pairs that may hold an index opened a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Under {
    /// The session's current pair.
    Current,
    /// The session's previous pair.
    Previous,
    /// An upgrade's session keys, before their first packet.
    Derived,
    /// An upgrade's classical keys.
    Classical,
}

/// Where a new session would go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// The session exists.
    Held,
    /// A slot is free for it.
    Free,
    /// This session, the first of those that may go, is to be closed to make
    /// room.
    Evict(Key),
    /// No room: every other session is busy, vouched for and within its
    /// minimum stay, or the last slot is the relay's. When to try again, if
    /// a slot may free: soon for a busy session, a claim or a close waiting
    /// for room, else when the first minimum stay ends.
    Full(Option<Instant>),
}

/// Where `key`'s upgrade sends at `now`: the session's route, but the
/// responder answers where the upgrade comes from, as it answered the first
/// contact. `relayed`: the endpoint has a relay.
fn upgrade_hop<C: Config>(
    relayed: bool,
    sessions: &Sessions<C>,
    key: Key,
    responder: bool,
    now: Instant,
) -> Hop {
    let last_source = sessions.get(&key).and_then(|session| {
        session
            .upgrade_source
            .filter(|_| responder)
            .or_else(|| direct::route_source(key.0, session, now, relayed))
    });
    Hop::Peer {
        peer: key.0,
        last_source,
        attempt: None,
    }
}

/// Whether a packet of `key`'s upgrade to `to` would wait for the relay's
/// TCP link, which the driver says is busy (`link_ready` false): the session
/// is the relay's, or reaches the peer through it, and UDP to the relay is
/// not proven.
fn waits_for_link(
    relay: Option<&RelayClient>,
    link_ready: bool,
    key: Key,
    to: &Hop,
    now: Instant,
) -> bool {
    if link_ready {
        return false;
    }
    let Some(relay) = relay else {
        return false;
    };
    let direct = matches!(to, Hop::Peer { last_source: Some(source), .. }
        if source.as_direct().is_some());
    relay.link_open() && !relay.udp_proven(now) && (relay.is(&key) || !direct)
}

/// The room for `key`'s session, on a table that the pinned relay's session
/// `relay` may still need (`PROTOCOL.md §6`). A bounded table keeps its last
/// slot for the relay session while that is not held, and makes room by
/// closing the least recently active session not vouched for, whatever its
/// age, then the least recently active vouched one past its minimum stay:
/// never the relay's, one the application holds, nor one dialling,
/// upgrading, queueing or closing (`PROTOCOL.md §5`). `claims` counts the
/// fresh openings pending for peers with no session, each owed a slot. A peer whose close is lost learns of it from its next
/// packet, the unknown-index signal. `farewell_free`: an eviction's close can
/// be held until a poll sends it.
#[allow(
    clippy::too_many_arguments,
    reason = "the tables the room depends on, borrowed apart so that a closure can hold them"
)]
fn room<C: Config>(
    sessions: &Sessions<C>,
    dials: &C::Dials<Key, Dial>,
    upgrades: &Upgrades<C>,
    queues: &Queues<C>,
    relay: Option<Key>,
    farewell_free: bool,
    key: &Key,
    now: Instant,
    claims: impl FnOnce() -> usize,
) -> Room {
    if sessions.get(key).is_some() {
        return Room::Held;
    }
    let Some(capacity) = sessions.capacity() else {
        return Room::Free;
    };
    let reserved = relay.is_some_and(|relay| relay != *key && sessions.get(&relay).is_none());
    let usable = capacity.saturating_sub(usize::from(reserved));
    let held = sessions.len();
    let claimed = claims();
    if held + claimed < usable {
        return Room::Free;
    }
    // One eviction each must be enough, and its close must have room,
    // which the next poll makes.
    if held.saturating_sub(1) >= usable {
        return Room::Full(None);
    }
    if !farewell_free {
        return Room::Full(Some(now.saturating_add(crate::handshake::BUSY_FLOOR)));
    }
    // The evictions owed: this one, and one for each claim beyond the free
    // slots, each made at its confirmation.
    let needed = (held + claimed + 1).saturating_sub(usable);
    let mut candidates = 0;
    // The least recently active session not vouched for goes first; then
    // the least recently active vouched one past its minimum stay, counted
    // once from its vouch. A vouched session within its stay stays.
    let mut unvouched: Option<(Instant, Key)> = None;
    let mut stayed: Option<(Instant, Key)> = None;
    // A claim is a session within a round trip, which may be a candidate.
    let soon = now.saturating_add(crate::handshake::BUSY_FLOOR);
    let mut first_end: Option<Instant> = (claimed > 0).then_some(soon);
    sessions.for_each(|held, session| {
        if Some(*held) == relay || session.held {
            return;
        }
        // Spared while it opens, sends what waits for it, or closes: its
        // slot may be a candidate within a round trip or two.
        let busy = dials.get(held).is_some()
            || upgrades.get(held).is_some()
            || !queues.is_empty(held)
            || session.closing.is_some();
        if busy {
            if first_end.is_none_or(|first| soon < first) {
                first_end = Some(soon);
            }
            return;
        }
        let active = session.last_active().unwrap_or(Instant::from_millis(0));
        let mut pick = |victim: &mut Option<(Instant, Key)>| {
            candidates += 1;
            if victim.is_none_or(|(at, _)| active < at) {
                *victim = Some((active, *held));
            }
        };
        match session.vouched_at {
            None => pick(&mut unvouched),
            Some(at) => {
                let ends = at.saturating_add(MIN_STAY);
                if now >= ends {
                    pick(&mut stayed);
                } else if first_end.is_none_or(|first| ends < first) {
                    first_end = Some(ends);
                }
            }
        }
    });
    match unvouched.or(stayed) {
        Some((_, victim)) if candidates >= needed => Room::Evict(victim),
        _ => Room::Full(first_end),
    }
}

/// How long a vouched session keeps its slot against a newcomer, counted
/// once from its vouch (`PROTOCOL.md §5`).
pub const MIN_STAY: Duration = Duration::from_secs(5);

/// How long a session opened under
/// [`BoundPq::VerifyUpperLayer`](crate::pq::BoundPq::VerifyUpperLayer) waits
/// for the application's vouch once confirmed, before it is closed
/// (`PROTOCOL.md §5`).
pub const VOUCH_WITHIN: Duration = Duration::from_secs(5);

/// The wait a BUSY names, in milliseconds: until the first minimum stay
/// ends, or the shortest the initiator honours when a session that opens or
/// closes, or an opening still pending, may free a slot, or the longest when
/// none does.
fn busy_wait(full: Option<Instant>, now: Instant) -> u16 {
    let ceiling = u16::try_from(crate::handshake::BUSY_CEILING.as_millis()).unwrap_or(u16::MAX);
    full.map_or(ceiling, |at| {
        u16::try_from(at.as_millis().saturating_sub(now.as_millis())).unwrap_or(u16::MAX)
    })
}

/// The KEM operations a responder runs at most for an opening's upgrade: two
/// encapsulations and a decapsulation (`PROTOCOL.md §4`).
const ANSWER_OPERATIONS: u64 = 3;

/// The upgrades in flight one source may have this endpoint answer: an
/// eighth of those the bucket over all peers covers at once, and at least
/// two (`PROTOCOL.md §4`).
fn answers_per_source<C: Config>() -> usize {
    let covered = u64::from(C::KEM_BURST) / ANSWER_OPERATIONS;
    usize::try_from(covered / 8).unwrap_or(usize::MAX).max(2)
}

/// BUSY for a new opening, with the wait it names, when the upgrades this
/// endpoint answers would outrun its KEM budget (`PROTOCOL.md §4`): the
/// bucket over all peers must hold the operations of every upgrade answered
/// or about to begin, and of this one; and one source may have no more than
/// its share of them. An upgrade admitted then finds its tokens: an object
/// dropped for want of one costs the peer a rebuild, and under a wave, the
/// upgrade. `pending`: the handshakes pending, over all and from `source`.
fn upgrade_busy<C: Config>(
    upgrades: &Upgrades<C>,
    kem_rates: &crate::dos::KemRates<C::KemRates<PeerId, crate::dos::Bucket>>,
    pending: (usize, usize),
    source: Option<&SourceKey>,
    sessions: &Sessions<C>,
    now: Instant,
) -> Option<u16> {
    let soon = now.saturating_add(crate::handshake::BUSY_FLOOR);
    let (pending, pending_from) = pending;
    if let Some(source) = source {
        let answered = upgrades.answering_from(source, |key| {
            sessions.get(key).and_then(|session| session.upgrade_source)
        });
        if answered.saturating_add(pending_from) >= answers_per_source::<C>() {
            return Some(busy_wait(Some(soon), now));
        }
    }
    let in_flight = u64::try_from(upgrades.answering().saturating_add(pending)).unwrap_or(u64::MAX);
    let needed = ANSWER_OPERATIONS.saturating_mul(in_flight.saturating_add(1));
    match kem_rates.all_hold_at::<C>(needed, now) {
        Some(at) if at <= now => None,
        Some(at) => Some(busy_wait(Some(at), now)),
        None => Some(busy_wait(Some(soon), now)),
    }
}

/// Which stream frame a packet carries (`PROTOCOL.md §8`). The core
/// carries both kinds without reading them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// Stream data, inner type `0x06`.
    Data,
    /// A stream acknowledgement, inner type `0x07`.
    Ack,
}

impl FrameKind {
    /// The inner type that carries this kind.
    #[must_use]
    pub const fn inner_type(self) -> u8 {
        match self {
            Self::Data => inner::STREAM_DATA,
            Self::Ack => inner::STREAM_ACK,
        }
    }
}

/// Whom a datagram is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// A peer by its address: a dormant session can be reopened.
    Address(&'a Address),
    /// A peer by its identity: only while the session has keys, because a
    /// `PeerId` does not determine the address bytes `mac1` is keyed by.
    Peer(PeerId),
    /// A peer by its address, at a direct source the caller knows it at, in
    /// the encoding the driver gives sources in: a session without keys is
    /// reopened there. A live session keeps its own path. What a relay uses
    /// to reach a client it knows the path of (`PROTOCOL.md §6`).
    AddressAt(&'a Address, &'a [u8]),
}

/// Where a packet goes. The core always names the path; a driver never
/// chooses one (`PROTOCOL.md §6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// Back to where the packet being handled came from.
    Source,
    /// To this direct address, in the driver's encoding
    /// ([`SourceKey::as_direct`]).
    Direct(SourceKey),
    /// To the pinned relay, on this path: a packet of the relay session, which
    /// may carry a packet for a peer.
    Relay(RelayPath),
    /// The TCP link's keep-alive: the driver writes the empty frame. `len` is 0.
    RelayKeepAlive,
}

/// Something the application should know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// A session with this peer in this context has keys, where it had none
    /// (`PROTOCOL.md §5`): its first handshake, or one after [`Event::Idle`].
    Connected {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
    },
    /// The session with this peer in this context has no keys left: they
    /// expired. It sends nothing more; the next datagram to the peer opens a
    /// session again, with [`Event::Connected`]. Never raised for a session
    /// that was closed, nor for one whose opening failed.
    Idle {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
    },
    /// A datagram, decrypted in place in the packet's buffer.
    Datagram {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// The data.
        data: &'a [u8],
        /// Whether this datagram also confirmed a first session with the peer:
        /// the application learns of the connection with its first data.
        connected: bool,
        /// Whether it arrived through the relay rather than directly.
        relayed: bool,
    },
    /// A stream frame, for the stream layer (`PROTOCOL.md §8`),
    /// decrypted in place and not read by the core. Never a datagram.
    Frame {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// Which frame.
        kind: FrameKind,
        /// The frame's bytes.
        data: &'a [u8],
        /// Whether this frame also confirmed a first session with the peer.
        connected: bool,
        /// Whether it arrived through the relay rather than directly.
        relayed: bool,
    },
    /// The session ended.
    Closed {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// The code, in the refusal code space.
        code: u16,
        /// Whether the peer closed it (otherwise, this side did).
        by_peer: bool,
    },
    /// The relay could not reach `peer`. Information only: no session or dial
    /// with the peer ends because of it.
    PeerNotAtRelay {
        /// The peer.
        peer: PeerId,
    },
    /// The address the pinned relay sees this endpoint at, on one link.
    ObservedAddress {
        /// The link.
        link: Link,
        /// The address and port.
        address: SocketAddr,
    },
    /// A session's path changed (`PROTOCOL.md §7`): a direct path was
    /// found, or lost and the relay carries the session again. Raised only for
    /// sessions that exchanged candidates.
    PathChanged {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// The new path, and with a direct one its family.
        path: PathKind,
    },
    /// The session with the pinned relay could not be opened, or ended, or
    /// the link to it failed; what the relay session had queued is
    /// discarded.
    RelayUnavailable {
        /// Why.
        error: RelayError,
    },
    /// The endpoint is registered with its pinned relay on a link: peers can
    /// reach it through the relay. Raised again after each new registration.
    RelayAvailable,
    /// A dial to reopen a session failed; the datagrams queued are discarded.
    /// Raised at either end, with
    /// [`UpgradeError::KeyMismatch`],
    /// when a renewal answered `02 00 00` came with another static key than
    /// the one the session authenticated: the session is closed, its keys and
    /// its queue gone (`PROTOCOL.md §3`).
    ReopenFailed {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// Why.
        error: DialError,
    },
}

/// The session a transport packet just authenticated, as
/// [`Endpoint::last_authenticated`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authenticated {
    /// The peer.
    pub peer: PeerId,
    /// The context.
    pub context: Context,
    /// Whether its counter was above every one accepted before under its keys:
    /// a packet no one can have recorded, so its source can be trusted to be
    /// the peer's current one.
    pub newest: bool,
}

/// What last happened to a session that a caller asks about after a packet
/// or a poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Last {
    /// A transport packet opened, its counter the newest or not.
    Opened(bool),
    /// Its upgrade, as responder, refused the peer's static key.
    KeyRefused,
}

/// Where a packet goes, inside the endpoint, before the core chooses its
/// path: to a peer, with what the choice depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    /// Back to the source of the packet being handled.
    Source,
    /// To a peer. `attempt`: the number of the dial's first contact this is.
    Peer {
        peer: PeerId,
        last_source: Option<SourceKey>,
        attempt: Option<usize>,
    },
    /// Already routed to the relay.
    Relay(RelayPath),
    /// To this direct address, whatever the session's path: a probe.
    Direct(SourceKey),
}

/// What a call produced. `D` is where a packet goes: [`To`] for every
/// output an application or driver sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output<'a, D = To> {
    /// Send the first `len` bytes of the output buffer.
    Transmit {
        /// Where.
        to: D,
        /// How many bytes.
        len: usize,
    },
    /// Tell the application.
    Event(Event<'a>),
    /// Nothing now.
    Nothing,
}

/// What [`Endpoint::poll`] produced. `D` is as for [`Output`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll<D = To> {
    /// Send the first `len` bytes of the output buffer.
    Transmit {
        /// Where.
        to: D,
        /// How many bytes.
        len: usize,
    },
    /// Tell the application.
    Event(Event<'static>),
    /// Open the TCP link to the pinned relay, write the preamble, and report
    /// [`Endpoint::relay_link_opened`] or [`Endpoint::relay_link_closed`].
    OpenRelayLink,
    /// Close the TCP link to the pinned relay. Nothing is reported back.
    CloseRelayLink,
    /// Run this KEM operation, between the endpoint's calls, and answer with
    /// [`Endpoint::kem_done`] (`PROTOCOL.md §3`).
    Kem(KemRequest),
    /// Nothing until this instant, or a packet.
    Wait(Instant),
    /// Nothing until a packet or a send: no deadline at all.
    Idle,
}

/// Why a datagram was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Its packet would exceed the path's size.
    TooLarge {
        /// The packet's size.
        packet: usize,
        /// The path's size.
        path: usize,
    },
    /// The session's queue cannot take it.
    QueueFull(QueueFull),
    /// The session has no keys and the peer's address is unknown.
    AddressUnknown,
    /// The source given with [`Target::AddressAt`] is longer than any source
    /// the core keeps.
    SourceTooLong {
        /// Its length.
        len: usize,
    },
    /// The context is too long.
    ContextTooLong(ContextTooLong),
    /// The endpoint's tables are full.
    Capacity,
    /// The endpoint has no identity yet: it was built empty, and not started
    /// ([`Endpoint::start`]).
    NotStarted,
    /// No relay is pinned.
    NoRelay,
    /// The relay context is the endpoint's own.
    ReservedContext,
    /// No path to the peer is known: no session heard from it, no hint for
    /// it, and no relay pinned.
    NoPath,
    /// A stream frame's session has no current key pair. Frames are never
    /// queued: the stream layer reopens the session with a dial.
    NoKeys,
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge { packet, path } => {
                write!(f, "a {packet}-byte packet does not fit a {path}-byte path")
            }
            Self::QueueFull(full) => write!(f, "the session's {}-byte queue is full", full.limit),
            Self::AddressUnknown => {
                f.write_str("the session has no keys and the peer's address is unknown")
            }
            Self::SourceTooLong { len } => write!(f, "a {len}-byte source is too long"),
            Self::ContextTooLong(error) => error.fmt(f),
            Self::Capacity => f.write_str("the endpoint's tables are full"),
            Self::NotStarted => f.write_str("the endpoint is not started"),
            Self::NoRelay => f.write_str("no relay is pinned"),
            Self::ReservedContext => f.write_str("the relay context is reserved"),
            Self::NoPath => f.write_str("no path to the peer is known"),
            Self::NoKeys => f.write_str("the session has no keys for a stream frame"),
        }
    }
}

impl core::error::Error for SendError {}

/// What an application chooses for a context, on both sides of its sessions
/// (`PROTOCOL.md §3`, §5). The default is every choice off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Settings {
    /// Whether each session opening in the context sends the passive
    /// keepalive, until a session overrides it
    /// ([`Endpoint::set_passive_keepalive`]).
    pub passive_keepalive: bool,
}

impl crate::storage::Empty for Settings {
    const EMPTY: Self = Self {
        passive_keepalive: false,
    };
}

/// The endpoint holds no session with that peer in that context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSession;

impl core::fmt::Display for NoSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no session with that peer in that context")
    }
}

impl core::error::Error for NoSession {}

/// An endpoint for one identity.
pub struct Endpoint<C: Config> {
    responder: Responder<C>,
    dials: C::Dials<Key, Dial>,
    /// The sessions, with the index of what is due among them.
    sessions: Sessions<C>,
    /// The queues lent to the sessions reopening with datagrams waiting.
    queues: Queues<C>,
    /// The owners of indices, when the profile keeps them (`Config::INDEXED`).
    indices: C::Indices<Index, Owner>,
    /// The session whose current key pair the peer receives under each
    /// index, when the profile keeps indices: what finds the session an
    /// unknown-index signal names (`PROTOCOL.md §5`).
    remotes: C::Indices<Index, Owner>,
    /// The unknown-index signals this endpoint may still send: full when
    /// first needed.
    signals: Maybe<crate::dos::Bucket>,
    /// The sessions closed to make room, whose closes and events the next
    /// polls owe, in the order of the evictions.
    farewells: C::Farewells<u64, Farewell>,
    /// The order of the next eviction among `farewells`.
    farewell_seq: u64,
    /// First contacts owed to the hints after the first, one per dial attempt,
    /// by the order they were made in.
    fans: C::Dials<u32, relayed::Fan>,
    fan_seq: u32,
    /// Direct address hints for peers, given by the application: a peer's
    /// hints in the order given.
    hints: C::Hints<(PeerId, u8), relayed::Hint>,
    /// The pinned relay, if any.
    relay: Maybe<RelayClient>,
    /// The driver is to be asked to close the link of a relay removed.
    link_close_owed: bool,
    /// The session whose transport packet opened last, if the last packet was
    /// one, and whether its counter was the newest; or the session whose
    /// upgrade, as responder, last refused the peer's static key.
    last_opened: Maybe<(Key, Last)>,
    /// This endpoint's candidates (`PROTOCOL.md §7`).
    own: direct::Own,
    /// The prefixes no direct path may use, by masked address and length.
    excluded: C::Excluded<(IpAddr, u8), ()>,
    /// The settings of the contexts that have any, served or dialled in.
    settings: C::Contexts<Context, Settings>,
    /// The post-quantum upgrades in flight, by session (`PROTOCOL.md §3`).
    upgrades: Upgrades<C>,
    /// The rate of the KEM operations the upgrades run (`PROTOCOL.md §4`).
    kem_rates: crate::dos::KemRates<C::KemRates<PeerId, crate::dos::Bucket>>,
    /// The `pq_key_hash` of this node's static KEM key, which its driver
    /// keeps.
    pq_key: Maybe<[u8; 32]>,
    /// Whether the relay's TCP link takes no frame now, as the driver says:
    /// false until it does, so that the empty state is all zero bytes.
    link_busy: bool,
    /// Whether each poll checks the index against a walk of every session.
    #[cfg(any(test, feature = "testing"))]
    check_index: bool,
}

impl<C: Config> Endpoint<C> {
    /// An endpoint for `identity`, serving `contexts` under
    /// [`Access::Policy`]. With none, it answers no first contact until it
    /// serves one, and it can dial in any context.
    ///
    /// # Errors
    ///
    /// As [`Self::serve`].
    pub fn new(identity: Identity, contexts: &[&[u8]]) -> Result<Self, ResponderError> {
        let mut endpoint = Self::EMPTY;
        endpoint.start(identity, contexts)?;
        Ok(endpoint)
    }

    /// An endpoint with no identity, built at compile time, to be placed in a
    /// `static` and started there ([`Self::start`]): its tables never cross
    /// the stack. Until it is started, it answers no packet, its poll has
    /// nothing to do, and every send is refused with
    /// [`SendError::NotStarted`].
    #[cfg_attr(
        any(test, feature = "testing"),
        allow(
            clippy::declare_interior_mutable_const,
            reason = "the tests' count of upgrades looked at: each endpoint built has its own"
        )
    )]
    pub const EMPTY: Self = Self {
        responder: Responder::EMPTY,
        dials: <C::Dials<Key, Dial> as Table<Key, Dial>>::EMPTY,
        sessions: Sessions::EMPTY,
        queues: Queues::EMPTY,
        indices: <C::Indices<Index, Owner> as Table<Index, Owner>>::EMPTY,
        remotes: <C::Indices<Index, Owner> as Table<Index, Owner>>::EMPTY,
        signals: Maybe::None,
        farewells: <C::Farewells<u64, Farewell> as Table<u64, Farewell>>::EMPTY,
        farewell_seq: 0,
        fans: <C::Dials<u32, relayed::Fan> as Table<u32, relayed::Fan>>::EMPTY,
        fan_seq: 0,
        hints: <C::Hints<(PeerId, u8), relayed::Hint> as Table<(PeerId, u8), relayed::Hint>>::EMPTY,
        relay: Maybe::None,
        link_close_owed: false,
        last_opened: Maybe::None,
        own: direct::Own::new(),
        excluded: <C::Excluded<(IpAddr, u8), ()> as Table<(IpAddr, u8), ()>>::EMPTY,
        settings: <C::Contexts<Context, Settings> as Table<Context, Settings>>::EMPTY,
        upgrades: Upgrades::EMPTY,
        kem_rates: crate::dos::KemRates::EMPTY,
        pq_key: Maybe::None,
        link_busy: false,
        #[cfg(any(test, feature = "testing"))]
        check_index: true,
    };

    /// Sizes the tables of an endpoint built empty ([`Self::EMPTY`]) and not
    /// yet started, for a profile whose sizes are given when it starts
    /// ([`crate::storage::Boot`]): each table is allocated once, here, and
    /// never grown or freed. A profile sized when it is built ignores it. Called
    /// again, or after [`Self::start`], it changes nothing.
    pub fn reserve(&mut self, sizes: &crate::storage::Sizes) {
        if self.responder.identity().is_some() {
            return;
        }
        self.responder.reserve(sizes);
        self.dials.reserve(sizes.dials);
        self.upgrades.reserve(sizes.upgrades);
        self.kem_rates.reserve(sizes.kem_rates);
        self.fans.reserve(sizes.dials);
        self.sessions.reserve(sizes.sessions);
        self.queues.reserve(sizes.queues);
        self.farewells.reserve(sizes.farewells);
        self.hints.reserve(sizes.hints);
        self.excluded.reserve(sizes.excluded);
        self.settings.reserve(sizes.contexts);
    }

    /// Starts an endpoint built empty ([`Self::EMPTY`]), in place: gives it
    /// `identity`, and serves `contexts` under [`Access::Policy`]. Refused,
    /// and nothing changed, for an endpoint already started or a context it
    /// cannot serve.
    ///
    /// # Errors
    ///
    /// [`ResponderError::Started`] for an endpoint already started, and as
    /// [`Self::serve`].
    pub fn start(&mut self, identity: Identity, contexts: &[&[u8]]) -> Result<(), ResponderError> {
        if self.responder.identity().is_some() {
            return Err(ResponderError::Started);
        }
        if contexts.contains(&relay::CONTEXT) {
            return Err(ResponderError::RelayContext);
        }
        for (served, context) in contexts.iter().enumerate() {
            if let Err(error) = self.responder.serve(context, Access::Policy) {
                for context in contexts.iter().take(served) {
                    if let Ok(context) = Context::new(context) {
                        self.responder.stop_serving(&context);
                    }
                }
                return Err(error);
            }
        }
        self.responder.start(identity);
        Ok(())
    }

    /// Turns off the check that each poll's index finds what a walk of every
    /// session finds, on by default with `testing`: for measurements, which
    /// it would make cost as much as the walk.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_index_check(&mut self, on: bool) {
        self.check_index = on;
    }

    /// How many upgrades the endpoint has looked at so far, in its index and
    /// its walks: what its packets and polls cost, counted rather than timed.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn upgrade_visits(&self) -> usize {
        self.upgrades.visits()
    }

    /// Seals `data` as an `inner_type` packet under the classical keys of
    /// the upgrade with `peer` in `context`, as this side would send it: as
    /// an attacker who broke X25519 could, for fuzzing what the peer does
    /// with any packet under them. `None` without such an upgrade.
    #[cfg(feature = "testing")]
    pub fn seal_under_upgrade(
        &mut self,
        peer: PeerId,
        context: &[u8],
        inner_type: u8,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let context = Context::new(context).ok()?;
        match self.upgrades.get_mut(&(peer, context)) {
            Some(Maybe::Some(upgrade)) => upgrade.seal(inner_type, data, out),
            _ => None,
        }
    }

    /// Serves `context`, reached under `access`, while the endpoint runs. A
    /// first contact in a context not served meets silence, as one in a
    /// context unknown.
    ///
    /// # Errors
    ///
    /// A [`ResponderError`] for the relay context, which only
    /// [`Self::pin_relay`] or [`Self::serve_relay_context`] serve; for a
    /// context served already; or for one more than the storage profile's
    /// contexts table holds, the relay's included.
    pub fn serve(&mut self, context: &[u8], access: Access) -> Result<(), ResponderError> {
        if context == relay::CONTEXT {
            return Err(ResponderError::RelayContext);
        }
        self.responder.serve(context, access)
    }

    /// Sets what the application chooses for `context`, served or only
    /// dialled in, in place of what it chose before. A session takes the
    /// passive keepalive when it opens, so the sessions open keep theirs.
    ///
    /// # Errors
    ///
    /// [`ResponderError::RelayContext`] for the relay context, whose settings
    /// are the relay's; [`ResponderError::ContextTooLong`]; and
    /// [`ResponderError::TooManyContexts`] for one context more than the
    /// storage profile holds.
    pub fn set_context_settings(
        &mut self,
        context: &[u8],
        settings: Settings,
    ) -> Result<(), ResponderError> {
        if context == relay::CONTEXT {
            return Err(ResponderError::RelayContext);
        }
        let name = Context::new(context).map_err(ResponderError::ContextTooLong)?;
        if settings == Settings::default() {
            self.settings.remove(&name);
        } else {
            self.settings.insert(name, settings).map_err(|full| {
                ResponderError::TooManyContexts {
                    capacity: full.capacity,
                }
            })?;
        }
        Ok(())
    }

    /// The settings of `context`: the default when it has none.
    fn settings_of(&self, context: &Context) -> Settings {
        self.settings.get(context).copied().unwrap_or_default()
    }

    /// Changes who may reach this endpoint in `context`: `Some(access)` serves
    /// it under that access, `None` serves it no longer, so that it is only
    /// dialled in.
    ///
    /// Every session this side accepted in it (whose latest handshake this
    /// side answered) and every pending handshake in it that the new access
    /// would not admit is closed, with an authenticated close that leaves
    /// through [`Self::poll`], or discarded. Under [`Access::Policy`],
    /// `policy` is asked again, and a refusal closes with its code; otherwise
    /// the close carries `code`. Sessions whose latest handshake this side
    /// started are not affected: access governs who may reach this endpoint.
    ///
    /// # Errors
    ///
    /// [`ResponderError::RelayContext`] for the relay context, and as
    /// [`Self::serve`] when a context not served is served.
    pub fn set_access(
        &mut self,
        context: &[u8],
        access: Option<Access>,
        code: u16,
        policy: &mut impl Admission,
    ) -> Result<(), ResponderError> {
        if context == relay::CONTEXT {
            return Err(ResponderError::RelayContext);
        }
        let served = Context::new(context).map_err(ResponderError::ContextTooLong)?;
        match access {
            Some(access) if self.responder.serves(&served) => {
                self.responder.set_access(&served, access)?;
            }
            Some(access) => {
                self.responder.serve(context, access)?;
            }
            None => {
                self.responder.stop_serving(&served);
            }
        }
        let queues = &mut self.queues;
        self.sessions.retain(|(peer, in_context), session| {
            if *in_context == served
                && session.accepted
                && session.closing.is_none()
                && let Some(code) = refused(access, code, peer, context, policy)
            {
                session.closing = Some(code.max(1));
                queues.clear(&(*peer, *in_context));
            }
            true
        });
        self.responder.retain_pending(|pending| {
            *pending.context() != served
                || refused(access, code, pending.peer(), context, policy).is_none()
        });
        Ok(())
    }

    /// Closes `context`: every session in it, accepted or dialled, is closed
    /// with `code` (the closes leave through [`Self::poll`]); its dials and
    /// pending handshakes are discarded; and it is served no longer, freeing
    /// its entry. Sessions in other contexts are unaffected.
    ///
    /// # Errors
    ///
    /// [`ResponderError::RelayContext`] for the relay context.
    pub fn close_context(&mut self, context: &[u8], code: u16) -> Result<(), ResponderError> {
        if context == relay::CONTEXT {
            return Err(ResponderError::RelayContext);
        }
        let closed = Context::new(context).map_err(ResponderError::ContextTooLong)?;
        let queues = &mut self.queues;
        self.sessions.retain(|(peer, in_context), session| {
            if *in_context == closed {
                session.closing.get_or_insert(code.max(1));
                queues.clear(&(*peer, *in_context));
            }
            true
        });
        let indices = &mut self.indices;
        self.dials.retain(|(_, in_context), dial| {
            if *in_context == closed {
                for index in dial.attempt_indices() {
                    indices.remove(&index);
                }
                false
            } else {
                true
            }
        });
        self.responder
            .retain_pending(|pending| *pending.context() != closed);
        self.responder.stop_serving(&closed);
        self.settings.remove(&closed);
        Ok(())
    }

    /// Whether `context` is served: a first contact in it can be answered.
    #[must_use]
    pub fn serves(&self, context: &[u8]) -> bool {
        Context::new(context).is_ok_and(|context| self.responder.serves(&context))
    }

    /// How many contexts are served, the relay's included.
    #[must_use]
    pub fn contexts_served(&self) -> usize {
        self.responder.contexts_served()
    }

    /// This endpoint's identity; `None` for one built empty and not started.
    #[must_use]
    pub const fn identity(&self) -> Option<&Identity> {
        self.responder.identity()
    }

    /// Handles a packet received at `now` from `source`. The packet is
    /// decrypted in place, and a delivered datagram borrows it. An answer is
    /// written in `out`, which must hold at least
    /// [`FIRST_CONTACT_LEN`](crate::handshake::FIRST_CONTACT_LEN) bytes.
    pub fn handle_packet<'a>(
        &mut self,
        packet: &'a mut [u8],
        source: Source<'_>,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Output<'a> {
        if self.responder.identity().is_none() {
            return Output::Nothing;
        }
        let mut policy = self.aware(policy);
        let output = self.handle_inner(packet, source, now, &mut policy, entropy, out);
        let answer = match source {
            Source::Relayed(peer) => Answer::Relayed(peer),
            Source::Direct(_) => Answer::Direct,
        };
        self.finish(output, answer, now, &mut policy, entropy, out)
    }

    fn handle_inner<'a>(
        &mut self,
        packet: &'a mut [u8],
        source: Source<'_>,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        self.last_opened = Maybe::None;
        self.expire(now);
        match wire::classify(packet) {
            Classified::Version(Version::V2) => match packet.get(1).copied() {
                Some(kind) if is_first_contact_type(kind) => {
                    self.first_contact(packet, source, now, policy, entropy, out)
                }
                Some(TYPE_RESPONSE) => {
                    self.route_to_dial(packet, 2 + INDEX_LEN, source, now, entropy)
                }
                Some(crate::dos::TYPE_COOKIE_REPLY) => {
                    self.route_to_dial(packet, 2, source, now, entropy)
                }
                Some(TYPE_TRANSPORT) => self.transport(packet, source, now, entropy, out),
                Some(transport::TYPE_UNKNOWN_INDEX) => self.index_unknown_there(packet, now),
                _ => Output::Nothing,
            },
            Classified::Version(_) => self.first_contact(packet, source, now, policy, entropy, out),
            Classified::VersionNotSupported => {
                self.version_not_supported(packet, source, now, entropy)
            }
            Classified::Drop => Output::Nothing,
        }
    }

    fn first_contact<'a>(
        &mut self,
        packet: &'a mut [u8],
        source: Source<'_>,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        // Two openings that cross: the one the greater `PeerId` started wins,
        // at both ends, so that one handshake completes (`PROTOCOL.md §3`).
        let Some(me) = self.responder.identity().map(Identity::peer_id) else {
            return Output::Nothing;
        };
        let (sessions, dials, upgrades) = (&self.sessions, &self.dials, &self.upgrades);
        let (queues, relay) = (&self.queues, self.relay.as_ref().map(RelayClient::key));
        let farewell_free = self.farewell_free();
        let from = source.key();
        let pending = (
            self.responder.pending_count(),
            from.map_or(0, |from| self.responder.pending_from(&from)),
        );
        let kem_rates = &self.kem_rates;
        // The side that loses answers the winner's opening, and keeps its own
        // dial until the winner's handshake is confirmed (`confirming_packet`),
        // so that an opening that never confirms, a replayed one above all,
        // stops nothing.
        let standing = |peer: &PeerId, context: &Context, renewal: bool, claims: Claims<'_>| {
            let key = (*peer, *context);
            // The winner's opening is still its own once its dial completed,
            // for as long as its upgrade runs.
            let opening = dials.get(&key).is_some_and(|dial| !dial.is_renewal())
                || matches!(upgrades.get(&key), Some(Maybe::Some(upgrade))
                    if !upgrade.is_responder() && upgrade.opens && !upgrade.is_done());
            if !renewal && me > *peer && opening {
                return Standing::Ignore;
            }
            // Live keys renew with the session's resumption secret; without
            // it, nothing chains the renewal, which opens a session.
            let resumption = sessions
                .get(&key)
                .filter(|session| session.current.as_ref().is_some_and(|pair| pair.live(now)))
                .and_then(|session| session.resumption.clone());
            match resumption {
                Some(resumption) => Standing::LiveKeys(resumption),
                // A session that could not be kept is not accepted to be
                // dropped at its confirmation: an admitted initiator is told
                // BUSY, and when to try again (`PROTOCOL.md §5`).
                // The fresh openings pending for peers with no session yet
                // each claim a slot of their own: two newcomers are not
                // accepted for one slot.
                None => {
                    if let Some(wait) =
                        upgrade_busy(upgrades, kem_rates, pending, from.as_ref(), sessions, now)
                    {
                        return Standing::Busy(wait);
                    }
                    match room::<C>(
                        sessions,
                        dials,
                        upgrades,
                        queues,
                        relay,
                        farewell_free,
                        &key,
                        now,
                        || {
                            let mut claimed = 0;
                            claims(&mut |peer, context| {
                                if sessions.get(&(*peer, *context)).is_none() {
                                    claimed += 1;
                                }
                            });
                            claimed
                        },
                    ) {
                        Room::Full(first_end) => Standing::Busy(busy_wait(first_end, now)),
                        _ => Standing::NoKeys,
                    }
                }
            }
        };
        let answered = self
            .responder
            .handle_with(packet, source, now, policy, standing, entropy, out);
        match answered {
            ResponderOutput::Send(len) => Output::Transmit {
                to: Hop::Source,
                len,
            },
            ResponderOutput::Silent => Output::Nothing,
        }
    }

    /// A response or a cookie reply: its initiator index, at `at`, names a dial.
    fn route_to_dial<'a>(
        &mut self,
        packet: &[u8],
        at: usize,
        source: Source<'_>,
        now: Instant,
        entropy: &mut impl Entropy,
    ) -> Output<'a, Hop> {
        let Some(index) = crate::handshake::messages::index_at(packet, at) else {
            return Output::Nothing;
        };
        let Some(Owner::Dial(peer, context)) = self.owner(index) else {
            return Output::Nothing;
        };
        self.dial_event((peer, context), packet, source, now, entropy)
    }

    fn version_not_supported<'a>(
        &mut self,
        packet: &[u8],
        source: Source<'_>,
        now: Instant,
        entropy: &mut impl Entropy,
    ) -> Output<'a, Hop> {
        let Ok(answer) = VersionNotSupported::decode(packet) else {
            return Output::Nothing;
        };
        let mut found = None;
        self.dials.for_each(|key, dial| {
            if found.is_none() && dial.sent_mac1(answer.echo()) {
                found = Some(*key);
            }
        });
        match found {
            Some(key) => self.dial_event(key, packet, source, now, entropy),
            None => Output::Nothing,
        }
    }

    fn dial_event<'a>(
        &mut self,
        key: Key,
        packet: &[u8],
        source: Source<'_>,
        now: Instant,
        entropy: &mut impl Entropy,
    ) -> Output<'a, Hop> {
        let Some(identity) = self.responder.identity() else {
            return Output::Nothing;
        };
        let Some(dial) = self.dials.get_mut(&key) else {
            return Output::Nothing;
        };
        match dial.handle(identity, packet, now) {
            DialEvent::Ignored => Output::Nothing,
            DialEvent::Established(established) => {
                self.establish(key, &established, source.key(), now, entropy)
            }
            DialEvent::Failed(error) => Output::Event(self.dial_failed(key, error)),
        }
    }

    /// An initiator's handshake completed: its keys, the classical keys,
    /// carry the post-quantum upgrade, and the session takes the keys the
    /// upgrade derives once it completes (`PROTOCOL.md §3`).
    fn establish<'a>(
        &mut self,
        key: Key,
        established: &Established,
        source: Option<SourceKey>,
        now: Instant,
        entropy: &mut impl Entropy,
    ) -> Output<'a, Hop> {
        let (address, pq, started, renewal) = match self.dials.get(&key) {
            Some(dial) => (
                Some(*dial.remote()),
                dial.pq(),
                dial.started(),
                dial.is_renewal(),
            ),
            None => (None, None, now, false),
        };
        let source = source.filter(|source| self.may_be_path(Some(*source)));
        self.remove_dial(key);
        let (Some(keys), Some(pq)) = (established.keys(), pq) else {
            return Output::Nothing;
        };
        let classical = KeyPair::new(
            keys,
            established.local_index(),
            established.remote_index(),
            now,
            true,
        );
        // Held since the dial started, and spared by evictions while it ran.
        let Some(session) = self.session_for(key, now) else {
            return Output::Nothing;
        };
        if address.is_some() {
            session.address = address;
        }
        // A renewal answered `02 00 00` of a session that authenticated the
        // peer: its dial pinned that static key (`PROTOCOL.md §3`).
        let keeps = renewal && established.opens() && session.peer_pq_hash.is_some();
        // The response authenticated the peer: where it came from is where
        // the session is heard from.
        if source.is_some() {
            session.last_source = source;
        }
        let start = Start {
            classical,
            responder: false,
            peer: key.0,
            opens: established.opens(),
            keeps,
            pq,
            own_key: self.pq_key.into(),
            chaining_key: *established.chaining_key(),
            handshake_hash: *established.handshake_hash(),
            // The dial's time, from its first contact, covers its upgrade.
            deadline: started.saturating_add(crate::handshake::GIVE_UP_AFTER),
            round_trip: established.round_trip(),
        };
        // One ephemeral key pair per dial, from its seed.
        let mut seed = [0u8; SEED_LEN];
        entropy.fill(&mut seed);
        let mut coins = [0u8; COINS_LEN];
        entropy.fill(&mut coins);
        let upgrade = Upgrade::new(start, seed, coins);
        zeroize::Zeroize::zeroize(&mut seed);
        zeroize::Zeroize::zeroize(&mut coins);
        if !self.begin_upgrade(key, upgrade, None) {
            return self
                .upgrade_failed(key, UpgradeError::Busy, false)
                .map_or(Output::Nothing, Output::Event);
        }
        Output::Nothing
    }

    /// Whether an upgrade for `key` finds room: its own in flight, or a free
    /// place in the table.
    fn upgrade_room(&self, key: &Key) -> bool {
        self.upgrades.get(key).is_some()
            || self
                .upgrades
                .capacity()
                .is_none_or(|capacity| self.upgrades.len() < capacity)
    }

    /// Keeps `upgrade` for `key`'s session, in place of one in flight:
    /// false when no room is left for it.
    /// `answered`: this endpoint is the responder, and the upgrade came from
    /// that source, if any.
    fn begin_upgrade(
        &mut self,
        key: Key,
        upgrade: Upgrade<C::ReplayWindow>,
        answered: Option<Option<SourceKey>>,
    ) -> bool {
        self.remove_upgrade(key);
        let index = upgrade.index();
        let Some(slot) = self.upgrades.insert_empty(key, answered) else {
            return false;
        };
        *slot = Maybe::Some(upgrade);
        if C::INDEXED {
            // Unbounded: an index always finds room.
            let _ = self.indices.insert(index, Owner::Session(key.0, key.1));
        }
        self.sessions.touch(&key);
        true
    }

    /// Drops `key`'s upgrade, and with it its classical keys and what waits
    /// for its KEM operation.
    fn remove_upgrade(&mut self, key: Key) {
        let Some(Maybe::Some(upgrade)) = self.upgrades.get(&key) else {
            return;
        };
        let index = upgrade.index();
        // The initiator's session keys keep the classical keys' index.
        let kept = self.sessions.get(&key).is_some_and(|session| {
            [session.current.as_ref(), session.previous.as_ref()]
                .into_iter()
                .flatten()
                .any(|pair| pair.local_index == index)
        });
        if C::INDEXED && !kept {
            self.indices.remove(&index);
        }
        self.upgrades.discard(&key);
        if let Some(session) = self.sessions.get_mut(&key) {
            session.upgrade_source = None;
        }
        self.sessions.touch(&key);
    }

    /// `key`'s upgrade failed, its close sent when it was owed: it is
    /// dropped, and the initiator's application told its dial failed
    /// (`PROTOCOL.md §3`). The responder's application never heard of it,
    /// unless the upgrade was a renewal answered `02 00 00` that ended the
    /// session the application knew.
    fn upgrade_failed(
        &mut self,
        key: Key,
        error: UpgradeError,
        responder: bool,
    ) -> Option<Event<'static>> {
        let keeps =
            matches!(self.upgrades.get(&key), Some(Maybe::Some(upgrade)) if upgrade.keeps());
        self.remove_upgrade(key);
        // A renewal answered as an opening found another static key than the
        // session's: the peer the application checked is gone, and so is the
        // session, at either end. Its keys end and nothing it queued leaves,
        // now or in a later opening; the application is told why
        // (`PROTOCOL.md §3`).
        let changed = keeps && error == UpgradeError::KeyMismatch;
        if changed {
            self.end_keys(key);
            self.remove_dial(key);
        } else if responder {
            if error == UpgradeError::KeyMismatch {
                self.last_opened = Maybe::Some((key, Last::KeyRefused));
            }
            return None;
        }
        if let Some(relay) = self.relay.as_mut()
            && relay.is(&key)
        {
            relay.session_failed();
        }
        self.queues.clear(&key);
        Some(Event::ReopenFailed {
            peer: key.0,
            context: key.1,
            error: DialError::Upgrade(error),
        })
    }

    /// `key`'s upgrade has every object: its session keys are derived, and
    /// kept apart until the first packet under them. The responder sends
    /// one at once, its confirmation; the initiator uses them only once it
    /// opens a packet under them, so that keys that do not agree carry
    /// nothing (`PROTOCOL.md §3`).
    fn complete_upgrade(&mut self, key: Key, now: Instant, out: &mut [u8]) -> Option<Poll<Hop>> {
        let to = self.upgrade_hop(key, now);
        let Some(Maybe::Some(upgrade)) = self.upgrades.get_mut(&key) else {
            return None;
        };
        let Finished {
            keys,
            binding,
            resumption,
            peer_pq_hash,
        } = upgrade.finish(now);
        upgrade.derived = Some(keys);
        upgrade.result = Some((binding, peer_pq_hash, resumption));
        if upgrade.is_responder() {
            let len = upgrade.seal_confirmation(out)?;
            return Some(Poll::Transmit { to, len });
        }
        // The responder's confirmation may have come first.
        let (len, mut early) = upgrade.take_early()?;
        let pair = upgrade.derived.as_mut()?;
        let packet = early.get_mut(..len)?;
        let header = transport::parse_header(packet).ok()?;
        if !pair.window.may_accept(header.counter) || transport::open(&pair.recv, packet).is_err() {
            return None;
        }
        pair.window.accept(header.counter);
        pair.received += 1;
        let opens = self.upgrade_confirmed(key, now)?;
        if let Some(session) = self.sessions.get_mut(&key) {
            session.last_heard = Some(now);
        }
        opens.then_some(Poll::Event(Event::Connected {
            peer: key.0,
            context: key.1,
        }))
    }

    /// The first packet under `key`'s session keys came: the session takes
    /// them, and the classical keys are erased. The initiator owes its
    /// address under them, which confirms them to the responder. Returns
    /// whether the upgrade opened the session.
    fn upgrade_confirmed(&mut self, key: Key, now: Instant) -> Option<bool> {
        let Some(Maybe::Some(upgrade)) = self.upgrades.get_mut(&key) else {
            return None;
        };
        let (Some(pair), Some((binding, peer_pq_hash, resumption))) =
            (upgrade.derived.take(), upgrade.result.take())
        else {
            return None;
        };
        let (opens, responder) = (upgrade.opens, upgrade.is_responder());
        let (vouches, awaits_vouch) = (upgrade.vouches(), upgrade.awaits_vouch());
        let keeps = upgrade.keeps();
        let queued = !self.queues.is_empty(&key);
        let session = self.sessions.get_mut(&key)?;
        // A new connection starts without a vouch: a confirmed
        // `ExpectedHash` vouches by itself, and `VerifyUpperLayer` waits for
        // the application's. A renewal answered `02 00 00`, which proved the
        // static key the session authenticated (a different one fails the
        // upgrade), leaves the vouch, its instant and its deadline as they
        // were: forcing one gains a peer no longer stay (`PROTOCOL.md §5`).
        if opens && !keeps {
            session.vouched_at = vouches.then_some(now);
            session.vouch_by = awaits_vouch.then(|| now.saturating_add(VOUCH_WITHIN));
        }
        session.accepted = responder;
        let local_index = pair.local_index;
        let replaced = session.current.as_ref().map(|pair| pair.remote_index);
        let remote_index = pair.remote_index;
        // A handshake both ends agreed opens the session starts its life: a
        // connection, whether it had no keys or keys the new ones replace.
        let freed = session.promote(pair, &binding, opens, resumption);
        session.connected |= opens;
        if opens {
            session.peer_pq_hash = peer_pq_hash;
        }
        if !responder {
            // The first datagram in the queue confirms as well as a
            // keepalive would.
            session.confirm = !queued;
            // Its address goes first: the responder may know this side by
            // `PeerId` only.
            session.owes_address = true;
        }
        self.remove_upgrade(key);
        if C::INDEXED {
            if let Some(index) = freed {
                self.indices.remove(&index);
            }
            // Unbounded: an index always finds room.
            let _ = self
                .indices
                .insert(local_index, Owner::Session(key.0, key.1));
            self.track_remote(key, replaced, remote_index);
        }
        // The peer's opening gave the session keys while this side's own
        // was in flight, as the winner of a crossing does: the dial ends
        // without an event, and what it queued goes under the keys.
        if responder && self.dials.get(&key).is_some_and(|dial| !dial.is_renewal()) {
            self.remove_dial(key);
        }
        if let Some(relay) = self.relay.as_mut().filter(|relay| relay.is(&key)) {
            relay.register_due |= relay.link_open();
        }
        self.sessions.touch(&key);
        Some(opens)
    }

    /// Where `key`'s upgrade sends at `now`: the session's route, but the
    /// responder answers where the upgrade comes from, as it answered the
    /// first contact.
    fn upgrade_hop(&self, key: Key, now: Instant) -> Hop {
        let responder = matches!(
            self.upgrades.get(&key),
            Some(Maybe::Some(upgrade)) if upgrade.is_responder()
        );
        upgrade_hop(self.relay.is_some(), &self.sessions, key, responder, now)
    }

    /// Whether a packet of `key`'s upgrade to `to` would wait for the relay's
    /// TCP link, which the driver says is busy: the session is the relay's,
    /// or reaches the peer through it, and UDP to the relay is not proven.
    fn waits_for_link(&self, key: Key, to: &Hop, now: Instant) -> bool {
        waits_for_link(self.relay.as_ref(), !self.link_busy, key, to, now)
    }

    /// What `key`'s upgrade does next at `now`, if anything.
    fn upgrade_step(&mut self, key: Key, now: Instant, out: &mut [u8]) -> Option<Poll<Hop>> {
        let to = self.upgrade_hop(key, now);
        let busy = self.waits_for_link(key, &to, now);
        let Some(Maybe::Some(upgrade)) = self.upgrades.get_mut(&key) else {
            return None;
        };
        let responder = upgrade.is_responder();
        let peer = upgrade.peer;
        let rates = &mut self.kem_rates;
        match upgrade.next(now, busy, &mut || rates.take::<C>(peer, now), out) {
            Next::Kem(request) => Some(Poll::Kem(request)),
            Next::Send(len) => Some(Poll::Transmit { to, len }),
            Next::Complete => self.complete_upgrade(key, now, out),
            Next::Failed(error, tell) => {
                if tell && let Some(len) = upgrade.seal_close(CLOSE_UPGRADE_FAILED, out) {
                    return Some(Poll::Transmit { to, len });
                }
                self.upgrade_failed(key, error, responder).map(Poll::Event)
            }
            Next::Expired => {
                self.remove_upgrade(key);
                None
            }
            Next::Wait => None,
        }
    }

    fn dial_failed(&mut self, key: Key, error: DialError) -> Event<'static> {
        self.remove_dial(key);
        if matches!(error, DialError::Refused(_)) {
            self.drop_signalled_keys(key);
        } else if let Some(session) = self.sessions.get_mut(&key) {
            session.signalled = false;
        }
        // The relay session refused or unanswered on the link: that attempt is
        // over, and the next one waits for the backoff.
        if let Some(relay) = self.relay.as_mut()
            && relay.is(&key)
        {
            relay.session_failed();
        }
        self.queues.clear(&key);
        Event::ReopenFailed {
            peer: key.0,
            context: key.1,
            error,
        }
    }

    fn transport<'a>(
        &mut self,
        packet: &'a mut [u8],
        source: Source<'_>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        let Ok(header) = transport::parse_header(packet) else {
            return Output::Nothing;
        };
        match self.owner(header.receiver_index) {
            Some(Owner::Session(peer, context)) => {
                self.session_packet((peer, context), packet, header, source, now, out)
            }
            Some(Owner::Dial(..)) => Output::Nothing,
            None => self.confirming_packet(packet, header, source, now, entropy, out),
        }
    }

    /// A transport packet named `index`, and nothing here holds live keys or
    /// a pending handshake under it: when this endpoint issued it, before a
    /// restart or an eviction perhaps, its peer is told, within the rate of
    /// signals, so that it renews at once (`PROTOCOL.md §5`). A stranger's
    /// index, which this endpoint never issued, is answered with nothing.
    fn index_unknown_here<'a>(
        &mut self,
        index: Index,
        now: Instant,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        let issued = self
            .responder
            .identity()
            .is_some_and(|identity| identity.issued(index));
        if !issued {
            return Output::Nothing;
        }
        let signals = self
            .signals
            .get_or_insert_with(|| crate::dos::Bucket::full(C::SIGNAL_BURST, now));
        if !signals.take(C::SIGNAL_RATE_PER_SECOND, C::SIGNAL_BURST, now) {
            return Output::Nothing;
        }
        let Some(field) = out.get_mut(..transport::UNKNOWN_INDEX_LEN) else {
            return Output::Nothing;
        };
        field.copy_from_slice(&transport::write_unknown_index(index));
        Output::Transmit {
            to: Hop::Source,
            len: transport::UNKNOWN_INDEX_LEN,
        }
    }

    /// The peer says it holds no keys under `index`: when that is the index
    /// the peer receives under for a session's current, live pair, the
    /// session renews at once, as it would once its keys were 120 seconds
    /// old, keeping its pairs until the renewal ends. A side without the
    /// peer's address cannot renew, and waits for the peer that can. The
    /// signal changes no key by itself, and is never answered
    /// (`PROTOCOL.md §5`).
    fn index_unknown_there<'a>(&mut self, packet: &[u8], now: Instant) -> Output<'a, Hop> {
        let Ok(index) = transport::parse_unknown_index(packet) else {
            return Output::Nothing;
        };
        let names = |session: &SessionOf<C>| {
            session
                .current
                .as_ref()
                .is_some_and(|pair| pair.remote_index == index && pair.live(now))
        };
        let key = if C::INDEXED {
            match self.remotes.get(&index) {
                Some(Owner::Session(peer, context)) => Some((*peer, *context)),
                _ => None,
            }
            .filter(|key| self.sessions.get(key).is_some_and(names))
        } else {
            let mut found = None;
            self.sessions.for_each(|key, session| {
                if found.is_none() && names(session) {
                    found = Some(*key);
                }
            });
            found
        };
        let Some(key) = key else {
            return Output::Nothing;
        };
        let dialling = self.dials.get(&key).is_some();
        if let Some(session) = self.sessions.get_mut(&key)
            && session.address.is_some()
            && !dialling
        {
            session.rekey = true;
            session.signalled = true;
            self.sessions.touch(&key);
        }
        Output::Nothing
    }

    /// A packet under one of a session's key pairs, or an upgrade's: the
    /// session keys of an upgrade, which its first packet confirms, or the
    /// classical keys, which carry nothing but the upgrade
    /// (`PROTOCOL.md §3`). The pairs of one handshake share its index, so each
    /// is tried in turn; a packet opens in place only under its own.
    fn session_packet<'a>(
        &mut self,
        key: Key,
        packet: &'a mut [u8],
        header: transport::Header,
        source: Source<'_>,
        now: Instant,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        let path = self.may_be_path(source.key());
        let index = header.receiver_index;
        let Some(session) = self.sessions.get_mut(&key) else {
            return Output::Nothing;
        };
        let upgrade = match self.upgrades.get_mut(&key) {
            Some(Maybe::Some(upgrade)) => Some(upgrade),
            _ => None,
        };
        // A failed upgrade's session keys confirm nothing: its close is owed,
        // and may not have left yet.
        let (derived, classical) = match upgrade {
            Some(upgrade) => (
                upgrade
                    .derived
                    .as_mut()
                    .filter(|_| upgrade.failure.is_none()),
                Some(&mut upgrade.classical),
            ),
            None => (None, None),
        };
        let mut held = false;
        let mut opened = None;
        for (under, pair) in [
            (Under::Current, session.current.as_mut()),
            (Under::Previous, session.previous.as_mut()),
            (Under::Derived, derived),
            (Under::Classical, classical),
        ] {
            let Some(pair) = pair.filter(|pair| pair.local_index == index && pair.live(now)) else {
                continue;
            };
            held = true;
            if !pair.window.may_accept(header.counter) {
                continue;
            }
            let newest = pair
                .window
                .highest()
                .is_none_or(|highest| header.counter > highest);
            if transport::open(&pair.recv, packet).is_ok() {
                pair.window.accept(header.counter);
                pair.received += 1;
                opened = Some((under, newest));
                break;
            }
        }
        let Some((under, newest)) = opened else {
            if !held {
                return self.index_unknown_here(index, now, out);
            }
            // Perhaps the responder's confirmation, ahead of the keys.
            if let Some(Maybe::Some(upgrade)) = self.upgrades.get_mut(&key)
                && upgrade.index() == index
            {
                upgrade.keep_early(packet);
            }
            return Output::Nothing;
        };
        let (inner_type, data) = transport::opened_in_place(packet);
        session.last_heard = Some(now);
        match under {
            Under::Classical => {
                session.upgrade_source = source.key();
                self.upgrade_packet(key, inner_type, data, now);
                return Output::Nothing;
            }
            Under::Derived => {
                return self.confirm_upgrade(key, inner_type, data, source, path, now, out);
            }
            Under::Current | Under::Previous => {}
        }
        heard(
            session,
            inner_type,
            source,
            path,
            newest && under == Under::Current,
            newest,
            now,
        );
        self.last_opened = Maybe::Some((key, Last::Opened(newest)));
        let relayed = matches!(source, Source::Relayed(_));
        let arrival = Arrival {
            connected: false,
            relayed,
            source,
            now,
        };
        self.deliver(key, inner_type, data, arrival, out)
    }

    /// A packet under an upgrade's classical keys: an object or a state goes
    /// to the upgrade, a close ends it, and anything else is dropped
    /// (`PROTOCOL.md §3`). None of it moves a path.
    fn upgrade_packet(&mut self, key: Key, inner_type: u8, data: &[u8], now: Instant) {
        let Some(Maybe::Some(upgrade)) = self.upgrades.get_mut(&key) else {
            return;
        };
        let rates = &mut self.kem_rates;
        // An object whose operation finds no token is dropped, as if lost
        // (`PROTOCOL.md §4`).
        let mut token = || rates.take::<C>(key.0, now).is_ok();
        match (inner_type, data) {
            (inner::UPGRADE_OBJECT | inner::UPGRADE_STATE, data) => {
                if let Received::Failed(error) = upgrade.receive(inner_type, data, now, &mut token)
                {
                    upgrade.fail(error, true);
                }
            }
            (inner::CLOSE, &[lo, hi]) if u16::from_le_bytes([lo, hi]) != 0 => {
                upgrade.fail(UpgradeError::Closed(u16::from_le_bytes([lo, hi])), false);
            }
            _ => {}
        }
        self.sessions.touch(&key);
    }

    /// The peer's first packet under the session keys of `key`'s upgrade:
    /// the session takes them, the classical keys are erased, and the packet
    /// is handled as the session's (`PROTOCOL.md §3`).
    #[allow(
        clippy::too_many_arguments,
        reason = "the packet, where it came from, and the session's state"
    )]
    fn confirm_upgrade<'a>(
        &mut self,
        key: Key,
        inner_type: u8,
        data: &'a [u8],
        source: Source<'_>,
        path: bool,
        now: Instant,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        let Some(opens) = self.upgrade_confirmed(key, now) else {
            return Output::Nothing;
        };
        let Some(session) = self.sessions.get_mut(&key) else {
            return Output::Nothing;
        };
        // The first packet of the pair: the newest it has, and the pair is the
        // session's current one from here.
        heard(session, inner_type, source, path, true, true, now);
        self.last_opened = Maybe::Some((key, Last::Opened(true)));
        let relayed = matches!(source, Source::Relayed(_));
        if relayed {
            self.peer_session_opening(&key, now);
        }
        let arrival = Arrival {
            connected: opens,
            relayed,
            source,
            now,
        };
        self.deliver(key, inner_type, data, arrival, out)
    }

    /// A packet under a pending handshake's keys, the classical keys: the
    /// initiator's first upgrade packet, which starts the responder's
    /// upgrade (`PROTOCOL.md §3`). Anything else is dropped, the handshake
    /// still pending.
    fn confirming_packet<'a>(
        &mut self,
        packet: &'a mut [u8],
        header: transport::Header,
        source: Source<'_>,
        now: Instant,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        let Some(pending) = self.responder.pending(header.receiver_index) else {
            return self.index_unknown_here(header.receiver_index, now, out);
        };
        let (Some(keys), Some(pq)) = (pending.keys(), pending.pq()) else {
            return Output::Nothing;
        };
        let (peer, context) = (*pending.peer(), *pending.context());
        let opens = pending.opens();
        let answered_as_new = pending.answered_as_new();
        let chaining_key = *pending.chaining_key();
        let handshake_hash = *pending.handshake_hash();
        let mut pair: KeyPair<C::ReplayWindow> = KeyPair::new(
            keys,
            pending.responder_index(),
            pending.initiator_index(),
            pending.completed_at(),
            false,
        );
        if !pair.live(now) {
            return Output::Nothing;
        }
        let Ok(opened) = transport::open(&pair.recv, packet) else {
            return Output::Nothing;
        };
        if !matches!(
            opened.inner_type,
            inner::UPGRADE_OBJECT | inner::UPGRADE_STATE
        ) {
            return Output::Nothing;
        }
        let (inner_type, data) = (opened.inner_type, opened.data);
        // No room for another upgrade: the packet is dropped and the
        // handshake stays pending, so that the initiator's retransmission
        // finds room once an upgrade in flight ends (`PROTOCOL.md §4`).
        if !self.upgrade_room(&(peer, context)) {
            return Output::Nothing;
        }
        pair.window.accept(header.counter);
        pair.received = 1;
        let _ = self.responder.take_pending(header.receiver_index);

        let key = (peer, context);
        let path = self.may_be_path(source.key());
        let own_key = self.pq_key.into();
        let Some(session) = self.session_for(key, now) else {
            // The room went while the handshake was pending: the initiator,
            // which holds these keys, is told rather than left sending into
            // nothing.
            return match close_unheld(&mut pair, out) {
                Some(len) => Output::Transmit {
                    to: relayed::answer_hop(source),
                    len,
                },
                None => Output::Nothing,
            };
        };
        // An opening answers where its upgrade comes from. A session with a
        // path keeps it: the classical keys move none.
        if session.last_source.is_none() && path {
            session.last_source = source.key();
        }
        session.upgrade_source = source.key();
        // A renewal answered `02 00 00` of a session that authenticated the
        // peer requires the same static key, whatever the policy: under
        // `VerifyUpperLayer` nothing else keeps the peer the application
        // checked (`PROTOCOL.md §3`).
        let kept = session.peer_pq_hash.filter(|_| answered_as_new);
        let keeps = kept.is_some();
        let pq = kept.map_or(pq, crate::pq::BoundPq::ExpectedHash);
        let deadline = pair.created.saturating_add(crate::handshake::GIVE_UP_AFTER);
        let start = Start {
            classical: pair,
            responder: true,
            peer,
            opens,
            keeps,
            pq,
            own_key,
            chaining_key,
            handshake_hash,
            deadline,
            round_trip: core::time::Duration::ZERO,
        };
        // The coins to the ephemeral key, then to the initiator's static key.
        let mut seed = [0u8; SEED_LEN];
        entropy.fill(seed.get_mut(..COINS_LEN).unwrap_or_default());
        let mut coins = [0u8; COINS_LEN];
        entropy.fill(&mut coins);
        let upgrade = Upgrade::new(start, seed, coins);
        zeroize::Zeroize::zeroize(&mut seed);
        zeroize::Zeroize::zeroize(&mut coins);
        if !self.begin_upgrade(key, upgrade, Some(source.key())) {
            return Output::Nothing;
        }
        self.upgrade_packet(key, inner_type, data, now);
        Output::Nothing
    }

    /// What an opened packet means to its session.
    /// The initiator's address, owed after a handshake it completed: sent
    /// before anything queued, so that the responder can renew and act on
    /// signals as the initiator does (`PROTOCOL.md §5`).
    fn address_step(&mut self, key: Key, now: Instant, out: &mut [u8]) -> Option<Poll<Hop>> {
        let address = *self.responder.identity()?.address();
        let relayed = self.relay.is_some();
        let session = self.sessions.get_mut(&key)?;
        if !session.owes_address {
            return None;
        }
        let to = Hop::Peer {
            peer: key.0,
            last_source: direct::route_source(key.0, session, now, relayed),
            attempt: None,
        };
        let pair = session.current.as_mut().filter(|pair| pair.live(now))?;
        let len = transport::seal(
            &pair.send,
            pair.remote_index,
            pair.next_counter,
            inner::ADDRESS,
            address.as_bytes(),
            out,
        )
        .ok()?;
        pair.next_counter += 1;
        session.owes_address = false;
        session.confirm = false;
        session.last_sent = Some(now);
        Some(Poll::Transmit { to, len })
    }

    /// The peer told its address: kept for the session when it is the
    /// address of the identity the handshake authenticated, ignored
    /// otherwise (`PROTOCOL.md §5`).
    fn learn_address(&mut self, key: Key, data: &[u8]) {
        let Some(address) = <[u8; 32]>::try_from(data)
            .ok()
            .and_then(|bytes| Address::parse(bytes).ok())
            .filter(|address| address.peer_id() == key.0)
        else {
            return;
        };
        if let Some(session) = self.sessions.get_mut(&key) {
            session.address = Some(address);
        }
    }

    fn deliver<'a>(
        &mut self,
        key: Key,
        inner_type: u8,
        data: &'a [u8],
        arrival: Arrival<'_>,
        out: &mut [u8],
    ) -> Output<'a, Hop> {
        let Arrival {
            connected,
            relayed,
            source,
            now,
        } = arrival;
        let connected_event = || {
            if connected {
                Output::Event(Event::Connected {
                    peer: key.0,
                    context: key.1,
                })
            } else {
                Output::Nothing
            }
        };
        match (inner_type, data) {
            (inner::DATAGRAM, data) => {
                if let Some(session) = self.sessions.get_mut(&key) {
                    session.last_received_data = Some(now);
                }
                Output::Event(Event::Datagram {
                    peer: key.0,
                    context: key.1,
                    data,
                    connected,
                    relayed,
                })
            }
            (inner::STREAM_DATA | inner::STREAM_ACK, data) => {
                let kind = if inner_type == inner::STREAM_DATA {
                    if let Some(session) = self.sessions.get_mut(&key) {
                        session.last_received_data = Some(now);
                    }
                    FrameKind::Data
                } else {
                    FrameKind::Ack
                };
                Output::Event(Event::Frame {
                    peer: key.0,
                    context: key.1,
                    kind,
                    data,
                    connected,
                    relayed,
                })
            }
            (inner::CANDIDATES, data) => {
                self.accept_candidates(key, data, now);
                connected_event()
            }
            (inner::PROBE, data) => match self.answer_probe(key, data, source, now, out) {
                Some(len) => Output::Transmit {
                    to: Hop::Source,
                    len,
                },
                None => connected_event(),
            },
            (inner::ANSWER, data) => {
                self.take_answer(key, data, source, now);
                connected_event()
            }
            (inner::ADDRESS, data) => {
                self.learn_address(key, data);
                connected_event()
            }
            (inner::CLOSE, &[lo, hi]) if u16::from_le_bytes([lo, hi]) != 0 => {
                self.remove_session(key);
                Output::Event(Event::Closed {
                    peer: key.0,
                    context: key.1,
                    code: u16::from_le_bytes([lo, hi]),
                    by_peer: true,
                })
            }
            // A keepalive, a malformed close or keepalive, or a reserved type:
            // accepted for anti-replay, content ignored.
            _ => connected_event(),
        }
    }

    /// Sends a datagram to `target` in `context`, at `now`, over a path that
    /// takes packets of at most `path_max` bytes. `out` must hold at least
    /// [`FIRST_CONTACT_LEN`](crate::handshake::FIRST_CONTACT_LEN) bytes, and
    /// the datagram's packet.
    ///
    /// # Errors
    ///
    /// A [`SendError`] naming why nothing was sent or queued.
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs: target, data, path, time, policy, entropy, buffer"
    )]
    pub fn send(
        &mut self,
        target: Target<'_>,
        context: &[u8],
        data: &[u8],
        path_max: usize,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<Output<'static>, SendError> {
        if self.relay.is_some() && context == crate::relay::CONTEXT {
            return Err(SendError::ReservedContext);
        }
        if self.responder.identity().is_none() {
            return Err(SendError::NotStarted);
        }
        if let Target::Address(address) = target
            && !self.has_path(&address.peer_id(), now)
        {
            return Err(SendError::NoPath);
        }
        let mut policy = self.aware(policy);
        let output = self.send_inner(
            target,
            context,
            data,
            path_max,
            now,
            &mut policy,
            entropy,
            out,
        )?;
        Ok(self.finish(output, Answer::Direct, now, &mut policy, entropy, out))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs: target, data, path, time, policy, entropy, buffer"
    )]
    fn send_inner(
        &mut self,
        target: Target<'_>,
        context: &[u8],
        data: &[u8],
        path_max: usize,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<Output<'static, Hop>, SendError> {
        let packet = OVERHEAD + data.len();
        if packet > path_max {
            return Err(SendError::TooLarge {
                packet,
                path: path_max,
            });
        }
        let context = Context::new(context).map_err(SendError::ContextTooLong)?;
        self.expire(now);
        let (peer, address, at) = match target {
            Target::Address(address) => (address.peer_id(), Some(*address), None),
            Target::Peer(peer) => (peer, None, None),
            Target::AddressAt(address, source) => {
                let at = Source::Direct(source)
                    .key()
                    .ok_or(SendError::SourceTooLong { len: source.len() })?;
                (address.peer_id(), Some(*address), Some(at))
            }
        };
        let key = (peer, context);
        // A dial in progress, or its upgrade: the keys are coming.
        let dialling = self.dials.get(&key).is_some() || self.upgrades.get(&key).is_some();

        if let Some(session) = self.sessions.get_mut(&key) {
            if address.is_some() {
                session.address = address;
            }
            let live = session.current.as_ref().is_some_and(|pair| pair.live(now));
            if live && self.queues.is_empty(&key) {
                return self.seal_live(key, inner::DATAGRAM, data, now, out);
            }
        }

        // No live keys, or a queue to keep in order: queue it, and dial; or,
        // when the peer's own handshake is pending here, wait for it to be
        // confirmed rather than cross it with a dial.
        let known = self.sessions.get(&key).and_then(|session| session.address);
        let live = self
            .sessions
            .get(&key)
            .and_then(|session| session.current.as_ref())
            .is_some_and(|pair| pair.live(now));
        let pending = self.responder.pending_in(&peer, &context);
        let Some(address) = address.or(known) else {
            // Keys, or a handshake about to give them: the queue drains
            // without a dial.
            if !pending && !live && !dialling {
                return Err(SendError::AddressUnknown);
            }
            self.session_for(key, now).ok_or(SendError::Capacity)?;
            self.queues.push(key, data).map_err(SendError::QueueFull)?;
            return Ok(Output::Nothing);
        };
        let session = self.session_for(key, now).ok_or(SendError::Capacity)?;
        session.address = Some(address);
        if at.is_some() && !live {
            // Reopened where the caller knows the peer is.
            session.last_source = at;
        }
        let live = session.current.as_ref().is_some_and(|pair| pair.live(now));
        self.queues.push(key, data).map_err(SendError::QueueFull)?;
        if dialling || pending || live {
            return Ok(Output::Nothing);
        }
        self.start_dial(key, &address, false, now, policy, entropy, out)
            .map(|len| Output::Transmit {
                to: Hop::Peer {
                    peer,
                    last_source: self
                        .sessions
                        .get(&key)
                        .and_then(|s| direct::route_source(peer, s, now, self.relay.is_some())),
                    attempt: Some(0),
                },
                len,
            })
    }

    /// Seals `data` as `inner_type` under the live keys of `key`'s session,
    /// for the session's current path: what a datagram and a stream frame
    /// share. [`SendError::NoKeys`] when the session has no live keys.
    fn seal_live(
        &mut self,
        key: Key,
        inner_type: u8,
        data: &[u8],
        now: Instant,
        out: &mut [u8],
    ) -> Result<Output<'static, Hop>, SendError> {
        let (peer, _) = key;
        let dialling = self.dials.get(&key).is_some();
        let relayed = self.relay.is_some();
        let Some(session) = self.sessions.get_mut(&key) else {
            return Err(SendError::NoKeys);
        };
        if !session.current.as_ref().is_some_and(|pair| pair.live(now)) {
            return Err(SendError::NoKeys);
        }
        direct::note_use(&mut session.paths, now);
        let to = Hop::Peer {
            peer,
            last_source: direct::route_source(peer, session, now, relayed),
            attempt: None,
        };
        let Some(pair) = session.current.as_mut() else {
            return Err(SendError::NoKeys);
        };
        let len = transport::seal(
            &pair.send,
            pair.remote_index,
            pair.next_counter,
            inner_type,
            data,
            out,
        )
        .map_err(|_| SendError::TooLarge {
            packet: OVERHEAD + data.len(),
            path: out.len(),
        })?;
        pair.next_counter += 1;
        if pair.wants_rekey(now) && session.address.is_some() && !dialling {
            session.rekey = true;
        }
        session.confirm = false;
        session.last_sent = Some(now);
        Ok(Output::Transmit { to, len })
    }

    /// Sends a stream frame (`PROTOCOL.md §8`) to `peer` in
    /// `context`, at `now`: one transport packet of inner type
    /// `kind.inner_type()`, under the session's current keys and on its
    /// current path, as a datagram would go. The core does not read `frame`.
    ///
    /// A frame is never queued and never starts a handshake: on a session
    /// without live keys it is refused with [`SendError::NoKeys`], and the
    /// stream layer reopens the session through [`Endpoint::connect`].
    ///
    /// # Errors
    ///
    /// [`SendError::TooLarge`] when the packet would exceed
    /// [`MAX_CARRIED`](crate::relay::MAX_CARRIED), the longest packet every
    /// path takes; [`SendError::NoKeys`]; [`SendError::ContextTooLong`];
    /// [`SendError::ReservedContext`] for the relay's context.
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs: peer, frame, time, policy, entropy, buffer"
    )]
    pub fn send_frame(
        &mut self,
        peer: PeerId,
        context: &[u8],
        kind: FrameKind,
        frame: &[u8],
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<Output<'static>, SendError> {
        if self.relay.is_some() && context == crate::relay::CONTEXT {
            return Err(SendError::ReservedContext);
        }
        if self.responder.identity().is_none() {
            return Err(SendError::NotStarted);
        }
        let packet = OVERHEAD + frame.len();
        if packet > crate::relay::MAX_CARRIED {
            return Err(SendError::TooLarge {
                packet,
                path: crate::relay::MAX_CARRIED,
            });
        }
        let context = Context::new(context).map_err(SendError::ContextTooLong)?;
        self.expire(now);
        let mut policy = self.aware(policy);
        let output = self.seal_live((peer, context), kind.inner_type(), frame, now, out)?;
        Ok(self.finish(output, Answer::Direct, now, &mut policy, entropy, out))
    }

    /// Opens a session with `address` in `context` without sending data: the
    /// handshake's confirmation is a keepalive. Does nothing if the session
    /// already has keys or is being dialled.
    ///
    /// # Errors
    ///
    /// [`SendError::ContextTooLong`] or [`SendError::Capacity`].
    pub fn connect(
        &mut self,
        address: &Address,
        context: &[u8],
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<Output<'static>, SendError> {
        if self.relay.is_some() && context == crate::relay::CONTEXT {
            return Err(SendError::ReservedContext);
        }
        if self.responder.identity().is_none() {
            return Err(SendError::NotStarted);
        }
        if !self.has_path(&address.peer_id(), now) {
            return Err(SendError::NoPath);
        }
        let mut policy = self.aware(policy);
        let output = self.connect_inner(address, context, now, &mut policy, entropy, out)?;
        Ok(self.finish(output, Answer::Direct, now, &mut policy, entropy, out))
    }

    fn connect_inner(
        &mut self,
        address: &Address,
        context: &[u8],
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<Output<'static, Hop>, SendError> {
        let context = Context::new(context).map_err(SendError::ContextTooLong)?;
        self.expire(now);
        let key = (address.peer_id(), context);
        if self.dials.get(&key).is_some()
            || self.upgrades.get(&key).is_some()
            || self.is_live(&key.0, context.as_bytes(), now)
        {
            return Ok(Output::Nothing);
        }
        let session = self.session_for(key, now).ok_or(SendError::Capacity)?;
        session.address = Some(*address);
        let len = self.start_dial(key, address, false, now, policy, entropy, out)?;
        Ok(Output::Transmit {
            to: Hop::Peer {
                peer: key.0,
                last_source: self
                    .sessions
                    .get(&key)
                    .and_then(|s| direct::route_source(key.0, s, now, self.relay.is_some())),
                attempt: Some(0),
            },
            len,
        })
    }

    /// Starts a dial for `key`. Its first contacts carry nothing but the
    /// handshake: what is queued leaves under the session's keys
    /// (`PROTOCOL.md §3`).
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs of a dial, and its kind"
    )]
    fn start_dial(
        &mut self,
        key: Key,
        address: &Address,
        renewal: bool,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<usize, SendError> {
        if self.responder.identity().is_none() {
            return Err(SendError::NotStarted);
        }
        // A dial made again replaces the one before, its indices freed.
        self.remove_dial(key);
        let psk = policy.psk(&key.0, key.1.as_bytes());
        // A context bound to the peer names how the upgrade authenticates it;
        // otherwise the application does, for every dial.
        let mut pq = match self.responder.access(&key.1) {
            Some(Access::Bound { peer, pq }) if peer == key.0 => pq,
            _ => policy.pq(&key.0, key.1.as_bytes()),
        };
        // A renewal is chained to the session by its resumption secret; a
        // session without one opens anew. Answered as an opening, a renewal
        // of a session that authenticated the peer by its static key requires
        // the same key (`PROTOCOL.md §3`).
        let session = self.sessions.get(&key).filter(|_| renewal);
        let mut chained = session
            .and_then(|session| session.resumption.as_ref())
            .map(|resumption| resumption.psk(&psk.unwrap_or(crate::handshake::NO_PSK)));
        if chained.is_some()
            && let Some(hash) = session.and_then(|session| session.peer_pq_hash)
        {
            pq = crate::pq::BoundPq::ExpectedHash(hash);
        }
        if !Dial::fits(out.len()) {
            return Err(SendError::Capacity);
        }
        let identity = self.responder.identity().ok_or(SendError::NotStarted)?;
        // The last free dial is the pinned relay's while its session has no
        // live keys and is not being dialled (`PROTOCOL.md §6`). With keys,
        // the relay session needs a dial only to renew, which its next send
        // starts again if none is free.
        let relay = self.relay.as_ref().map(RelayClient::key);
        let relay_needs_a_dial = relay.is_some_and(|relay| {
            relay != key
                && self.dials.get(&relay).is_none()
                && !self.sessions.get(&relay).is_some_and(|session| {
                    session.current.as_ref().is_some_and(|pair| pair.live(now))
                })
        });
        if let Some(capacity) = self.dials.capacity()
            && relay_needs_a_dial
            && self.dials.len() + 1 >= capacity
        {
            return Err(SendError::Capacity);
        }
        // Made where it is kept: a dial never crosses the stack.
        let dial = self
            .dials
            .insert_empty(key)
            .map_err(|_| SendError::Capacity)?;
        dial.open(address, key.1, psk, chained, now);
        if let Some(chained) = chained.as_mut() {
            zeroize::Zeroize::zeroize(chained);
        }
        dial.set_pq(pq);
        let len = dial.first_attempt(identity, now, entropy, out);
        if C::INDEXED {
            for index in dial.attempt_indices() {
                // Unbounded: an index always finds room.
                let _ = self.indices.insert(index, Owner::Dial(key.0, key.1));
            }
        }
        self.peer_session_opening(&key, now);
        self.sessions.touch(&key);
        Ok(len)
    }

    /// Closes the session with `peer` in `context`, sending one authenticated
    /// close with `code` if it has keys. The code must not be 0.
    pub fn close(
        &mut self,
        peer: PeerId,
        context: &[u8],
        code: u16,
        now: Instant,
        out: &mut [u8],
    ) -> Output<'static> {
        if self.relay.is_some() && context == crate::relay::CONTEXT {
            return Output::Nothing;
        }
        // A close is a packet or nothing; it raises no event.
        let Output::Transmit { to, len } = self.close_inner(peer, context, code, now, out) else {
            return Output::Nothing;
        };
        // A close to a peer heard through the relay goes through the relay,
        // while the relay session has keys: a close never opens one.
        match self.route_live(to, len, now, out) {
            Some((to, len)) => {
                self.note_sent(to, now);
                Output::Transmit { to, len }
            }
            None => Output::Nothing,
        }
    }

    fn close_inner(
        &mut self,
        peer: PeerId,
        context: &[u8],
        code: u16,
        now: Instant,
        out: &mut [u8],
    ) -> Output<'static, Hop> {
        let Ok(context) = Context::new(context) else {
            return Output::Nothing;
        };
        let key = (peer, context);
        self.remove_dial(key);
        let Some(session) = self.sessions.get_mut(&key) else {
            return Output::Nothing;
        };
        let to = Hop::Peer {
            peer,
            last_source: direct::route_source(peer, session, now, self.relay.is_some()),
            attempt: None,
        };
        let sealed = session
            .current
            .as_mut()
            .filter(|pair| pair.live(now))
            .and_then(|pair| {
                let len = transport::seal(
                    &pair.send,
                    pair.remote_index,
                    pair.next_counter,
                    inner::CLOSE,
                    &code.max(1).to_le_bytes(),
                    out,
                )
                .ok()?;
                pair.next_counter += 1;
                Some(len)
            });
        self.remove_session(key);
        match sealed {
            Some(len) => Output::Transmit { to, len },
            None => Output::Nothing,
        }
    }

    /// Revokes `peer`: closes every session with it, in every context (the
    /// closes leave through [`Self::poll`]), and discards its dials, pending
    /// handshakes and queued datagrams.
    pub fn close_peer(&mut self, peer: PeerId, code: u16) {
        let queues = &mut self.queues;
        self.sessions.retain(|(p, in_context), session| {
            if *p == peer {
                session.closing = Some(code.max(1));
                queues.clear(&(*p, *in_context));
            }
            true
        });
        let indices = &mut self.indices;
        self.dials.retain(|(p, _), dial| {
            if *p == peer {
                for index in dial.attempt_indices() {
                    indices.remove(&index);
                }
                false
            } else {
                true
            }
        });
        self.responder.discard_peer(&peer);
    }

    /// Turns the passive keepalive on or off for the session with `peer` in
    /// `context`, in place of its context's default, for the session's life:
    /// the next session takes the default again ([`Settings`]).
    ///
    /// # Errors
    ///
    /// [`NoSession`] when the endpoint holds no session with `peer` in
    /// `context`; nothing changes.
    pub fn set_passive_keepalive(
        &mut self,
        peer: PeerId,
        context: &[u8],
        on: bool,
    ) -> Result<(), NoSession> {
        let session = Context::new(context)
            .ok()
            .and_then(|context| self.sessions.get_mut(&(peer, context)))
            .ok_or(NoSession)?;
        session.passive_keepalive = on;
        Ok(())
    }

    /// Holds the session with `peer` in `context`, or releases it, for the
    /// session's life: a held session is never closed to make room for
    /// another (`PROTOCOL.md §5`), whatever its activity. It still goes
    /// dormant when its keys expire, and is forgotten then with its hold: an
    /// application that keeps a peer holds the session again once it reopens.
    /// A hold sends nothing and sets no deadline.
    ///
    /// # Errors
    ///
    /// [`NoSession`] when the endpoint holds no session with `peer` in
    /// `context`; nothing changes.
    pub fn hold(&mut self, peer: PeerId, context: &[u8], held: bool) -> Result<(), NoSession> {
        let session = Context::new(context)
            .ok()
            .and_then(|context| self.sessions.get_mut(&(peer, context)))
            .ok_or(NoSession)?;
        session.held = held;
        Ok(())
    }

    /// Vouches for the session with `peer` in `context`: the application
    /// verified the peer behind `binding`, the session's channel binding
    /// ([`Self::channel_binding`]), as it does under
    /// [`BoundPq::VerifyUpperLayer`](crate::pq::BoundPq::VerifyUpperLayer).
    /// A vouched session keeps its slot against a newcomer for
    /// [`MIN_STAY`], counted once from its first vouch, and one opened under
    /// `VerifyUpperLayer` is not closed for want of a vouch
    /// (`PROTOCOL.md §5`). Returns whether the session is vouched for: a
    /// vouch for a binding that is not the current session's, a late one for
    /// a session gone or reopened, changes nothing. Sends nothing.
    pub fn vouch(
        &mut self,
        peer: &PeerId,
        context: &[u8],
        binding: &ChannelBinding,
        now: Instant,
    ) -> bool {
        let Some(session) = Context::new(context)
            .ok()
            .and_then(|context| self.sessions.get_mut(&(*peer, context)))
        else {
            return false;
        };
        if session.binding.as_ref() != Some(binding) {
            return false;
        }
        session.vouched_at.get_or_insert(now);
        session.vouch_by = None;
        true
    }

    /// Whether the session with `peer` in `context` is vouched for
    /// ([`Self::vouch`]).
    #[must_use]
    pub fn is_vouched(&self, peer: &PeerId, context: &[u8]) -> bool {
        Context::new(context)
            .ok()
            .and_then(|context| self.sessions.get(&(*peer, context)))
            .is_some_and(|session| session.vouched_at.is_some())
    }

    /// Whether the session with `peer` in `context` waits for the
    /// application's vouch: opened under
    /// [`BoundPq::VerifyUpperLayer`](crate::pq::BoundPq::VerifyUpperLayer)
    /// and not vouched for yet. Until it is, a stream layer sends into it
    /// nothing carried from an earlier session (`PROTOCOL.md §8`).
    ///
    /// Meanwhile, who sent what arrives on the session is authenticated
    /// only classically, and under threat B may be an impostor: the
    /// application uses it only for its own verification, and treats none
    /// of it as the peer's data until it has vouched. Datagrams and stream
    /// messages are delivered all the same.
    #[must_use]
    pub fn awaits_vouch(&self, peer: &PeerId, context: &[u8]) -> bool {
        Context::new(context)
            .ok()
            .and_then(|context| self.sessions.get(&(*peer, context)))
            .is_some_and(|session| session.vouched_at.is_none() && session.vouch_by.is_some())
    }

    /// Does what is due at `now`: dial retries and failures, confirmations,
    /// rekeys, queued datagrams, closes, passive keepalives. Call until it says
    /// [`Poll::Wait`] or [`Poll::Idle`].
    pub fn poll(
        &mut self,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Poll {
        if self.responder.identity().is_none() {
            return Poll::Idle;
        }
        let mut policy = self.aware(policy);
        self.poll_routed(now, &mut policy, entropy, out)
    }

    fn poll_inner(
        &mut self,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Poll<Hop> {
        self.expire(now);

        // A session whose keys expired: the application is told, once, and
        // the session is forgotten if nothing is in progress.
        // A renewal in flight holds it back: completed, the session goes on.
        let mut idle = None;
        let (dials, responder, upgrades) = (&self.dials, &self.responder, &self.upgrades);
        let idles = |key: &Key, session: &SessionOf<C>| {
            session.connected
                && session.dormant()
                && !dials.get(key).is_some_and(Dial::is_renewal)
                && !responder.renewal_pending(&key.0, &key.1)
                && upgrades.get(key).is_none()
        };
        self.sessions.for_each_ready(|key, session| {
            if idle.is_none() && idles(key, session) {
                idle = Some(*key);
            }
        });
        #[cfg(any(test, feature = "testing"))]
        if self.check_index {
            let mut walk = false;
            self.sessions
                .for_each(|key, session| walk |= idles(key, session));
            assert_eq!(
                idle.is_some(),
                walk,
                "the index and a walk find idle sessions"
            );
        }
        if let Some(key) = idle {
            if let Some(session) = self.sessions.get_mut(&key) {
                session.end_life();
            }
            self.expire(now);
            return Poll::Event(Event::Idle {
                peer: key.0,
                context: key.1,
            });
        }

        // A session closed to make room: its close, then its event.
        let oldest = self.farewells.first().map(|(seq, _)| *seq);
        if let Some(seq) = oldest
            && let Some(farewell) = self.farewells.get_mut(&seq)
        {
            if !farewell.sent {
                farewell.sent = true;
                let len = usize::from(farewell.len);
                if let (Some(field), Some(close)) = (out.get_mut(..len), farewell.close.get(..len))
                    && len > 0
                {
                    field.copy_from_slice(close);
                    return Poll::Transmit {
                        to: Hop::Peer {
                            peer: farewell.peer,
                            last_source: farewell.last_source.into(),
                            attempt: None,
                        },
                        len,
                    };
                }
            }
            let (peer, context, code) = (farewell.peer, farewell.context, farewell.code);
            self.farewells.discard(&seq);
            return Poll::Event(Event::Closed {
                peer,
                context,
                code,
                by_peer: false,
            });
        }

        // Dials whose next step is due.
        let mut due_dial = None;
        self.dials.for_each(|key, dial| {
            if due_dial.is_none() && dial.next_due().is_some_and(|due| due <= now) {
                due_dial = Some(*key);
            }
        });
        if let Some(key) = due_dial
            && let Some(identity) = self.responder.identity()
            && let Some(dial) = self.dials.get_mut(&key)
        {
            let replaced = dial.index_replaced_next();
            match dial.poll(identity, now, entropy, out) {
                DialPoll::Send(len) => {
                    // The attempt took the place of the oldest one kept,
                    // whose index no response can name any more.
                    if C::INDEXED
                        && let Some(index) = replaced
                    {
                        self.indices.remove(&index);
                    }
                    let mut indices = [0 as Index; crate::handshake::ATTEMPTS_KEPT];
                    let mut count = 0;
                    for (slot, index) in indices.iter_mut().zip(dial.attempt_indices()) {
                        *slot = index;
                        count += 1;
                    }
                    if C::INDEXED {
                        for index in indices.iter().take(count) {
                            // Unbounded: an index always finds room.
                            let _ = self.indices.insert(*index, Owner::Dial(key.0, key.1));
                        }
                    }
                    let last_source = self
                        .sessions
                        .get(&key)
                        .and_then(|s| direct::route_source(key.0, s, now, self.relay.is_some()));
                    return Poll::Transmit {
                        to: Hop::Peer {
                            peer: key.0,
                            last_source,
                            attempt: Some(count.saturating_sub(1)),
                        },
                        len,
                    };
                }
                DialPoll::Failed(error) => return Poll::Event(self.dial_failed(key, error)),
                DialPoll::Wait(_) => {}
            }
        }

        // Upgrades with something to do: each step changes the upgrade, so
        // the loop ends. A step that ends an upgrade touches its session,
        // looked at again before the sessions below.
        let mut stepped = false;
        loop {
            let (relay, link_ready, sessions) = (&self.relay, !self.link_busy, &self.sessions);
            let due_upgrade = self.upgrades.next_due(now, |key, upgrade| {
                let Maybe::Some(upgrade) = upgrade else {
                    return Due::Waits;
                };
                let to = upgrade_hop(relay.is_some(), sessions, *key, upgrade.is_responder(), now);
                let busy = waits_for_link(relay.as_ref(), link_ready, *key, &to, now);
                if upgrade.step(now, busy) != crate::upgrade::Step::Wait {
                    Due::Acts
                } else if busy && upgrade.step(now, false) != crate::upgrade::Step::Wait {
                    Due::Held
                } else {
                    Due::Waits
                }
            });
            let Some(key) = due_upgrade else {
                break;
            };
            stepped = true;
            if let Some(poll) = self.upgrade_step(key, now, out) {
                return poll;
            }
        }
        if stepped {
            self.expire(now);
        }

        // Sessions with something to send now.
        let mut due_session = None;
        let (dials, queues, upgrades) = (&self.dials, &self.queues, &self.upgrades);
        let generation = self.own.owed_generation();
        // The ready sessions with nothing to do leave the set; one whose
        // renewal holds back its idle stays until the renewal ends.
        self.sessions.retain_ready(|key, session| {
            let upgrading = upgrades.get(key).is_some();
            let wants = wants(
                key,
                session,
                now,
                generation,
                dials,
                !queues.is_empty(key),
                upgrading,
            );
            if wants && due_session.is_none() {
                due_session = Some(*key);
            }
            wants || (session.connected && session.dormant())
        });
        #[cfg(any(test, feature = "testing"))]
        if self.check_index {
            let mut walk = false;
            self.sessions.for_each(|key, session| {
                let upgrading = upgrades.get(key).is_some();
                walk |= wants(
                    key,
                    session,
                    now,
                    generation,
                    dials,
                    !queues.is_empty(key),
                    upgrading,
                );
            });
            assert_eq!(
                due_session.is_some(),
                walk,
                "the index and a walk find sessions with something to do"
            );
        }
        if let Some(key) = due_session
            && let Some(result) = self.session_step(key, now, policy, entropy, out)
        {
            return result;
        }

        self.expire(now);
        self.responder.expire(now);
        match self.next_deadline() {
            Some(deadline) => Poll::Wait(deadline),
            None => Poll::Idle,
        }
    }

    fn session_step(
        &mut self,
        key: Key,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> Option<Poll<Hop>> {
        let session = self.sessions.get_mut(&key)?;
        let to = Hop::Peer {
            peer: key.0,
            last_source: direct::route_source(key.0, session, now, self.relay.is_some()),
            attempt: None,
        };
        let live = session.current.as_ref().is_some_and(|pair| pair.live(now));

        // Opened under `VerifyUpperLayer` and never vouched for: closed, and
        // the application told, once a farewell has room.
        if session.closing.is_none()
            && session.vouched_at.is_none()
            && session.vouch_by.is_some_and(|by| now >= by)
            && self.farewell_free()
        {
            self.evict(key, CLOSE_NOT_VOUCHED, now);
            return Some(Poll::Wait(now));
        }
        let session = self.sessions.get_mut(&key)?;

        if let Some(code) = session.closing {
            let sealed = session.current.as_mut().filter(|_| live).and_then(|pair| {
                let len = transport::seal(
                    &pair.send,
                    pair.remote_index,
                    pair.next_counter,
                    inner::CLOSE,
                    &code.to_le_bytes(),
                    out,
                )
                .ok()?;
                pair.next_counter += 1;
                Some(len)
            });
            self.remove_session(key);
            return Some(match sealed {
                Some(len) => Poll::Transmit { to, len },
                None => Poll::Event(Event::Closed {
                    peer: key.0,
                    context: key.1,
                    code,
                    by_peer: false,
                }),
            });
        }

        // A renewal waits for the upgrade in flight to end.
        if session.rekey && self.upgrades.get(&key).is_none() {
            session.rekey = false;
            if let (true, Some(address)) = (self.dials.get(&key).is_none(), session.address) {
                let to = Hop::Peer {
                    peer: key.0,
                    last_source: direct::route_source(key.0, session, now, self.relay.is_some()),
                    attempt: Some(0),
                };
                return self
                    .start_dial(key, &address, true, now, policy, entropy, out)
                    .ok()
                    .map(|len| Poll::Transmit { to, len });
            }
        }

        if let Some(poll) = self.address_step(key, now, out) {
            return Some(poll);
        }

        let generation = self.own.owed_generation();
        let mut list = [0u8; crate::paths::MAX_CANDIDATES_LEN];
        let list_len = crate::paths::encode_candidates(
            self.own.list.generation,
            self.own.list.as_slice(),
            &mut list,
        )
        .unwrap_or(0);
        let session = self.sessions.get_mut(&key)?;
        // Perhaps it was this endpoint's public address that was missing: the
        // relay's report of it lost, while UDP to the relay works.
        if direct::finish_attempt(&mut session.paths, now) && self.relay_udp_proven(now) {
            self.ask_relay(now);
        }
        let session = self.sessions.get_mut(&key)?;
        if live && candidates_owed(&key, session, generation) {
            let pair = session.current.as_mut()?;
            let len = transport::seal(
                &pair.send,
                pair.remote_index,
                pair.next_counter,
                inner::CANDIDATES,
                list.get(..list_len).unwrap_or_default(),
                out,
            )
            .ok()?;
            pair.next_counter += 1;
            session.paths.sent = generation;
            session.paths.exchanged = true;
            session.confirm = false;
            session.last_sent = Some(now);
            return Some(Poll::Transmit { to, len });
        }

        if let Some(poll) = self.path_step(key, now, entropy, out) {
            return Some(poll);
        }

        let queued = !self.queues.is_empty(&key);
        let session = self.sessions.get_mut(&key)?;
        let owed = session.confirm
            || queued
            || session
                .passive_keepalive_due()
                .is_some_and(|due| due <= now);
        if !owed {
            return None;
        }
        if queued {
            direct::note_use(&mut session.paths, now);
        }
        let to = Hop::Peer {
            peer: key.0,
            last_source: direct::route_source(key.0, session, now, self.relay.is_some()),
            attempt: None,
        };
        let pair = session.current.as_mut().filter(|pair| pair.live(now))?;
        let (inner_type, data): (u8, &[u8]) = match self.queues.front(&key) {
            Some(datagram) => (inner::DATAGRAM, datagram),
            None => (inner::KEEPALIVE, &[]),
        };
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
        session.confirm = false;
        session.last_sent = Some(now);
        if inner_type == inner::DATAGRAM {
            self.queues.pop(&key);
        }
        Some(Poll::Transmit { to, len })
    }

    /// The next instant anything is due, or `None` when nothing ever is.
    fn next_deadline(&self) -> Option<Instant> {
        if self.farewells.len() > 0 {
            return Some(Instant::from_millis(0));
        }
        let mut next: Option<Instant> = self.responder.next_deadline();
        let mut consider = |at: Instant| {
            next = Some(next.map_or(at, |n| n.min(at)));
        };
        self.dials.for_each(|_, dial| {
            if let Some(due) = dial.next_due() {
                consider(due);
            }
        });
        if let Some(due) = self.sessions.next_deadline() {
            consider(due);
        }
        if let Some(due) = self.upgrades.next_deadline() {
            consider(due);
        }
        if let Some(due) = self.relay.as_ref().and_then(RelayClient::next_due) {
            consider(due);
        }
        if let Some(due) = self.fan_deadline() {
            consider(due);
        }
        #[cfg(any(test, feature = "testing"))]
        if self.check_index {
            self.upgrades.check();
            let mut walk: Option<Instant> = None;
            self.sessions.for_each(|_, session| {
                if let Some(due) = session_deadline(session) {
                    walk = Some(walk.map_or(due, |w| w.min(due)));
                }
            });
            assert_eq!(
                walk,
                self.sessions.next_deadline(),
                "the index and a walk find the next deadline"
            );
        }
        next
    }

    /// Brings the index up to `now`, for the sessions touched and those whose
    /// deadline came: deletes expired key pairs. A session left without keys
    /// stays, dormant: costs no traffic and no deadline. Once the application
    /// was told it went idle, it is forgotten, unless something is in
    /// progress: a dial, a queued datagram, a close (`PROTOCOL.md §5`). The
    /// endpoint thus holds the sessions in use, whatever the peers it met.
    fn expire(&mut self, now: Instant) {
        let (indices, remotes) = (&mut self.indices, &mut self.remotes);
        let (dials, queues, upgrades) = (&self.dials, &self.queues, &self.upgrades);
        let generation = self.own.owed_generation();
        self.sessions.refresh(now, |key, session| {
            let remote = session.current.as_ref().map(|pair| pair.remote_index);
            for index in session.expire(now).into_iter().flatten() {
                if C::INDEXED {
                    indices.remove(&index);
                }
            }
            if C::INDEXED
                && session.current.is_none()
                && let Some(remote) = remote
            {
                remotes.remove(&remote);
            }
            let upgrading = upgrades.get(key).is_some();
            look(
                key,
                session,
                now,
                generation,
                dials,
                !queues.is_empty(key),
                upgrading,
            )
        });
        #[cfg(any(test, feature = "testing"))]
        if self.check_index {
            self.sessions.check(now, |key, session| {
                let upgrading = upgrades.get(key).is_some();
                look(
                    key,
                    session,
                    now,
                    generation,
                    dials,
                    !queues.is_empty(key),
                    upgrading,
                )
            });
        }
    }

    /// The room for `key`'s session at `now`, as [`room`] says.
    fn room(&self, key: &Key, now: Instant) -> Room {
        room::<C>(
            &self.sessions,
            &self.dials,
            &self.upgrades,
            &self.queues,
            self.relay.as_ref().map(RelayClient::key),
            self.farewell_free(),
            key,
            now,
            || 0,
        )
    }

    /// Whether an eviction's close can wait for a poll.
    fn farewell_free(&self) -> bool {
        self.farewells
            .capacity()
            .is_none_or(|capacity| self.farewells.len() < capacity)
    }

    /// Closes `victim` with `code`, to make room or for want of a vouch: its
    /// close is sealed now, under its live keys if it has any, and leaves
    /// with the next poll, which then tells the application
    /// (`PROTOCOL.md §5`).
    fn evict(&mut self, victim: Key, code: u16, now: Instant) {
        let mut close = [0u8; FAREWELL_LEN];
        let mut len = 0;
        let mut last_source = None;
        let relayed = self.relay.is_some();
        if let Some(session) = self.sessions.get_mut(&victim) {
            last_source = direct::route_source(victim.0, session, now, relayed);
            if let Some(pair) = session.current.as_mut().filter(|pair| pair.live(now))
                && let Ok(sealed) = transport::seal(
                    &pair.send,
                    pair.remote_index,
                    pair.next_counter,
                    inner::CLOSE,
                    &code.to_le_bytes(),
                    &mut close,
                )
            {
                pair.next_counter += 1;
                len = sealed;
            }
        }
        self.remove_session(victim);
        let seq = self.farewell_seq;
        self.farewell_seq += 1;
        // Room was checked by `room`: a farewell is free.
        let _ = self.farewells.insert(
            seq,
            Farewell {
                peer: victim.0,
                context: victim.1,
                close,
                len: u8::try_from(len).unwrap_or(0),
                last_source: last_source.into(),
                sent: false,
                code,
            },
        );
    }

    /// The session for `key`, created if needed, closing an idle session to
    /// make room when the table is full ([`room`]); `None` when there is no
    /// room.
    fn session_for(&mut self, key: Key, now: Instant) -> Option<&mut SessionOf<C>> {
        match self.room(&key, now) {
            Room::Held => return self.sessions.get_mut(&key),
            Room::Free => {}
            Room::Evict(victim) => self.evict(victim, CLOSE_TO_MAKE_ROOM, now),
            Room::Full(_) => return None,
        }
        let passive_keepalive = self.settings_of(&key.1).passive_keepalive;
        // Made where it is kept: a session never crosses the stack.
        let session = self.sessions.insert_empty(key)?;
        session.passive_keepalive = passive_keepalive;
        Some(session)
    }

    fn remove_session(&mut self, key: Key) {
        self.remove_upgrade(key);
        if let Some(session) = self.sessions.get(&key) {
            for pair in [session.current.as_ref(), session.previous.as_ref()]
                .into_iter()
                .flatten()
            {
                self.indices.remove(&pair.local_index);
            }
            if let Some(pair) = session.current.as_ref() {
                self.remotes.remove(&pair.remote_index);
            }
        }
        // Dropped where it is kept.
        self.sessions.discard(&key);
        self.queues.clear(&key);
        self.remove_dial(key);
    }

    /// Records that `key`'s current pair is now received by the peer under
    /// `remote`, in place of `replaced`: what finds the session an
    /// unknown-index signal names, on a profile that keeps indices.
    fn track_remote(&mut self, key: Key, replaced: Option<Index>, remote: Index) {
        if let Some(replaced) = replaced {
            self.remotes.remove(&replaced);
        }
        // Unbounded: an index always finds room.
        let _ = self.remotes.insert(remote, Owner::Session(key.0, key.1));
    }

    /// The renewal a signal started was refused: the peer holds no keys for
    /// the session and will not take new ones, so this side drops its own,
    /// once, without an idle event (`PROTOCOL.md §5`).
    fn drop_signalled_keys(&mut self, key: Key) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        if core::mem::take(&mut session.signalled) {
            self.end_keys(key);
        }
    }

    /// Ends `key`'s session's keys, and what it knew with them.
    fn end_keys(&mut self, key: Key) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let pairs = [session.current.take(), session.previous.take()];
        session.end_life();
        for pair in pairs.into_iter().flatten() {
            self.indices.remove(&pair.local_index);
            self.remotes.remove(&pair.remote_index);
        }
        self.sessions.touch(&key);
    }

    fn remove_dial(&mut self, key: Key) {
        if let Some(dial) = self.dials.get(&key) {
            for index in dial.attempt_indices() {
                self.indices.remove(&index);
            }
        }
        if self.dials.discard(&key) {
            self.sessions.touch(&key);
        }
    }

    /// How many sessions the endpoint holds, its relay session included.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// The session the last packet handled authenticated, if it was a
    /// transport packet that opened; `None` after any other packet.
    #[must_use]
    pub const fn last_authenticated(&self) -> Option<Authenticated> {
        match self.last_opened {
            Maybe::Some(((peer, context), Last::Opened(newest))) => Some(Authenticated {
                peer,
                context,
                newest,
            }),
            _ => None,
        }
    }

    /// The peer and context of the upgrade that, as responder, last refused
    /// the static key the peer presented, its hash not the one expected, if
    /// that is the last thing that happened; taken once. A relay logs it as
    /// a client posing with another key. An upgrade to a key the driver
    /// held, which the peer could not open, fails as a lost one does, and is
    /// not reported.
    pub fn take_refused_key(&mut self) -> Option<(PeerId, Context)> {
        match self.last_opened {
            Maybe::Some((key, Last::KeyRefused)) => {
                self.last_opened = Maybe::None;
                Some(key)
            }
            _ => None,
        }
    }

    /// The owner of `index`: from the table of indices when the profile keeps
    /// one, otherwise found among the sessions and dials that hold it.
    fn owner(&self, index: Index) -> Option<Owner> {
        if C::INDEXED {
            return self.indices.get(&index).copied();
        }
        let mut found = None;
        self.sessions.for_each(|key, session| {
            let holds = [session.current.as_ref(), session.previous.as_ref()]
                .into_iter()
                .flatten()
                .any(|pair| pair.local_index == index);
            if holds && found.is_none() {
                found = Some(Owner::Session(key.0, key.1));
            }
        });
        if found.is_none() {
            self.upgrades.for_each(|key, upgrade| {
                if found.is_none()
                    && matches!(upgrade, Maybe::Some(upgrade) if upgrade.index() == index)
                {
                    found = Some(Owner::Session(key.0, key.1));
                }
            });
        }
        found.or_else(|| {
            dial_owning::<C>(&self.indices, &self.dials, index)
                .map(|(peer, context)| Owner::Dial(peer, context))
        })
    }

    /// The peer whose session a transport packet names by its receiver index,
    /// without opening it: what a relay checks before handling a packet on a
    /// link bound to another key.
    #[must_use]
    pub fn owner_of(&self, packet: &[u8]) -> Option<PeerId> {
        let header = transport::parse_header(packet).ok()?;
        match self.owner(header.receiver_index)? {
            Owner::Session(peer, _) | Owner::Dial(peer, _) => Some(peer),
        }
    }

    /// Whether the session with `peer` in `context` has keys.
    #[must_use]
    pub fn is_live(&self, peer: &PeerId, context: &[u8], now: Instant) -> bool {
        Context::new(context).ok().is_some_and(|context| {
            self.sessions
                .get(&(*peer, context))
                .and_then(|session| session.current.as_ref())
                .is_some_and(|pair| pair.live(now))
        })
    }

    /// The channel binding of the session with `peer` in `context`: the hash
    /// of the upgrade that opened it, which covers its handshake, kept across
    /// key renewals (`PROTOCOL.md §3`, §5). `None` without such a session,
    /// or while it has no keys.
    #[must_use]
    pub fn channel_binding(&self, peer: &PeerId, context: &[u8]) -> Option<ChannelBinding> {
        let context = Context::new(context).ok()?;
        self.sessions.get(&(*peer, context))?.binding
    }

    /// The `pq_key_hash` of the static KEM key the peer of the session with
    /// `peer` in `context` proved it holds, when this side authenticated it
    /// ([`BoundPq::ExpectedHash`](crate::pq::BoundPq::ExpectedHash) or
    /// [`BoundPq::VerifyUpperLayer`](crate::pq::BoundPq::VerifyUpperLayer)). Under
    /// `VerifyUpperLayer` the application checks it before it acts on any
    /// data from the session. `None` otherwise, or without such a session.
    #[must_use]
    pub fn peer_pq_hash(&self, peer: &PeerId, context: &[u8]) -> Option<[u8; 32]> {
        let context = Context::new(context).ok()?;
        self.sessions.get(&(*peer, context))?.peer_pq_hash
    }

    /// Names this node's static KEM key by its `pq_key_hash`: the driver
    /// keeps the key and its secret, and answers the operations that use them
    /// ([`KemSecret::Static`](crate::upgrade::KemSecret::Static),
    /// [`KemOp::OwnKey`](crate::upgrade::KemOp::OwnKey)). Without one, an
    /// upgrade in which the peer authenticates this node fails.
    pub fn set_pq_key(&mut self, hash: Option<[u8; 32]>) {
        self.pq_key = hash.into();
    }

    /// Says whether the relay's TCP link takes a frame now. While it does
    /// not, an upgrade whose packets ride the link waits: the objects of a
    /// burst, each over a kilobyte, leave one at a time, and each is
    /// computed only once the last has left. Poll once it does again. A
    /// driver whose link never fills need not call this.
    pub fn set_link_ready(&mut self, ready: bool) {
        self.link_busy = !ready;
    }

    /// Whether a packet changed an upgrade since a poll last found none with
    /// something to do: a poll may now ask for a KEM operation. An object
    /// received waits for its operation in its upgrade's one slot, and the
    /// next object of the peer's burst, a packet later, is dropped while the
    /// slot is taken (`PROTOCOL.md §3`). A driver that hands the endpoint
    /// several packets between polls, as from one read of the relay's link,
    /// polls first, and answers what it asks, when this is true.
    #[must_use]
    pub const fn upgrades_changed(&self) -> bool {
        self.upgrades.touched()
    }

    /// The input of the KEM operation `handle` names, when it has one beyond
    /// the request: the key to encapsulate to, or the ciphertext to
    /// decapsulate. Held until the operation is answered.
    #[must_use]
    pub fn kem_input(&self, handle: KemHandle) -> Option<&[u8]> {
        let key = self.upgrade_of(handle.index)?;
        match self.upgrades.get(&key) {
            Some(Maybe::Some(upgrade)) => upgrade.kem_input(handle.op),
            _ => None,
        }
    }

    /// The answer to the KEM operation `handle` names (`PROTOCOL.md §3`). An
    /// object the driver wrote into `frame`, at
    /// [`OBJECT_AT`](crate::upgrade::OBJECT_AT), is sealed there, and the
    /// output says where to send it. An answer that names no operation in
    /// flight, or comes after its upgrade ended, changes nothing.
    pub fn kem_done(
        &mut self,
        handle: KemHandle,
        result: &KemResult,
        now: Instant,
        policy: &mut impl Admission,
        entropy: &mut impl Entropy,
        frame: &mut [u8],
    ) -> Output<'static> {
        if self.responder.identity().is_none() {
            return Output::Nothing;
        }
        let output = self.kem_done_inner(handle, result, now, frame);
        let mut policy = self.aware(policy);
        self.finish(output, Answer::Direct, now, &mut policy, entropy, frame)
    }

    /// The session whose upgrade's classical keys have the local `index`.
    fn upgrade_of(&self, index: Index) -> Option<Key> {
        if C::INDEXED {
            let Some(Owner::Session(peer, context)) = self.indices.get(&index).copied() else {
                return None;
            };
            let key = (peer, context);
            return matches!(
                self.upgrades.get(&key),
                Some(Maybe::Some(upgrade)) if upgrade.index() == index
            )
            .then_some(key);
        }
        let mut found = None;
        self.upgrades.for_each(|key, upgrade| {
            if found.is_none()
                && matches!(upgrade, Maybe::Some(upgrade) if upgrade.index() == index)
            {
                found = Some(*key);
            }
        });
        found
    }

    fn kem_done_inner(
        &mut self,
        handle: KemHandle,
        result: &KemResult,
        now: Instant,
        frame: &mut [u8],
    ) -> Output<'static, Hop> {
        let Some(key) = self.upgrade_of(handle.index) else {
            return Output::Nothing;
        };
        let to = self.upgrade_hop(key, now);
        let Some(Maybe::Some(upgrade)) = self.upgrades.get_mut(&key) else {
            return Output::Nothing;
        };
        // An encapsulation to a key the driver does not hold ran no KEM.
        if matches!(result, KemResult::NotHeld) && upgrade.awaits(handle.op) {
            self.kem_rates.refund::<C>(key.0);
        }
        let output = match upgrade.kem_done(handle.op, result, frame) {
            Ok(Some(len)) => Output::Transmit { to, len },
            Ok(None) => Output::Nothing,
            Err(error) => {
                upgrade.fail(error, true);
                Output::Nothing
            }
        };
        self.sessions.touch(&key);
        output
    }
}

/// How an opened packet arrived.
#[derive(Clone, Copy)]
struct Arrival<'s> {
    /// It confirmed a first session with the peer.
    connected: bool,
    relayed: bool,
    source: Source<'s>,
    now: Instant,
}

/// An authenticated packet of `inner_type` arrived from `source`: where the
/// session is heard from, unless the source is excluded (`path` false). Only
/// the newest packet of its key pair moves it (`newest`), as only it moves a
/// relay's address for a client: a packet that arrives after a newer one, late
/// on an old path or reordered between a relay's UDP and its TCP link, would
/// otherwise take the session back to where nothing may reach the peer any
/// more. A probe or an answer proves one way only, so it moves nothing but the
/// freshness of the direct path it came on.
///
/// The newest packet of the current key pair arriving through the relay
/// (`latest`) ends the freshness of a direct path the peer's packets came on:
/// the peer sent it after everything that came on that path, so it is
/// elsewhere, or no longer reaches this side directly, and the next packet
/// takes the relay with one probe on the path (`PROTOCOL.md §7`). The newest
/// of the previous pair does not: it is older than every packet of the current
/// one. Nor does a path the peer has not sent on yet: it may not have taken it
/// yet, and will once this side's packets arrive there.
fn heard<W>(
    session: &mut Session<W>,
    inner_type: u8,
    source: Source<'_>,
    path: bool,
    latest: bool,
    newest: bool,
    now: Instant,
) {
    if !path {
        return;
    }
    let probing = matches!(inner_type, inner::PROBE | inner::ANSWER);
    if !probing && newest {
        session.last_source = source.key();
    }
    if !probing
        && latest
        && matches!(source, Source::Relayed(_))
        && let Some(direct) = session.paths.direct.as_mut().filter(|d| d.carried)
    {
        direct.fresh_until = direct.fresh_until.min(now);
    }
    let Some(address) = source.key().and_then(|key| key.as_ip()) else {
        return;
    };
    let paths = &mut session.paths;
    if !paths.exchanged {
        return;
    }
    if !probing {
        paths.heard_directly(address, now);
    } else if let Some(direct) = paths.direct.as_mut().filter(|d| d.address == address) {
        direct.fresh_until = now.saturating_add(crate::paths::DIRECT_FRESH_FOR);
    }
}

/// Seals, under `pair`, the close a side sends for keys it cannot keep for
/// want of room ([`CLOSE_TO_MAKE_ROOM`]); its length.
fn close_unheld<W: ReplayWindow>(pair: &mut KeyPair<W>, out: &mut [u8]) -> Option<usize> {
    let len = transport::seal(
        &pair.send,
        pair.remote_index,
        pair.next_counter,
        inner::CLOSE,
        &CLOSE_TO_MAKE_ROOM.to_le_bytes(),
        out,
    )
    .ok()?;
    pair.next_counter += 1;
    Some(len)
}

/// The dial whose attempt registered `index`: from the table of indices when
/// the profile keeps one, otherwise found among the dials.
fn dial_owning<C: Config>(
    indices: &C::Indices<Index, Owner>,
    dials: &C::Dials<Key, Dial>,
    index: Index,
) -> Option<Key> {
    if C::INDEXED {
        return match indices.get(&index)? {
            Owner::Dial(peer, context) => Some((*peer, *context)),
            Owner::Session(..) => None,
        };
    }
    let mut found = None;
    dials.for_each(|key, dial| {
        if found.is_none() && dial.attempt_indices().any(|attempt| attempt == index) {
            found = Some(*key);
        }
    });
    found
}

/// Whether `key`'s session owes the peer this endpoint's list of
/// `generation`: never in the relay context, which is the relay's own session.
/// What the index makes of a session: forgotten when it has no keys and
/// nothing in progress after it was told idle; otherwise its next deadline,
/// and whether it may have something to do now.
fn look<W: ReplayWindow>(
    key: &Key,
    session: &Session<W>,
    now: Instant,
    generation: Option<u16>,
    dials: &impl Table<Key, Dial>,
    queued: bool,
    upgrading: bool,
) -> Look {
    if session.dormant()
        && !session.connected
        && !queued
        && session.closing.is_none()
        && dials.get(key).is_none()
        && !upgrading
    {
        return Look::Forget;
    }
    Look::Keep {
        deadline: session_deadline(session),
        ready: (session.connected && session.dormant())
            || wants(key, session, now, generation, dials, queued, upgrading),
    }
}

/// Whether a session has something to send at `now`.
fn wants<W: ReplayWindow>(
    key: &Key,
    session: &Session<W>,
    now: Instant,
    generation: Option<u16>,
    dials: &impl Table<Key, Dial>,
    queued: bool,
    upgrading: bool,
) -> bool {
    let live = session.current.as_ref().is_some_and(|pair| pair.live(now));
    session.closing.is_some()
        || unvouched_due(session, now)
        || (live && (session.confirm || session.owes_address))
        || (live && queued)
        || (live && candidates_owed(key, session, generation))
        || (session.rekey && session.address.is_some() && dials.get(key).is_none() && !upgrading)
        || session
            .passive_keepalive_due()
            .is_some_and(|due| due <= now)
        || direct::path_wants(session, now)
}

/// The next instant a session has anything due: its keys' expiry, its
/// passive keepalive, its path work.
fn session_deadline<W: ReplayWindow>(session: &Session<W>) -> Option<Instant> {
    [
        session.current.as_ref().map(KeyPair::expires_at),
        session.previous.as_ref().map(KeyPair::expires_at),
        session.passive_keepalive_due(),
        direct::path_deadline(session),
        session.vouch_by.filter(|_| session.vouched_at.is_none()),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// Whether a session opened under `VerifyUpperLayer` waited for its vouch
/// past [`VOUCH_WITHIN`] at `now`.
fn unvouched_due<W>(session: &Session<W>, now: Instant) -> bool {
    session.vouched_at.is_none() && session.vouch_by.is_some_and(|by| now >= by)
}

fn candidates_owed<W>(key: &Key, session: &Session<W>, generation: Option<u16>) -> bool {
    let relayed = session
        .last_source
        .is_some_and(|source| source.relayed_from().is_some());
    key.1.as_bytes() != crate::relay::CONTEXT && session.paths.owes(generation, relayed)
}

/// The code a session or pending handshake with `peer` is closed with when its
/// context's access becomes `access`, or `None` when the access admits it.
fn refused(
    access: Option<Access>,
    code: u16,
    peer: &PeerId,
    context: &[u8],
    policy: &mut impl Admission,
) -> Option<u16> {
    match access {
        None => Some(code),
        Some(Access::Bound { peer: bound, .. }) => (bound != *peer).then_some(code),
        Some(Access::Policy) => match policy.admit(peer, context) {
            Decision::Accept { .. } => None,
            Decision::Refuse { code, .. } => Some(code.get()),
        },
    }
}

#[cfg(test)]
mod tests;
