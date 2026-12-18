//! The driver: a [`Runner`] that owns the relay link and drives the core, a
//! [`Node`] handle for the application, its [`Events`], and a [`Context`]
//! handle with its [`ContextEvents`] for each context the application opens.
//!
//! ```text
//! Context::send     lock link_out -> lock inner -> core.send
//!                     -> UDP: the datagram socket, through &self
//!                     -> TCP: framed into link_out, for the runner
//! Runner::run       select(datagram in | link connect or read | core deadline | signal)
//!                     lock inner -> core.handle / core.poll -> send, write the link
//! Events::next      the node's oldest event
//! ContextEvents::next  the context's oldest event, from the integrator's slot
//! ```
//!
//! The order of the locks (link_out, then inner, then a context's slot) is the
//! same everywhere, and the runner never waits for link_out while it holds
//! inner: no deadlock. The runner never stops reading for the application: a
//! datagram for a context whose queue has no room is dropped and counted; a
//! context's messages wait in their channel until its queue has room.

use core::cell::RefCell;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;

use convesso_core::dos::{Source, decode_ip, encode_ip};
use convesso_core::endpoint::{
    Endpoint, HintError, MAX_HINTS, Output, Poll, RelayPath, Settings, Target, To,
};
use convesso_core::handshake::Context as Name;
use convesso_core::handshake::{self, Admission, ChannelBinding, Decision, Psk, ResponderError};
use convesso_core::identity::{Address, Identity, PeerId};
use convesso_core::paths::{Candidate, PathInfo};
use convesso_core::pq::BoundPq;
use convesso_core::relay::Link;
use convesso_core::relay::framing::{self, Deframed, Deframer, KEEPALIVE, MAX_FRAME, PREAMBLE};
use convesso_core::storage::{Config as Tables, Maybe, Table};
use convesso_core::time::Instant;
use embassy_futures::select::{Either4, select, select4};
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_sync::mutex::{Mutex, MutexGuard};
use embassy_sync::signal::Signal;
use embassy_time::Timer;

use crate::events::{
    ContextEvent, ENTRIES, Event, EventQueue, HELD, NODE_ENTRIES, NODE_HELD, NodeError, NodeEvent,
    from_core,
};
use crate::rng::{Checked, RngFailed, SecureRng};
use crate::socket::{Datagrams, Interfaces, Streams, canonical};

/// The largest datagram a direct path is given: a UDP payload that fits a
/// 1,500-byte IPv6 path.
pub const DIRECT_PATH_MAX: usize = 1452;

/// The output buffer: a relay forward around the largest packet. Also the
/// largest event.
pub(crate) const OUT_LEN: usize = 2048;

/// A size for a context's event buffer: one event of the largest size and a
/// thousand bytes of others.
pub const EVENTS_LEN: usize = OUT_LEN + 1024;

/// The code a context's sessions are closed with when its handle is dropped
/// without [`Context::close_context`]: the core's default code.
pub const DROPPED: u16 = 1;

/// The most interface addresses reported to the core.
const LOCAL_MAX: usize = 8;

/// Where the relay is: its key, which is what is trusted, and its addresses.
/// No name is resolved: an integrator whose network has a name server resolves
/// the relay's name itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayLocation {
    /// The relay's address (its key).
    pub address: Address,
    /// The address its UDP and its TCP link are reached at.
    pub primary: SocketAddr,
    /// Its address in the other family, if any: where the question over the
    /// other family goes.
    pub other: Option<SocketAddr>,
}

/// How to start the driver. It serves no context until the application opens
/// one with [`Node::context`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Config {
    /// The relay to pin, if any.
    pub relay: Option<RelayLocation>,
    /// The core's table sizes, for an endpoint of a profile sized when it
    /// starts (`convesso_core::storage::Boot`): its tables, and the driver's
    /// table of contexts, are allocated once, as the node starts; unset, the
    /// microcontroller profile's. A profile sized when it is built ignores
    /// them.
    pub sizes: Option<convesso_core::storage::Sizes>,
    /// With the `stream-boot` feature, the number of message channels,
    /// allocated once as the node starts; unset, the `Mcu` configuration's
    /// (feature `stream`; ignored without `stream-boot`).
    #[cfg(feature = "stream")]
    pub channels: Option<usize>,
    /// The boot epoch every first contact names, by which peers judge its
    /// freshness (`PROTOCOL.md §3`): greater at each start of the same
    /// identity, from a clock or a counter the integrator keeps across
    /// resets. Unset, a random boot id is drawn, and the device keeps
    /// nothing across a reset.
    pub boot_epoch: Option<u64>,
}

/// Who may reach this node in a context.
#[derive(Default)]
pub enum Access<'d> {
    /// Every peer.
    #[default]
    Everyone,
    /// The peers this policy admits, asked for each first contact.
    Admit(&'d mut (dyn Admission + Send)),
    /// This peer alone: a first contact from any other meets silence.
    Bound(PeerId),
    /// No one: the context is not served, and only dialled in.
    DialOnly,
}

/// How to open a context. Every buffer is the integrator's.
pub struct ContextOptions<'d, M: RawMutex> {
    /// Who may reach this node in it.
    pub access: Access<'d>,
    /// Where its events wait for the application, datagrams' and messages'
    /// data included: at least one largest datagram, or message, and some.
    pub events: &'d mut [u8],
    /// Its state, a `static` on a microcontroller: one per context open at
    /// once.
    pub slot: &'d ContextSlot<'d, M>,
    /// With the `stream` feature, delivery credit: a peer's messages are
    /// handed out only as far as [`Context::grant`] allows, so that a peer the
    /// application takes slowly holds back only its own sender
    /// (`DESIGN.md §8`).
    #[cfg(feature = "stream")]
    pub credit: bool,
    /// Its largest message, at most the `Mcu` configuration's; that one when
    /// unset (feature `stream`).
    #[cfg(feature = "stream")]
    pub max_message: Option<usize>,
    /// Whether its sessions send the passive keepalive, one keepalive 10 s
    /// after data arrives if they sent nothing since; a session can override
    /// it ([`Context::set_passive_keepalive`]).
    pub passive_keepalive: bool,
}

/// A context's state, which its handle, its events and the runner share:
/// given by the integrator when the context is opened, and built at compile
/// time, so that opening a context fills it in place.
pub struct ContextSlot<'d, M: RawMutex> {
    state: BlockingMutex<M, RefCell<SlotState<'d>>>,
    /// An event was queued, or the context closed.
    ready: Signal<M, ()>,
    /// Room opened in one of its channels' send buffers (feature `stream`).
    #[cfg(feature = "stream")]
    writable: Signal<M, ()>,
}

struct SlotState<'d> {
    /// Whether a context is open in the slot, or was and has events left.
    open: bool,
    events: EventQueue<'d, ENTRIES, HELD>,
    /// The handle asked for the context to be closed, with this code.
    close: Option<u16>,
    /// The context is closed: its events end once read.
    closed: bool,
}

impl<M: RawMutex> Default for ContextSlot<'_, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'d, M: RawMutex> ContextSlot<'d, M> {
    /// An empty slot.
    #[must_use]
    pub const fn new() -> Self {
        // A constant: called at run time, it is one copy into its place.
        Self::EMPTY
    }

    #[allow(
        clippy::declare_interior_mutable_const,
        reason = "each use is a fresh slot, which is what `new` returns"
    )]
    const EMPTY: Self = Self {
        state: BlockingMutex::new(RefCell::new(SlotState {
            open: false,
            events: EventQueue::new(None),
            close: None,
            closed: false,
        })),
        ready: Signal::new(),
        #[cfg(feature = "stream")]
        writable: Signal::new(),
    };

    /// `f` on the state, if the slot is in use.
    fn with<R>(&self, f: impl FnOnce(&mut SlotState<'d>) -> R) -> Option<R> {
        self.state.lock(|state| {
            let mut state = state.borrow_mut();
            state.open.then(|| f(&mut state))
        })
    }

    /// Queues an event; returns whether it was dropped for want of room.
    fn push(&self, event: Event<'_>) -> bool {
        let dropped = self
            .with(|state| state.events.push_or_hold(event))
            .unwrap_or(false);
        self.ready.signal(());
        dropped
    }
}

/// Why the driver did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    /// The hardware generator could not be read.
    Rng(RngFailed),
    /// The core refused the configuration.
    Core(ResponderError),
    /// The slot holds a node started already.
    SlotInUse,
    /// The boot epoch given is 2^63 or more.
    BootEpoch(convesso_core::identity::EpochTooLarge),
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rng(error) => error.fmt(f),
            Self::Core(error) => write!(f, "the core: {error:?}"),
            Self::SlotInUse => f.write_str("the slot holds a node started already"),
            Self::BootEpoch(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for StartError {}

/// What the driver's sockets carried, counted where they are written: what an
/// idle device's traffic is measured with.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Datagrams sent.
    pub datagrams_sent: u32,
    /// Datagrams the core output that the socket could not send.
    pub datagrams_not_sent: u32,
    /// Packets written on the relay link, framed.
    pub link_frames_sent: u32,
    /// Keep-alives written on the relay link.
    pub keepalives_sent: u32,
    /// Datagrams dropped for a context whose events had no room.
    pub datagrams_dropped: u32,
    /// Frames for the relay link dropped because it had no room for them:
    /// what a congested network would have lost (`DESIGN.md §5`).
    pub link_frames_dropped: u32,
}

impl Stats {
    /// Nothing counted yet.
    const ZERO: Self = Self {
        datagrams_sent: 0,
        datagrams_not_sent: 0,
        link_frames_sent: 0,
        keepalives_sent: 0,
        datagrams_dropped: 0,
        link_frames_dropped: 0,
    };

    fn count(&mut self, sent: Result<(), crate::socket::SocketError>) {
        match sent {
            Ok(()) => self.datagrams_sent += 1,
            Err(_) => self.datagrams_not_sent += 1,
        }
    }
}

/// The message channels' configuration (feature `stream`): `Mcu`'s, or with
/// `stream-boot` the same buffers in as many channels as the node is given
/// when it starts.
#[cfg(all(feature = "stream", not(feature = "stream-boot")))]
type StreamConfig = convesso_stream::config::Mcu;
#[cfg(feature = "stream-boot")]
type StreamConfig = convesso_stream::config::Boot;

/// The largest message of the `Mcu` stream configuration.
#[cfg(feature = "stream")]
const MAX_MESSAGE: usize = <StreamConfig as convesso_stream::config::StreamConfig>::MAX_MESSAGE;

/// An open context, as the driver keeps it.
struct Open<'d, M: RawMutex> {
    /// Its slot; `None` only in a free slot of the contexts' table, whose
    /// empty state is all zero bytes (`DESIGN.md §2`).
    slot: Option<&'d ContextSlot<'d, M>>,
    policy: Option<&'d mut (dyn Admission + Send)>,
    #[cfg(feature = "stream")]
    max_message: usize,
}

impl<M: RawMutex> convesso_core::storage::Empty for Open<'_, M> {
    const EMPTY: Self = Self {
        slot: None,
        policy: None,
        #[cfg(feature = "stream")]
        max_message: 0,
    };
}

/// The open contexts, in a table of the storage profile's.
type Contexts<'d, M, T> = <T as Tables>::Contexts<Name, Open<'d, M>>;

/// The core's one admission: each context's question goes to its own
/// policy; a context without one admits everyone (its access may still bind
/// it to one peer, which the core checks first).
struct Policies<'a, 'd, M: RawMutex, T: Tables>(&'a mut Contexts<'d, M, T>);

impl<'d, M: RawMutex, T: Tables> Policies<'_, 'd, M, T> {
    fn of(&mut self, context: &[u8]) -> Option<&mut (dyn Admission + Send + 'd)> {
        let context = Name::new(context).ok()?;
        self.0
            .get_mut(&context)
            .and_then(|open| open.policy.as_deref_mut())
    }
}

impl<M: RawMutex, T: Tables> Admission for Policies<'_, '_, M, T> {
    fn admit(&mut self, peer: &PeerId, context: &[u8]) -> Decision {
        match self.of(context) {
            Some(policy) => policy.admit(peer, context),
            // A context open to everyone names no `BoundPq` yet:
            // unauthenticated, explicitly.
            None => Decision::Accept {
                psk: None,
                pq: BoundPq::EphemeralUnauthenticated,
            },
        }
    }

    fn psk(&mut self, peer: &PeerId, context: &[u8]) -> Option<Psk> {
        self.of(context)
            .and_then(|policy| policy.psk(peer, context))
    }

    fn pq(&mut self, peer: &PeerId, context: &[u8]) -> BoundPq {
        match self.of(context) {
            Some(policy) => policy.pq(peer, context),
            // As in `admit`: unauthenticated, explicitly, until the
            // embedded access names how.
            None => BoundPq::EphemeralUnauthenticated,
        }
    }
}

/// What the core and its buffers are, behind one lock.
struct Inner<'d, M: RawMutex, T: Tables> {
    endpoint: Endpoint<T>,
    contexts: Contexts<'d, M, T>,
    /// No generator until the start gives it one.
    entropy: Checked<Option<&'d mut (dyn SecureRng + Send)>>,
    out: [u8; OUT_LEN],
    /// The node's own events.
    events: EventQueue<'d, NODE_ENTRIES, NODE_HELD>,
    relay: Maybe<RelayLocation>,
    /// The source of the packet handled last, for `To::Source`.
    last_from: Maybe<SocketAddr>,
    /// Whether the runner owes the core its interfaces again: the network
    /// changed, or excluded prefixes were replaced.
    report_interfaces: bool,
    stats: Stats,
    /// The message channels, and the frame they write (feature `stream`).
    #[cfg(feature = "stream")]
    channels: convesso_stream::Channels<StreamConfig>,
    #[cfg(feature = "stream")]
    frame: [u8; convesso_stream::frame::MAX_DATA_LEN],
}

/// Calls the core with the contexts' policies: `$call` is a method of the
/// endpoint taking the admission, the entropy and the output buffer last.
macro_rules! with_policies {
    ($inner:expr, $method:ident($($arg:expr),* $(,)?)) => {{
        let inner = &mut *$inner;
        inner.endpoint.$method(
            $($arg,)*
            &mut Policies::<M, T>(&mut inner.contexts),
            &mut inner.entropy,
            &mut inner.out,
        )
    }};
}

impl<'d, M: RawMutex, T: Tables> Inner<'d, M, T> {
    /// Hands an event to the node's queue or to its context's; a datagram
    /// that finds no room is dropped and counted, and an event of a context
    /// no longer open is dropped.
    fn deliver(&mut self, node_ready: &Signal<M, ()>, context: Option<Name>, event: Event<'_>) {
        match context {
            None => {
                self.events.push_or_hold(event);
                node_ready.signal(());
            }
            Some(context) => {
                if let Some(slot) = self.contexts.get(&context).and_then(|open| open.slot)
                    && slot.push(event)
                {
                    self.stats.datagrams_dropped += 1;
                }
            }
        }
    }

    /// Tells the channels what the core's event means for them: a session
    /// closed, or a dial failed.
    #[cfg(feature = "stream")]
    fn tell_channels(&mut self, context: Option<Name>, event: &Event<'_>) {
        let Some(context) = context else {
            return;
        };
        match *event {
            Event::Context(ContextEvent::Closed { peer, code, .. }) => {
                self.channels.session_closed(peer, context, code);
            }
            Event::Context(ContextEvent::ReopenFailed { peer, error }) => {
                self.channels.reopen_failed(peer, context, error);
            }
            _ => {}
        }
    }

    /// Tells the channels of a session's end, or of a new one, before the
    /// core's event is translated: their incarnations retire
    /// (`PROTOCOL.md §8`).
    #[cfg(feature = "stream")]
    fn tell_channels_of_sessions(&mut self, event: &convesso_core::endpoint::Event<'_>) {
        use convesso_core::endpoint::Event as Core;
        match *event {
            Core::Connected { peer, context }
            | Core::Datagram {
                peer,
                context,
                connected: true,
                ..
            }
            | Core::Frame {
                peer,
                context,
                connected: true,
                ..
            } => self
                .channels
                .session_opened(peer, context, &mut self.entropy),
            Core::Idle { peer, context } => {
                self.channels.session_idle(peer, context, &mut self.entropy);
            }
            _ => {}
        }
    }

    /// Closes `context`: its sessions with `code`, its channels; its events
    /// end once read.
    fn close_context(&mut self, context: Name, code: u16) {
        let Some(open) = self.contexts.remove(&context) else {
            return;
        };
        let _ = self.endpoint.close_context(context.as_bytes(), code);
        #[cfg(feature = "stream")]
        self.channels.context_closed(context, code);
        if let Some(slot) = open.slot {
            #[cfg(feature = "stream")]
            slot.writable.signal(());
            slot.with(|state| state.closed = true);
            slot.ready.signal(());
        }
    }

    /// The first context whose handle asked for it to be closed.
    fn close_asked(&self) -> Option<(Name, u16)> {
        let mut asked = None;
        self.contexts.for_each(|context, open| {
            if asked.is_none()
                && let Some(slot) = open.slot
                && let Some(code) = slot.with(|state| state.close).flatten()
            {
                asked = Some((*context, code));
            }
        });
        asked
    }
}

/// A framed packet for the relay link, from the application's side.
struct LinkOut {
    bytes: [u8; MAX_FRAME + 2],
    len: usize,
    /// The runner could not take the frame: what waits for the link has no
    /// room, the link taking no bytes. An application's send then drops its
    /// frame rather than wait (`DESIGN.md §5`).
    blocked: bool,
}

/// What the runner reads into, its own for its life: kept in the slot, so
/// that the runner's task is small.
struct RunnerBuffers {
    rx: [u8; OUT_LEN],
    link_rx: [u8; 512],
    deframer: Deframer,
    /// What waits for the link: one frame, and control frames beyond it.
    link_tx: LinkTx,
}

/// The room kept beyond one frame for control frames (a keep-alive, a
/// register): a link that cannot take even these is stuck, and is closed.
const LINK_CONTROL_RESERVE: usize = 256;

/// The frames waiting for the link, whole and in order: at most one data
/// frame, so that the runner never waits for the link and a board holds
/// little for it (`DESIGN.md §5`). A frame that does not fit is dropped, as a
/// congested network would drop it; a frame begun is finished first.
struct LinkTx {
    bytes: [u8; MAX_FRAME + 2 + LINK_CONTROL_RESERVE],
    /// The bytes held, and how many of them the link took.
    len: usize,
    at: usize,
}

/// What became of a frame offered to the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Queued {
    Taken,
    /// A data frame with no room, dropped.
    Dropped,
    /// A control frame with no room even in the reserve: the link must close.
    NoRoom,
}

impl LinkTx {
    const EMPTY: Self = Self {
        bytes: [0; MAX_FRAME + 2 + LINK_CONTROL_RESERVE],
        len: 0,
        at: 0,
    };

    /// Takes `head` then `tail` as one frame, whole, if it fits: within one
    /// frame's bytes for data, within the reserve beyond it for `control`.
    fn push(&mut self, head: &[u8], tail: &[u8], control: bool) -> Queued {
        let need = head.len() + tail.len();
        let bound = if control {
            self.bytes.len()
        } else {
            MAX_FRAME + 2
        };
        if self.len + need > bound {
            return if control {
                Queued::NoRoom
            } else {
                Queued::Dropped
            };
        }
        let start = self.len;
        let Some(first) = self.bytes.get_mut(start..start + head.len()) else {
            return Queued::Dropped;
        };
        first.copy_from_slice(head);
        let Some(rest) = self.bytes.get_mut(start + head.len()..start + need) else {
            return Queued::Dropped;
        };
        rest.copy_from_slice(tail);
        self.len += need;
        Queued::Taken
    }

    /// Whether bytes wait for the link.
    const fn pending(&self) -> bool {
        self.at < self.len
    }

    /// The bytes the link is to take next.
    fn head(&self) -> &[u8] {
        self.bytes.get(self.at..self.len).unwrap_or_default()
    }

    /// The link took `written` bytes.
    fn advance(&mut self, written: usize) {
        self.at = (self.at + written).min(self.len);
        if self.at == self.len {
            self.clear();
        }
    }

    /// Nothing held: the link closed, or everything went.
    fn clear(&mut self) {
        self.len = 0;
        self.at = 0;
    }
}

/// The node's state, which the runner, the handles and the events share:
/// built at compile time, in a `static` on a microcontroller, and filled in
/// place by [`start`], so that nothing of it crosses the stack.
///
/// A `static` must be `Sync`, which the slot is when its mutex is, as
/// `CriticalSectionRawMutex` is:
///
/// ```ignore
/// static SLOT: Slot<'static, CriticalSectionRawMutex, Mcu> = Slot::new();
/// ```
///
/// With `NoopRawMutex`, for one executor, the slot is not `Sync`: it holds
/// the context slots, which are not either. It goes in a `StaticCell`,
/// written once from its constant, which the compiler copies straight into
/// the cell:
///
/// ```ignore
/// static SLOT: StaticCell<Slot<'static, NoopRawMutex, Mcu>> = StaticCell::new();
/// let slot = SLOT.init_with(|| const { Slot::new() });
/// ```
///
/// `StaticCell::init(Slot::new())` would build it on the stack first: avoid
/// it. The same holds for a [`ContextSlot`].
pub struct Slot<'d, M: RawMutex, T: Tables> {
    inner: Mutex<M, Inner<'d, M, T>>,
    link_out: Mutex<M, LinkOut>,
    runner: Mutex<M, RunnerBuffers>,
    /// A handle asks the runner to look again.
    /// The runner took the application's frame for the link, or found it
    /// could not: a send waiting for `link_out` looks again.
    link_room: Signal<M, ()>,
    wake: Signal<M, ()>,
    /// An event of the node's was queued.
    events_ready: Signal<M, ()>,
    /// The application read an event: room, perhaps, for a message.
    events_room: Signal<M, ()>,
}

impl<M: RawMutex, T: Tables> Default for Slot<'_, M, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'d, M: RawMutex, T: Tables> Slot<'d, M, T> {
    /// An empty slot, for [`start`] to fill.
    #[must_use]
    pub const fn new() -> Self {
        // A constant: called at run time, it is one copy into its place.
        Self::EMPTY
    }

    #[allow(
        clippy::declare_interior_mutable_const,
        reason = "each use is a fresh slot, which is what `new` returns"
    )]
    const EMPTY: Self = Self {
        inner: Mutex::new(Inner {
            endpoint: Endpoint::EMPTY,
            contexts: <Contexts<'d, M, T> as Table<Name, Open<'d, M>>>::EMPTY,
            entropy: Checked::unstarted(None),
            out: [0; OUT_LEN],
            events: EventQueue::new(None),
            relay: Maybe::None,
            last_from: Maybe::None,
            report_interfaces: false,
            stats: Stats::ZERO,
            #[cfg(feature = "stream")]
            channels: convesso_stream::Channels::new(),
            #[cfg(feature = "stream")]
            frame: [0; convesso_stream::frame::MAX_DATA_LEN],
        }),
        link_out: Mutex::new(LinkOut {
            bytes: [0; MAX_FRAME + 2],
            len: 0,
            blocked: false,
        }),
        runner: Mutex::new(RunnerBuffers {
            rx: [0; OUT_LEN],
            link_rx: [0; 512],
            deframer: Deframer::EMPTY,
            link_tx: LinkTx::EMPTY,
        }),
        link_room: Signal::new(),
        wake: Signal::new(),
        events_ready: Signal::new(),
        events_room: Signal::new(),
    };
}

/// What the handles hold: the slot, and the socket the integrator gave.
struct Shared<'d, M: RawMutex, T: Tables, D: Datagrams> {
    slot: &'d Slot<'d, M, T>,
    datagrams: &'d D,
}

impl<M: RawMutex, T: Tables, D: Datagrams> Clone for Shared<'_, M, T, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: RawMutex, T: Tables, D: Datagrams> Copy for Shared<'_, M, T, D> {}

impl<'d, M: RawMutex, T: Tables, D: Datagrams> core::ops::Deref for Shared<'d, M, T, D> {
    type Target = Slot<'d, M, T>;

    fn deref(&self) -> &Slot<'d, M, T> {
        self.slot
    }
}

/// How a packet the core output goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Plan {
    Udp(SocketAddr),
    Tcp,
    /// A control frame on the link: the register (`RelayPath::TcpControl`).
    TcpControl,
    UdpAndTcp(SocketAddr),
    KeepAlive,
    Nothing,
}

/// Frames `packet` in `link_out` for the runner, unless a frame waits there
/// still: the application never waits for the link, and the packet is
/// dropped and counted, as a congested network would drop it.
fn frame_for_link(link_out: &mut LinkOut, packet: &[u8], stats: &mut Stats) {
    if link_out.len != 0 {
        stats.link_frames_dropped += 1;
        return;
    }
    link_out.len = framing::frame(packet, &mut link_out.bytes).unwrap_or(0);
}

fn plan(relay: Option<&RelayLocation>, last_from: Option<SocketAddr>, to: To) -> Plan {
    match to {
        To::Source => last_from.map_or(Plan::Nothing, Plan::Udp),
        To::Direct(key) => key
            .as_direct()
            .and_then(decode_ip)
            .map_or(Plan::Nothing, Plan::Udp),
        To::Relay(path) => match (path, relay) {
            (RelayPath::Udp, Some(relay)) => Plan::Udp(relay.primary),
            (RelayPath::UdpOther, Some(relay)) => relay.other.map_or(Plan::Nothing, Plan::Udp),
            (RelayPath::Both, Some(relay)) => Plan::UdpAndTcp(relay.primary),
            (RelayPath::Tcp, _) => Plan::Tcp,
            (RelayPath::TcpControl, _) => Plan::TcpControl,
            (_, None) => Plan::Nothing,
        },
        To::RelayKeepAlive => Plan::KeepAlive,
    }
}

fn now() -> Instant {
    Instant::from_millis(embassy_time::Instant::now().as_millis())
}

/// Starts the driver for `identity`: the handle, the runner to spawn, and the
/// node's events. It serves no context until the application opens one with
/// [`Node::context`]. Every buffer is the integrator's: `events` holds the
/// node's events (they carry no data, so it may be empty), `slot` the node's
/// state, which the start fills in place.
///
/// # Errors
///
/// [`StartError::Rng`] before anything else, when the generator cannot be
/// read; [`StartError::SlotInUse`] for a slot that holds a node started
/// already, which is left as it was; [`StartError::Core`] when the core
/// refuses the relay.
#[allow(
    clippy::too_many_arguments,
    reason = "the integrator's parts: identity, sockets, generator, buffers"
)]
#[allow(
    clippy::type_complexity,
    reason = "the three halves of one driver, each generic as the integrator's parts are"
)]
pub fn start<'d, M, T, D, L, I>(
    identity: Identity,
    config: Config,
    datagrams: &'d D,
    link: L,
    interfaces: I,
    rng: &'d mut (dyn SecureRng + Send),
    events: &'d mut [u8],
    slot: &'d Slot<'d, M, T>,
) -> Result<
    (
        Node<'d, M, T, D>,
        Runner<'d, M, T, D, L, I>,
        Events<'d, M, T, D>,
    ),
    StartError,
>
where
    M: RawMutex,
    T: Tables,
    D: Datagrams,
    L: Streams,
    I: Interfaces,
{
    let entropy = Checked::new(Some(rng)).map_err(StartError::Rng)?;
    if let Some(epoch) = config.boot_epoch {
        identity
            .set_boot_epoch(epoch)
            .map_err(StartError::BootEpoch)?;
    }
    // No handle exists for a slot not started, so the locks are free; a
    // slot started already may be locked, or holds an identity.
    let (Ok(mut inner), Ok(buffers)) = (slot.inner.try_lock(), slot.runner.try_lock()) else {
        return Err(StartError::SlotInUse);
    };
    if inner.endpoint.identity().is_some() {
        return Err(StartError::SlotInUse);
    }
    let address = *identity.address();
    // Filled in place, field by field: the endpoint's configuration first,
    // and its identity last, once nothing can fail. Tables sized as it starts
    // are made first of all, once.
    let sizes = config.sizes.unwrap_or(convesso_core::storage::Mcu::SIZES);
    inner.endpoint.reserve(&sizes);
    inner.contexts.reserve(sizes.contexts);
    #[cfg(feature = "stream")]
    inner.channels.reserve(&convesso_stream::config::Sizes {
        channels: config.channels.unwrap_or(StreamConfig::SIZES.channels),
        ..StreamConfig::SIZES
    });
    if let Some(relay) = config.relay {
        inner
            .endpoint
            // The embedded relay location names no `BoundPq` yet:
            // unauthenticated, explicitly.
            .pin_relay(relay.address, BoundPq::EphemeralUnauthenticated, now())
            .map_err(StartError::Core)?;
        inner
            .endpoint
            .set_relay_families(relay.primary.is_ipv6(), relay.other.is_some());
    }
    inner
        .endpoint
        .set_local_addresses(&local_addresses(&interfaces, datagrams.local_port()).0[..]);
    inner
        .endpoint
        .start(identity, &[])
        .map_err(StartError::Core)?;
    inner.entropy = entropy;
    inner.events.reset(events);
    inner.relay = config.relay.into();
    drop(inner);
    let shared = Shared { slot, datagrams };
    Ok((
        Node { shared, address },
        Runner {
            shared,
            link,
            interfaces,
            link_state: LinkState::Closed,
            buffers,
            link_pending: (0, 0),
        },
        Events { shared },
    ))
}

/// Up to [`LOCAL_MAX`] interface addresses with the socket's port.
struct Locals([SocketAddr; LOCAL_MAX], usize);

impl core::ops::Index<core::ops::RangeFull> for Locals {
    type Output = [SocketAddr];
    fn index(&self, _: core::ops::RangeFull) -> &[SocketAddr] {
        self.0.get(..self.1).unwrap_or_default()
    }
}

fn local_addresses<I: Interfaces>(interfaces: &I, port: u16) -> Locals {
    let mut ips = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); LOCAL_MAX];
    let count = interfaces.local_addresses(&mut ips).min(LOCAL_MAX);
    let mut out = [SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0); LOCAL_MAX];
    for (slot, ip) in out.iter_mut().zip(ips.iter().take(count)) {
        *slot = SocketAddr::new(*ip, port);
    }
    Locals(out, count)
}

/// The application's handle on the node: cheap to copy.
pub struct Node<'d, M: RawMutex, T: Tables, D: Datagrams> {
    shared: Shared<'d, M, T, D>,
    address: Address,
}

impl<M: RawMutex, T: Tables, D: Datagrams> Clone for Node<'_, M, T, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: RawMutex, T: Tables, D: Datagrams> Copy for Node<'_, M, T, D> {}

impl<'d, M: RawMutex, T: Tables, D: Datagrams> Node<'d, M, T, D> {
    /// This node's address, which peers send to.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Opens the context `name` while the node runs: serves it under the
    /// options' access, and returns its handle and its events. The context
    /// lives as long as the handle: dropping it closes the context.
    ///
    /// # Errors
    ///
    /// [`NodeError::Context`] with the core's error for a name already open,
    /// the relay context, or one context more than the storage profile
    /// holds; `NodeError::Message` (feature `stream`) for a largest message
    /// over the configuration's. The context is then not open.
    pub async fn context(
        &self,
        name: &[u8],
        options: ContextOptions<'d, M>,
    ) -> Result<(Context<'d, M, T, D>, ContextEvents<'d, M, T, D>), NodeError> {
        let context = Name::new(name)
            .map_err(|error| NodeError::Context(ResponderError::ContextTooLong(error)))?;
        if name == convesso_core::relay::CONTEXT {
            return Err(NodeError::Context(ResponderError::RelayContext));
        }
        let ContextOptions {
            access,
            events,
            slot,
            #[cfg(feature = "stream")]
            credit,
            #[cfg(feature = "stream")]
            max_message,
            passive_keepalive,
        } = options;
        let mut guard = self.shared.inner.lock().await;
        let inner = &mut *guard;
        if inner.contexts.get(&context).is_some() {
            return Err(NodeError::Context(ResponderError::AlreadyServed));
        }
        #[cfg(feature = "stream")]
        let largest = {
            let largest = max_message.unwrap_or(MAX_MESSAGE);
            if largest > MAX_MESSAGE {
                return Err(NodeError::Message(convesso_stream::SendError::TooLarge {
                    size: largest,
                    max: MAX_MESSAGE,
                }));
            }
            largest
        };
        let (core, policy) = match access {
            Access::Everyone => (Some(handshake::Access::Policy), None),
            Access::Admit(policy) => (Some(handshake::Access::Policy), Some(policy)),
            // The driver's binding names no `BoundPq` yet: unauthenticated,
            // explicitly.
            Access::Bound(peer) => (
                Some(handshake::Access::Bound {
                    peer,
                    pq: BoundPq::EphemeralUnauthenticated,
                }),
                None,
            ),
            Access::DialOnly => (None, None),
        };
        let open = Open {
            slot: Some(slot),
            policy,
            #[cfg(feature = "stream")]
            max_message: largest,
        };
        if let Err(full) = inner.contexts.insert(context, open) {
            return Err(NodeError::Context(ResponderError::TooManyContexts {
                capacity: full.capacity,
            }));
        }
        // The settings first, so that serving takes them; undone with the
        // context when it does not open.
        let settings = Settings { passive_keepalive };
        if let Err(error) = inner.endpoint.set_context_settings(name, settings) {
            let _ = inner.contexts.remove(&context);
            return Err(NodeError::Context(error));
        }
        if let Some(core) = core
            && let Err(error) = inner.endpoint.serve(name, core)
        {
            let _ = inner.contexts.remove(&context);
            let _ = inner
                .endpoint
                .set_context_settings(name, Settings::default());
            return Err(NodeError::Context(error));
        }
        #[cfg(feature = "stream")]
        if let Err(error) = inner.channels.set_context(name, max_message, credit) {
            let _ = inner.contexts.remove(&context);
            let _ = inner.endpoint.close_context(name, DROPPED);
            return Err(NodeError::Message(error));
        }
        // Filled in place: the slot's queue is emptied and given its buffer.
        slot.state.lock(|state| {
            let mut state = state.borrow_mut();
            state.events.reset(events);
            state.close = None;
            state.closed = false;
            state.open = true;
        });
        drop(guard);
        Ok((
            Context {
                shared: self.shared,
                name: context,
                slot,
            },
            ContextEvents {
                shared: self.shared,
                slot,
            },
        ))
    }

    /// Gives the core a direct address for `peer`, in every context: as
    /// [`Self::set_hints`] with one address.
    ///
    /// # Errors
    ///
    /// As [`Self::set_hints`].
    pub async fn set_hint(&self, peer: PeerId, at: SocketAddr) -> Result<(), NodeError> {
        self.set_hints(peer, &[at]).await
    }

    /// Gives the core up to [`MAX_HINTS`] direct addresses for `peer`, in
    /// every context, replacing those it had; none forgets them. A dial's
    /// first attempt goes to every one at once.
    ///
    /// # Errors
    ///
    /// [`NodeError::Hint`] with the core's error for more than [`MAX_HINTS`]
    /// or more than the storage profile's hint table holds, which leaves the
    /// old hints.
    pub async fn set_hints(&self, peer: PeerId, at: &[SocketAddr]) -> Result<(), NodeError> {
        if at.len() > MAX_HINTS {
            return Err(NodeError::Hint(HintError::TooMany {
                hints: at.len(),
                max: MAX_HINTS,
            }));
        }
        let encoded: [_; MAX_HINTS] = core::array::from_fn(|i| at.get(i).map(|a| encode_ip(*a)));
        let mut hints: [&[u8]; MAX_HINTS] = [&[]; MAX_HINTS];
        for (hint, (bytes, len)) in hints.iter_mut().zip(encoded.iter().flatten()) {
            *hint = bytes.get(..*len).unwrap_or_default();
        }
        let mut inner = self.shared.inner.lock().await;
        let result = inner
            .endpoint
            .set_hints(peer, hints.get(..at.len()).unwrap_or_default(), now())
            .map_err(NodeError::Hint);
        drop(inner);
        self.shared.wake.signal(());
        result
    }

    /// Replaces the pinned relay with `relay`, or, with `None`, removes it,
    /// without restarting the node. Sessions with peers and contexts stay; the
    /// old relay's link is closed, and a reachable node opens the new relay's
    /// at once. The relay already pinned changes nothing.
    ///
    /// # Errors
    ///
    /// [`NodeError::Relay`] with the core's error; the old relay then stays.
    pub async fn set_relay(&self, relay: Option<RelayLocation>) -> Result<(), NodeError> {
        let mut inner = self.shared.inner.lock().await;
        // As at start: no `BoundPq` in the embedded location yet.
        let address = relay.map(|location| (location.address, BoundPq::EphemeralUnauthenticated));
        inner
            .endpoint
            .set_relay(address, now())
            .map_err(NodeError::Relay)?;
        if let Some(location) = relay {
            inner
                .endpoint
                .set_relay_families(location.primary.is_ipv6(), location.other.is_some());
        }
        inner.relay = relay.into();
        drop(inner);
        self.shared.wake.signal(());
        Ok(())
    }

    /// Asks to be reachable through the relay, keeping a link to it, or not.
    pub async fn set_reachable(&self, reachable: bool) {
        self.shared
            .inner
            .lock()
            .await
            .endpoint
            .set_reachable(reachable, now());
        self.shared.wake.signal(());
    }

    /// Revokes `peer`: closes every session with it, in every context.
    pub async fn close_peer(&self, peer: PeerId, code: u16) {
        let mut guard = self.shared.inner.lock().await;
        let inner = &mut *guard;
        inner.endpoint.close_peer(peer, code);
        // The core raises no event for a close of this side's: the channels
        // are reset here, as the peer's are on the close (DESIGN.md §8).
        #[cfg(feature = "stream")]
        {
            let channels = &mut inner.channels;
            inner.contexts.for_each(|context, _| {
                channels.session_closed(peer, *context, code);
            });
        }
        drop(guard);
        self.shared.wake.signal(());
    }

    /// The network changed: the runner reports the interfaces again, and the
    /// core replaces its link and checks its direct paths.
    pub async fn network_changed(&self) {
        let mut inner = self.shared.inner.lock().await;
        inner.report_interfaces = true;
        inner.endpoint.network_changed(now());
        drop(inner);
        self.shared.wake.signal(());
    }

    /// Excludes the IP prefix `ip/len` from direct paths: no address in it is
    /// a candidate, probed, or a path (`PROTOCOL.md §7`).
    ///
    /// # Errors
    ///
    /// [`NodeError::Exclude`] with the core's error.
    pub async fn exclude_prefix(&self, ip: IpAddr, len: u8) -> Result<(), NodeError> {
        let mut inner = self.shared.inner.lock().await;
        inner
            .endpoint
            .exclude_prefix(ip, len)
            .map_err(NodeError::Exclude)
    }

    /// Replaces every excluded prefix with `prefixes`: one no longer excluded
    /// is allowed again, its interface a candidate again.
    ///
    /// # Errors
    ///
    /// As [`Self::exclude_prefix`]; a set refused leaves the old one.
    pub async fn set_excluded(&self, prefixes: &[(IpAddr, u8)]) -> Result<(), NodeError> {
        let mut inner = self.shared.inner.lock().await;
        inner
            .endpoint
            .set_excluded(prefixes)
            .map_err(NodeError::Exclude)?;
        inner.report_interfaces = true;
        drop(inner);
        self.shared.wake.signal(());
        Ok(())
    }

    /// This node's candidates as peers are told them, written into `out`;
    /// returns how many.
    pub async fn candidates(&self, out: &mut [Candidate]) -> usize {
        let inner = self.shared.inner.lock().await;
        let candidates = inner.endpoint.candidates();
        for (slot, candidate) in out.iter_mut().zip(candidates) {
            *slot = *candidate;
        }
        candidates.len().min(out.len())
    }

    /// Whether UDP to the relay is proven now.
    pub async fn relay_udp_proven(&self) -> bool {
        self.shared
            .inner
            .lock()
            .await
            .endpoint
            .relay_udp_proven(now())
    }

    /// What the sockets carried, and what was dropped.
    pub async fn stats(&self) -> Stats {
        self.shared.inner.lock().await.stats
    }

    /// The pinned relay, as the node was last given it; `None` without one.
    pub async fn relay(&self) -> Option<RelayLocation> {
        self.shared.inner.lock().await.relay.get()
    }

    /// Sets how long the relay link may stay silent before a keep-alive: 60
    /// seconds by default, never less.
    ///
    /// # Errors
    ///
    /// [`NodeError::KeepAlive`] below a minute; the interval is unchanged.
    pub async fn set_relay_keepalive(&self, interval: Duration) -> Result<(), NodeError> {
        let mut inner = self.shared.inner.lock().await;
        inner
            .endpoint
            .set_relay_keepalive(interval)
            .map_err(NodeError::KeepAlive)?;
        drop(inner);
        self.shared.wake.signal(());
        Ok(())
    }
}

/// What a context's handle asks the core to send.
enum Op<'a> {
    Send(Target<'a>, &'a [u8]),
    Connect(&'a Address),
}

/// The node's own events, in order.
pub struct Events<'d, M: RawMutex, T: Tables, D: Datagrams> {
    shared: Shared<'d, M, T, D>,
}

impl<M: RawMutex, T: Tables, D: Datagrams> Events<'_, M, T, D> {
    /// The next event.
    pub async fn next(&mut self) -> NodeEvent {
        loop {
            let popped = self.shared.inner.lock().await.events.pop(&mut []);
            if let Some(Event::Node(event)) = popped {
                return event;
            }
            self.shared.events_ready.wait().await;
        }
    }
}

/// A handle on one context of the node: every operation acts in it, and its
/// [`ContextEvents`] carry its events alone. Dropping it closes the context,
/// as [`Self::close_context`] does with [`DROPPED`].
pub struct Context<'d, M: RawMutex, T: Tables, D: Datagrams> {
    shared: Shared<'d, M, T, D>,
    name: Name,
    slot: &'d ContextSlot<'d, M>,
}

impl<M: RawMutex, T: Tables, D: Datagrams> Drop for Context<'_, M, T, D> {
    fn drop(&mut self) {
        self.slot.with(|state| {
            if !state.closed {
                state.close.get_or_insert(DROPPED);
            }
        });
        self.shared.wake.signal(());
    }
}

impl<'d, M: RawMutex, T: Tables, D: Datagrams> Context<'d, M, T, D> {
    /// The context's name.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.name.as_bytes()
    }

    /// Closes the context: its sessions closed with `code`, its dials and
    /// pending handshakes discarded, its slot freed.
    pub fn close_context(self, code: u16) {
        self.slot.with(|state| state.close = Some(code));
    }

    /// The lock on the core, while the context is open.
    async fn open(&self) -> Result<MutexGuard<'d, M, Inner<'d, M, T>>, NodeError> {
        let guard = self.shared.slot.inner.lock().await;
        if guard.contexts.get(&self.name).is_none() {
            return Err(NodeError::ContextClosed);
        }
        Ok(guard)
    }

    /// Changes who may reach this node in the context. The sessions this side
    /// accepted that the new access would not admit are closed: with a
    /// policy's refusal code when it is a policy that refuses, with `code`
    /// otherwise; and so are the pending handshakes. Sessions this side
    /// dialled go on.
    ///
    /// # Errors
    ///
    /// [`NodeError::Context`] with the core's error when a dial-only context
    /// cannot be served, or [`NodeError::ContextClosed`].
    pub async fn set_access(&self, access: Access<'d>, code: u16) -> Result<(), NodeError> {
        let mut guard = self.open().await?;
        let inner = &mut *guard;
        let (core, policy) = match access {
            Access::Everyone => (Some(handshake::Access::Policy), None),
            Access::Admit(policy) => (Some(handshake::Access::Policy), Some(policy)),
            // The driver's binding names no `BoundPq` yet: unauthenticated,
            // explicitly.
            Access::Bound(peer) => (
                Some(handshake::Access::Bound {
                    peer,
                    pq: BoundPq::EphemeralUnauthenticated,
                }),
                None,
            ),
            Access::DialOnly => (None, None),
        };
        let previous = inner
            .contexts
            .get_mut(&self.name)
            .and_then(|open| core::mem::replace(&mut open.policy, policy));
        let result = inner
            .endpoint
            .set_access(
                self.name.as_bytes(),
                core,
                code,
                &mut Policies::<M, T>(&mut inner.contexts),
            )
            .map_err(NodeError::Context);
        if result.is_err()
            && let Some(open) = inner.contexts.get_mut(&self.name)
        {
            // Refused: the context keeps the access it had.
            open.policy = previous;
        }
        drop(guard);
        self.shared.wake.signal(());
        result
    }

    /// Sends `data` to the peer at `to`, opening a session if needed.
    ///
    /// # Errors
    ///
    /// [`NodeError::Send`] with the core's named error, or
    /// [`NodeError::ContextClosed`].
    pub async fn send(&self, to: &Address, data: &[u8]) -> Result<(), NodeError> {
        self.send_target(Op::Send(Target::Address(to), data)).await
    }

    /// Opens a session with the peer at `to` without sending data: the
    /// handshake's confirmation is a keepalive. Nothing is done for a session
    /// with keys or one opening.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub async fn connect(&self, to: &Address) -> Result<(), NodeError> {
        self.send_target(Op::Connect(to)).await
    }

    /// Whether the session with `peer` has keys now.
    pub async fn is_live(&self, peer: PeerId) -> bool {
        let inner = self.shared.inner.lock().await;
        inner.endpoint.is_live(&peer, self.name.as_bytes(), now())
    }

    /// The candidates `peer` announced in its session (`PROTOCOL.md §7`),
    /// written to `out`; returns how many. None without a session with keys.
    pub async fn peer_candidates(&self, peer: PeerId, out: &mut [Candidate]) -> usize {
        let inner = self.shared.inner.lock().await;
        let candidates = inner.endpoint.peer_candidates(&peer, self.name.as_bytes());
        for (slot, candidate) in out.iter_mut().zip(candidates) {
            *slot = *candidate;
        }
        candidates.len().min(out.len())
    }

    /// Turns the passive keepalive on or off for the session with `peer`, in
    /// place of the context's default, for that session's life.
    ///
    /// # Errors
    ///
    /// [`NodeError::NoSession`] without a session with `peer`.
    pub async fn set_passive_keepalive(&self, peer: PeerId, on: bool) -> Result<(), NodeError> {
        let mut inner = self.shared.inner.lock().await;
        inner
            .endpoint
            .set_passive_keepalive(peer, self.name.as_bytes(), on)
            .map_err(|_| NodeError::NoSession)?;
        drop(inner);
        self.shared.wake.signal(());
        Ok(())
    }

    /// Holds the session with `peer`, or releases it, for that session's
    /// life: a held session is never closed to make room for another
    /// (`PROTOCOL.md §5`). An application that keeps a peer connected holds
    /// its session again each time it opens.
    ///
    /// # Errors
    ///
    /// [`NodeError::NoSession`] without a session with `peer`.
    pub async fn hold(&self, peer: PeerId, held: bool) -> Result<(), NodeError> {
        let mut inner = self.shared.inner.lock().await;
        inner
            .endpoint
            .hold(peer, self.name.as_bytes(), held)
            .map_err(|_| NodeError::NoSession)?;
        Ok(())
    }

    /// Sends `data` to `peer`, which must have a session with keys.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub async fn send_to_peer(&self, peer: PeerId, data: &[u8]) -> Result<(), NodeError> {
        self.send_target(Op::Send(Target::Peer(peer), data)).await
    }

    async fn send_target(&self, op: Op<'_>) -> Result<(), NodeError> {
        let mut link_out = self.link_out().await;
        let mut guard = self.open().await?;
        let inner = &mut *guard;
        let output = match op {
            Op::Send(target, data) => with_policies!(
                inner,
                send(target, self.name.as_bytes(), data, DIRECT_PATH_MAX, now())
            ),
            Op::Connect(to) => with_policies!(inner, connect(to, self.name.as_bytes(), now())),
        }
        .map_err(NodeError::Send)?;
        match output {
            Output::Transmit { to, len } => {
                let packet = inner.out.get(..len).unwrap_or_default();
                match plan(inner.relay.as_ref(), inner.last_from.get(), to) {
                    Plan::Udp(at) => {
                        inner
                            .stats
                            .count(self.shared.datagrams.send_to(packet, at).await);
                    }
                    Plan::UdpAndTcp(at) => {
                        inner
                            .stats
                            .count(self.shared.datagrams.send_to(packet, at).await);
                        frame_for_link(&mut link_out, packet, &mut inner.stats);
                    }
                    Plan::Tcp | Plan::TcpControl => {
                        frame_for_link(&mut link_out, packet, &mut inner.stats);
                    }
                    Plan::KeepAlive | Plan::Nothing => {}
                }
            }
            Output::Event(event) => {
                #[cfg(feature = "stream")]
                inner.tell_channels_of_sessions(&event);
                if let Some((context, event)) = from_core(event) {
                    inner.deliver(&self.shared.events_ready, context, event);
                }
            }
            Output::Nothing => {}
        }
        drop(guard);
        drop(link_out);
        self.shared.wake.signal(());
        Ok(())
    }

    /// The link's outgoing slot: free, or holding a frame the runner could not
    /// take, the link being stuck. It waits for the runner's turn, which
    /// takes the frame without waiting for the link, never for the link.
    async fn link_out(&self) -> MutexGuard<'d, M, LinkOut> {
        loop {
            let link_out = self.shared.slot.link_out.lock().await;
            if link_out.len == 0 || link_out.blocked {
                return link_out;
            }
            drop(link_out);
            self.shared.wake.signal(());
            self.shared.link_room.wait().await;
        }
    }

    /// Closes the session with `peer`, sending one authenticated close.
    pub async fn close(&self, peer: PeerId, code: u16) {
        let mut link_out = self.link_out().await;
        let Ok(mut guard) = self.open().await else {
            return;
        };
        let inner = &mut *guard;
        if let Output::Transmit { to, len } =
            inner
                .endpoint
                .close(peer, self.name.as_bytes(), code, now(), &mut inner.out)
        {
            let packet = inner.out.get(..len).unwrap_or_default();
            match plan(inner.relay.as_ref(), inner.last_from.get(), to) {
                Plan::Udp(at) | Plan::UdpAndTcp(at) => {
                    inner
                        .stats
                        .count(self.shared.datagrams.send_to(packet, at).await);
                }
                Plan::Tcp | Plan::TcpControl => {
                    frame_for_link(&mut link_out, packet, &mut inner.stats);
                }
                Plan::KeepAlive | Plan::Nothing => {}
            }
        }
        // The core raises no event for a close of this side's: the channel is
        // reset here, as the peer's is on the close (DESIGN.md §8).
        #[cfg(feature = "stream")]
        inner.channels.session_closed(peer, self.name, code);
        drop(guard);
        drop(link_out);
        self.shared.wake.signal(());
    }

    /// The path to `peer`, and how it got there; `None` without a session.
    pub async fn path(&self, peer: PeerId) -> Option<PathInfo> {
        let inner = self.shared.inner.lock().await;
        inner.endpoint.path_info(&peer, self.name.as_bytes())
    }

    /// The channel binding of the session with `peer`: the hash of the
    /// handshake that opened it, the same at both ends and kept across key
    /// renewals (`PROTOCOL.md §5`). `None` without a session with
    /// keys.
    pub async fn channel_binding(&self, peer: PeerId) -> Option<ChannelBinding> {
        let inner = self.shared.inner.lock().await;
        inner.endpoint.channel_binding(&peer, self.name.as_bytes())
    }

    /// Sends a reliable message to the peer at `to` (feature `stream`): it
    /// arrives whole, once and in order, or the channel is reset. Waits while
    /// the channel's send buffer is full.
    ///
    /// # Errors
    ///
    /// [`NodeError::Message`] for a message that can never be sent, larger
    /// than the context's largest message included; or
    /// [`NodeError::ContextClosed`].
    #[cfg(feature = "stream")]
    pub async fn send_message(&self, to: &Address, data: &[u8]) -> Result<(), NodeError> {
        self.offer(to.peer_id(), Some(to), data).await
    }

    /// Sends a reliable message to a peer by its identity (feature `stream`):
    /// without its address, a dormant session waits for the peer to reopen it.
    ///
    /// # Errors
    ///
    /// As [`Self::send_message`].
    #[cfg(feature = "stream")]
    pub async fn send_message_to_peer(&self, peer: PeerId, data: &[u8]) -> Result<(), NodeError> {
        self.offer(peer, None, data).await
    }

    /// Lets `peer`'s channel hand out `bytes` more of its messages (feature
    /// `stream`, with [`ContextOptions::credit`]): each message spends its
    /// length plus [`convesso_stream::ELEMENT_COST`]. A channel starts with
    /// none, and returns to none at its reset and at the session's close, so
    /// the application grants again after those events. Nothing with credit
    /// off.
    ///
    /// # Errors
    ///
    /// [`NodeError::Message`] with the table-full error when no channel slot
    /// is free, or [`NodeError::ContextClosed`].
    #[cfg(feature = "stream")]
    pub async fn grant(&self, peer: PeerId, bytes: usize) -> Result<(), NodeError> {
        let mut guard = self.open().await?;
        let result = guard
            .channels
            .grant(peer, self.name.as_bytes(), bytes)
            .map_err(NodeError::Message);
        drop(guard);
        // A message held for want of credit may go now.
        self.shared.wake.signal(());
        result
    }

    #[cfg(feature = "stream")]
    async fn offer(
        &self,
        peer: PeerId,
        address: Option<&Address>,
        data: &[u8],
    ) -> Result<(), NodeError> {
        loop {
            {
                let mut guard = self.open().await?;
                let inner = &mut *guard;
                match inner.channels.send_message(
                    peer,
                    address,
                    self.name.as_bytes(),
                    data,
                    now(),
                    &mut inner.entropy,
                ) {
                    Ok(()) => {
                        self.shared.wake.signal(());
                        return Ok(());
                    }
                    Err(convesso_stream::SendError::Full) => {}
                    Err(error) => return Err(NodeError::Message(error)),
                }
            }
            self.slot.writable.wait().await;
        }
    }
}

/// A context's events, in order.
pub struct ContextEvents<'d, M: RawMutex, T: Tables, D: Datagrams> {
    shared: Shared<'d, M, T, D>,
    slot: &'d ContextSlot<'d, M>,
}

impl<M: RawMutex, T: Tables, D: Datagrams> ContextEvents<'_, M, T, D> {
    /// The next event, or `None` once the context is closed and every event
    /// before the close was read. A datagram's or a message's data is copied
    /// into `buf`, cut to its length: give a buffer as large as the largest
    /// expected.
    pub async fn next<'b>(&mut self, buf: &'b mut [u8]) -> Option<ContextEvent<'b>> {
        loop {
            // Waiting: nothing queued and the context open.
            let waiting = self
                .slot
                .with(|state| state.events.is_empty() && !state.closed)
                .unwrap_or(false);
            if !waiting {
                break;
            }
            self.slot.ready.wait().await;
        }
        let popped = self.slot.state.lock(|state| {
            let mut state = state.borrow_mut();
            if state.open {
                state.events.pop(buf)
            } else {
                None
            }
        });
        self.shared.events_room.signal(());
        match popped {
            Some(Event::Context(event)) => Some(event),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Closed,
    Connecting,
    Open,
}

/// The driver's task: spawn [`Runner::run`] from a task of the integrator's.
pub struct Runner<'d, M: RawMutex, T: Tables, D: Datagrams, L: Streams, I: Interfaces> {
    shared: Shared<'d, M, T, D>,
    link: L,
    interfaces: I,
    link_state: LinkState,
    /// What it reads into, in the slot, held for the runner's life.
    buffers: MutexGuard<'d, M, RunnerBuffers>,
    /// The link's bytes read and not yet given to the deframer.
    link_pending: (usize, usize),
}

/// What woke the runner.
enum Woken {
    Datagram(Result<(usize, SocketAddr), crate::socket::SocketError>),
    /// The link took bytes of what waited for it.
    LinkWrote(usize),
    Connected(Result<(), crate::socket::SocketError>),
    LinkRead(usize),
    LinkFailed,
    Deadline,
    Signal,
}

impl<'d, M: RawMutex, T: Tables, D: Datagrams, L: Streams, I: Interfaces>
    Runner<'d, M, T, D, L, I>
{
    /// Runs the driver. Never returns.
    pub async fn run(mut self) -> ! {
        loop {
            self.close_asked().await;
            self.flush_link_out().await;
            self.deframe().await;
            self.report_network().await;
            #[cfg(feature = "stream")]
            let deadline = self.drain().await;
            #[cfg(not(feature = "stream"))]
            let deadline = self.drain_core().await;
            let woken = self.wait(deadline).await;
            match woken {
                Woken::Datagram(Ok((len, from))) => self.datagram(len, from).await,
                Woken::Datagram(Err(_)) | Woken::Deadline | Woken::Signal => {}
                Woken::Connected(result) => self.connected(result).await,
                Woken::LinkRead(len) => self.link_pending = (0, len),
                Woken::LinkWrote(written) => self.buffers.link_tx.advance(written),
                Woken::LinkFailed => self.link_gone().await,
            }
        }
    }

    /// Closes the contexts whose handles asked for it.
    async fn close_asked(&mut self) {
        let mut inner = self.shared.inner.lock().await;
        while let Some((context, code)) = inner.close_asked() {
            inner.close_context(context, code);
        }
    }

    /// Waits for the next thing to do. The socket and the link are read
    /// whatever the application reads.
    async fn wait(&mut self, deadline: Option<Instant>) -> Woken {
        let link_idle = self.link_pending.0 >= self.link_pending.1;
        let relay = self.shared.inner.lock().await.relay.get();
        let Self {
            shared,
            link,
            link_state,
            buffers,
            ..
        } = self;
        let RunnerBuffers {
            rx,
            link_rx,
            link_tx,
            ..
        } = &mut **buffers;
        let datagrams = shared.datagrams;
        let recv = datagrams.recv_from(rx);
        let link_op = async {
            match (*link_state, relay) {
                (LinkState::Connecting, Some(relay)) => {
                    Woken::Connected(link.connect(relay.primary).await)
                }
                // A frame waits: the link writes it, and reads once it is
                // gone. A `Streams` reads and writes through one `&mut`, so
                // only the link's reads pause; the socket, the deadlines and
                // the signals go on, and a write dropped took nothing.
                (LinkState::Open, _) if link_tx.pending() => match link.write(link_tx.head()).await
                {
                    Ok(0) | Err(_) => Woken::LinkFailed,
                    Ok(written) => Woken::LinkWrote(written),
                },
                (LinkState::Open, _) if link_idle => match link.read(link_rx).await {
                    Ok(0) | Err(_) => Woken::LinkFailed,
                    Ok(len) => Woken::LinkRead(len),
                },
                _ => core::future::pending().await,
            }
        };
        let timer = async {
            match deadline {
                Some(at) => Timer::at(embassy_time::Instant::from_millis(at.as_millis())).await,
                None => core::future::pending().await,
            }
        };
        let signal = select(shared.wake.wait(), shared.events_room.wait());
        match select4(recv, link_op, timer, signal).await {
            Either4::First(result) => Woken::Datagram(result),
            Either4::Second(woken) => woken,
            Either4::Third(()) => Woken::Deadline,
            Either4::Fourth(_) => Woken::Signal,
        }
    }

    /// A datagram from `from`, in `rx[..len]`.
    async fn datagram(&mut self, len: usize, from: SocketAddr) {
        let from = canonical(from);
        let mut guard = self.shared.inner.lock().await;
        let inner = &mut *guard;
        inner.last_from = Maybe::Some(from);
        let is_relay = inner
            .relay
            .is_some_and(|relay| relay.primary == from || relay.other == Some(from));
        let RunnerBuffers { rx, link_tx, .. } = &mut *self.buffers;
        let packet = rx.get_mut(..len).unwrap_or_default();
        let output = if is_relay {
            with_policies!(inner, handle_relay_packet(packet, Link::Udp, now()))
        } else {
            let (source, source_len) = encode_ip(from);
            with_policies!(
                inner,
                handle_packet(
                    packet,
                    Source::Direct(source.get(..source_len).unwrap_or_default()),
                    now()
                )
            )
        };
        Self::execute(
            self.shared,
            &mut self.link,
            &mut self.link_state,
            link_tx,
            inner,
            output,
        )
        .await;
    }

    /// Carries out one output of a handled packet.
    async fn execute(
        shared: Shared<'d, M, T, D>,
        link: &mut L,
        link_state: &mut LinkState,
        link_tx: &mut LinkTx,
        inner: &mut Inner<'d, M, T>,
        output: Output<'_>,
    ) {
        match output {
            Output::Transmit { to, len } => {
                let plan = plan(inner.relay.as_ref(), inner.last_from.get(), to);
                Self::carry(shared, link, link_state, link_tx, inner, plan, len).await;
            }
            #[cfg(feature = "stream")]
            Output::Event(convesso_core::endpoint::Event::Frame {
                peer,
                context,
                kind,
                data,
                connected,
                ..
            }) => {
                if connected {
                    inner
                        .channels
                        .session_opened(peer, context, &mut inner.entropy);
                }
                inner
                    .channels
                    .handle_frame(peer, context, kind, data, now());
                if connected {
                    inner.deliver(
                        &shared.events_ready,
                        Some(context),
                        Event::Context(ContextEvent::Connected { peer }),
                    );
                }
            }
            Output::Event(event) => {
                #[cfg(feature = "stream")]
                inner.tell_channels_of_sessions(&event);
                if let Some((context, event)) = from_core(event) {
                    #[cfg(feature = "stream")]
                    inner.tell_channels(context, &event);
                    inner.deliver(&shared.events_ready, context, event);
                }
            }
            Output::Nothing => {}
        }
    }

    /// Sends `inner.out[..len]` as `plan` says.
    async fn carry(
        shared: Shared<'d, M, T, D>,
        link: &mut L,
        link_state: &mut LinkState,
        link_tx: &mut LinkTx,
        inner: &mut Inner<'d, M, T>,
        plan: Plan,
        len: usize,
    ) {
        let packet = inner.out.get(..len).unwrap_or_default();
        let udp = match plan {
            Plan::Udp(at) | Plan::UdpAndTcp(at) => Some(at),
            _ => None,
        };
        if let Some(at) = udp {
            inner
                .stats
                .count(shared.datagrams.send_to(packet, at).await);
        }
        let queued = match plan {
            Plan::Tcp | Plan::TcpControl | Plan::UdpAndTcp(_) if *link_state == LinkState::Open => {
                framing::prefix(packet).map(|prefix| {
                    let queued = link_tx.push(&prefix, packet, plan == Plan::TcpControl);
                    if queued == Queued::Taken {
                        inner.stats.link_frames_sent += 1;
                    }
                    queued
                })
            }
            Plan::KeepAlive if *link_state == LinkState::Open => {
                let queued = link_tx.push(&[], &KEEPALIVE, true);
                if queued == Queued::Taken {
                    inner.stats.keepalives_sent += 1;
                }
                Some(queued)
            }
            _ => None,
        };
        match queued {
            Some(Queued::Dropped) => inner.stats.link_frames_dropped += 1,
            Some(Queued::NoRoom) => {
                // A link that cannot take a control frame is stuck: closed,
                // as the relay closes one that cannot take its answers.
                inner.stats.link_frames_dropped += 1;
                link.close();
                link_tx.clear();
                *link_state = LinkState::Closed;
                inner.endpoint.relay_link_closed(now());
            }
            _ => {}
        }
    }

    /// Calls the core, and the channels, until neither has anything due;
    /// returns the earlier of their next deadlines.
    #[cfg(feature = "stream")]
    async fn drain(&mut self) -> Option<Instant> {
        loop {
            let core = self.drain_core().await;
            let (stream, worked) = self.drain_stream().await;
            if !worked {
                return [core, stream].into_iter().flatten().min();
            }
        }
    }

    /// Calls the channels until they have nothing due: each frame and each
    /// dial to the core, each event to its context. Returns their deadline,
    /// and whether they did anything.
    #[cfg(feature = "stream")]
    async fn drain_stream(&mut self) -> (Option<Instant>, bool) {
        use convesso_stream::{Event as StreamEvent, Poll as StreamPoll};
        let mut worked = false;
        loop {
            let mut guard = self.shared.inner.lock().await;
            let inner = &mut *guard;
            // A context's message is handed out only with room for it in its
            // queue: otherwise its channel keeps it, and its window closes;
            // the other contexts go on.
            let contexts = &inner.contexts;
            let deliver = |context: &Name| {
                contexts.get(context).is_some_and(|open| {
                    open.slot.is_some_and(|slot| {
                        slot.with(|state| state.events.deliverable(open.max_message))
                            .unwrap_or(false)
                    })
                })
            };
            let output = match inner.channels.poll_with(now(), deliver, &mut inner.frame) {
                StreamPoll::SendFrame {
                    peer,
                    context,
                    kind,
                    len,
                } => {
                    let frame = inner.frame.get(..len).unwrap_or_default();
                    match inner.endpoint.send_frame(
                        peer,
                        context.as_bytes(),
                        kind,
                        frame,
                        now(),
                        &mut Policies::<M, T>(&mut inner.contexts),
                        &mut inner.entropy,
                        &mut inner.out,
                    ) {
                        Ok(output) => Some(output),
                        Err(_) => {
                            inner.channels.frame_refused(now());
                            None
                        }
                    }
                }
                StreamPoll::Dial { address, context } => inner
                    .endpoint
                    .connect(
                        &address,
                        context.as_bytes(),
                        now(),
                        &mut Policies::<M, T>(&mut inner.contexts),
                        &mut inner.entropy,
                        &mut inner.out,
                    )
                    .ok(),
                StreamPoll::Event(StreamEvent::Message {
                    peer,
                    context,
                    data,
                }) => {
                    if let Some(slot) = inner.contexts.get(&context).and_then(|open| open.slot) {
                        slot.push(Event::Context(ContextEvent::Message { peer, data }));
                    }
                    None
                }
                StreamPoll::Event(StreamEvent::Reset {
                    peer,
                    context,
                    reason,
                }) => {
                    if let Some(slot) = inner.contexts.get(&context).and_then(|open| open.slot) {
                        slot.push(Event::Context(ContextEvent::ChannelReset { peer, reason }));
                    }
                    None
                }
                StreamPoll::Event(StreamEvent::Writable { context, .. }) => {
                    if let Some(slot) = inner.contexts.get(&context).and_then(|open| open.slot) {
                        slot.writable.signal(());
                    }
                    None
                }
                StreamPoll::Wait(at) => return (Some(at), worked),
                StreamPoll::Idle => return (None, worked),
            };
            worked = true;
            if let Some(Output::Transmit { to, len }) = output {
                let plan = plan(inner.relay.as_ref(), inner.last_from.get(), to);
                Self::carry(
                    self.shared,
                    &mut self.link,
                    &mut self.link_state,
                    &mut self.buffers.link_tx,
                    inner,
                    plan,
                    len,
                )
                .await;
            }
        }
    }

    /// Calls the core until it has nothing due; returns its next deadline.
    async fn drain_core(&mut self) -> Option<Instant> {
        loop {
            let mut guard = self.shared.inner.lock().await;
            let inner = &mut *guard;
            let poll = with_policies!(inner, poll(now()));
            match poll {
                Poll::Transmit { to, len } => {
                    let plan = plan(inner.relay.as_ref(), inner.last_from.get(), to);
                    Self::carry(
                        self.shared,
                        &mut self.link,
                        &mut self.link_state,
                        &mut self.buffers.link_tx,
                        inner,
                        plan,
                        len,
                    )
                    .await;
                }
                Poll::Event(event) => {
                    #[cfg(feature = "stream")]
                    inner.tell_channels_of_sessions(&event);
                    if let Some((context, event)) = from_core(event) {
                        #[cfg(feature = "stream")]
                        inner.tell_channels(context, &event);
                        inner.deliver(&self.shared.events_ready, context, event);
                    }
                }
                // The embedded driver runs no KEM operation yet: the
                // upgrade that asked fails at the operation's deadline.
                Poll::Kem(_) => {}
                Poll::OpenRelayLink => self.link_state = LinkState::Connecting,
                Poll::CloseRelayLink => {
                    self.link.close();
                    self.link_state = LinkState::Closed;
                    self.link_pending = (0, 0);
                }
                Poll::Wait(at) => return Some(at),
                Poll::Idle => return None,
            }
        }
    }

    /// The link the core asked for opened, or did not.
    async fn connected(&mut self, result: Result<(), crate::socket::SocketError>) {
        let opened = result.is_ok() && self.link.write_all(&PREAMBLE).await.is_ok();
        let mut inner = self.shared.inner.lock().await;
        if opened {
            self.link_state = LinkState::Open;
            self.buffers.deframer.reset();
            self.buffers.link_tx.clear();
            self.link_pending = (0, 0);
            inner.endpoint.relay_link_opened(now());
        } else {
            self.link.close();
            self.link_state = LinkState::Closed;
            inner.endpoint.relay_link_closed(now());
        }
    }

    /// The link closed or failed.
    async fn link_gone(&mut self) {
        self.link.close();
        self.link_state = LinkState::Closed;
        self.link_pending = (0, 0);
        self.buffers.link_tx.clear();
        let mut link_out = self.shared.link_out.lock().await;
        link_out.len = 0;
        link_out.blocked = false;
        drop(link_out);
        self.shared.link_room.signal(());
        self.shared
            .inner
            .lock()
            .await
            .endpoint
            .relay_link_closed(now());
    }

    /// Gives the core the link's packets read so far.
    async fn deframe(&mut self) {
        while self.link_pending.0 < self.link_pending.1 {
            let (start, end) = self.link_pending;
            let RunnerBuffers {
                rx,
                link_rx,
                deframer,
                link_tx,
            } = &mut *self.buffers;
            let (used, result) = deframer.feed(link_rx.get(start..end).unwrap_or_default());
            self.link_pending.0 = start + used;
            match result {
                Deframed::NeedMore => break,
                Deframed::KeepAlive => {
                    self.shared
                        .inner
                        .lock()
                        .await
                        .endpoint
                        .relay_keepalive_received(now());
                }
                Deframed::Closed(_) => {
                    self.link_gone().await;
                    break;
                }
                Deframed::Packet(packet) => {
                    let len = packet.len();
                    if let Some(slot) = rx.get_mut(..len) {
                        slot.copy_from_slice(packet);
                    }
                    let mut guard = self.shared.slot.inner.lock().await;
                    let inner = &mut *guard;
                    let packet = rx.get_mut(..len).unwrap_or_default();
                    let output =
                        with_policies!(inner, handle_relay_packet(packet, Link::Tcp, now()));
                    Self::execute(
                        self.shared,
                        &mut self.link,
                        &mut self.link_state,
                        link_tx,
                        inner,
                        output,
                    )
                    .await;
                }
            }
        }
    }

    /// Moves what the application framed for the link to what waits for it,
    /// when there is room; a frame for a link that is gone is dropped. The
    /// lock is held for a copy, never across a write.
    async fn flush_link_out(&mut self) {
        let mut link_out = self.shared.link_out.lock().await;
        if link_out.len == 0 {
            link_out.blocked = false;
            return;
        }
        let taken = if self.link_state == LinkState::Open {
            let frame = link_out.bytes.get(..link_out.len).unwrap_or_default();
            self.buffers.link_tx.push(frame, &[], false) == Queued::Taken
        } else {
            // A frame for a link that is gone: dropped.
            link_out.len = 0;
            false
        };
        if taken {
            link_out.len = 0;
        }
        link_out.blocked = link_out.len != 0;
        drop(link_out);
        self.shared.link_room.signal(());
        if taken {
            self.shared.inner.lock().await.stats.link_frames_sent += 1;
        }
    }

    /// Reports the interfaces again, when the application said the network
    /// changed.
    async fn report_network(&mut self) {
        let mut inner = self.shared.inner.lock().await;
        if inner.report_interfaces {
            inner.report_interfaces = false;
            let locals = local_addresses(&self.interfaces, self.shared.datagrams.local_port());
            inner.endpoint.set_local_addresses(&locals[..]);
        }
    }
}
