//! The convesso relay server (`PROTOCOL.md §6`), sans-IO.
//!
//! A relay is a convesso endpoint serving one context, `convesso-relay`. Each
//! client opens a session with it; the client's frames travel as that
//! session's datagrams, and the relay forwards the packets they carry between
//! the keys it authenticated. It reads none of them.
//!
//! ```text
//! inputs                                 outputs (Relay::next_action)
//!   udp(packet, from)                      Action::Udp { to, packet }
//!   link_opened(id, from) / link_bytes      Action::Link { id, bytes }  (framed)
//!   link_closed(id) / set_link_backlog      Action::Close { id }
//!   poll(now)                              deadlines
//! ```
//!
//! What it trusts, and when:
//! - a client's UDP address only from a transport packet that opened under
//!   that client's keys with a counter above every one accepted before; a TCP
//!   link's binding to a key from any transport packet that opened under that
//!   key on the link, whatever arrived over UDP meanwhile;
//! - nothing to an address that is not confirmed beyond the handshake's own
//!   answer, which is never larger than what it answers;
//! - the sender of every deliver is the key of the session the forward
//!   arrived on.
//!
//! Every limit drops; the relay never waits for anyone. It answers each
//! keep-alive on a link with one keep-alive, and starts none. Sockets, timers
//! and the TLS wrapper are the driver's.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use convesso_core::dos::Source;
use convesso_core::endpoint::{CLOSE_UPGRADE_FAILED, Endpoint, Event, Output, Poll, Target, To};
use convesso_core::handshake::{
    Admission, Decision, Entropy, RefusalCode, ResponderError, messages::is_first_contact_type,
};
use convesso_core::identity::{Address, Identity, PeerId};
use convesso_core::pq::BoundPq;
use convesso_core::relay::framing::{self, Deframed, Deframer, PREAMBLE};
use convesso_core::relay::{self, Frame, Link};
use convesso_core::storage::Server;
use convesso_core::time::Instant;
use convesso_core::upgrade::{KemHandle, KemRequest, KemResult, OBJECT_AT};
use convesso_core::wire::VERSION_BYTE;

mod asked;
use asked::Asked;
mod tofu;
pub use tofu::{PROBATION_FOR, PROMOTE_AFTER, STABLE_FOR};
use tofu::{Proof, Tofu, Write};

/// The driver's name for a TCP link.
pub type LinkId = u64;

/// A client's limits, counting TCP and UDP together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of forwards a second.
    pub bytes_per_second: u64,
    /// Bytes of forwards at once.
    pub bytes_burst: u64,
    /// Forwards a second.
    pub packets_per_second: u64,
    /// Forwards at once.
    pub packets_burst: u64,
}

impl Default for Limits {
    /// 2.5 MB/s with a 10 MB burst, 5,000 packets a second: a tunnel's ssh,
    /// desktop sessions and ordinary sync fit; a bulk backup reaches it.
    fn default() -> Self {
        Self {
            bytes_per_second: 2_500_000,
            bytes_burst: 10_000_000,
            packets_per_second: 5_000,
            packets_burst: 5_000,
        }
    }
}

/// The relay's own limits and timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// The limits of a client the policy accepts without a class of its own.
    pub limits: Limits,
    /// First contacts carried to one recipient a second.
    pub first_contacts_per_recipient: u64,
    /// First contacts carried to one recipient at once.
    pub first_contacts_burst: u64,
    /// First contacts to the relay a second from one IP address.
    pub handshakes_per_ip: u64,
    /// First contacts to the relay at once from one IP address.
    pub handshakes_burst: u64,
    /// TCP links open at once from one IP address: several devices behind one
    /// NAT must fit.
    pub links_per_ip: usize,
    /// TCP links open at once from one IPv6 /64, where every device has an
    /// address of its own: an IPv6 LAN must fit, and one attacker's /64 no
    /// longer has 2^64 addresses to use.
    pub links_per_v6_prefix: usize,
    /// TCP links of one prefix (an IPv4 address, an IPv6 /64) waiting for
    /// their binding at once: as many as `links_per_ip`, so that the devices
    /// behind one NAT that reconnect together are never refused for it.
    pub unbound_per_prefix: usize,
    /// TCP links waiting for their binding at once, over all prefixes.
    pub max_unbound_links: usize,
    /// TCP links at once, over all prefixes: set it under the process's limit
    /// of open files, with room for the relay's own.
    pub max_links: usize,
    /// A TCP link that has not bound to a key this long after it was
    /// accepted is closed. Sends nothing.
    pub bind_within: Duration,
    /// New TCP links a second from one prefix, after a burst of as many as
    /// it may hold (`links_per_ip`, or `links_per_v6_prefix` for a /64). A
    /// link gives its token back when it binds.
    pub new_links_per_prefix: u64,
    /// New TCP links a second, over all addresses. It bounds links that
    /// have not bound to a key: a link gives its token back when it binds,
    /// and a prefix's first link waiting to bind is never refused for it.
    pub new_links_per_second: u64,
    /// New TCP links at once.
    pub new_links_burst: u64,
    /// Bytes a recipient's TCP link may have waiting to be written before
    /// packets for it are dropped.
    pub queue_per_recipient: usize,
    /// A link on which nothing arrives for this long is closed. Sends nothing.
    pub link_silence: Duration,
    /// At most one not-connected notice this often per sender and recipient.
    pub not_connected_every: Duration,
    /// Clients told a recipient is not connected that are told when it
    /// arrives, per recipient: the newest are kept. 0 tells none.
    pub seekers_per_recipient: usize,
    /// Recipients not connected that one sender's forwards are remembered for,
    /// for its notices and its arrivals: the most recently asked are kept.
    /// At least 1.
    pub asked_per_sender: usize,
    /// Pairs of sender and recipient remembered over all senders, about 500
    /// bytes each: the most recently asked are kept. At least 1.
    pub asked_total: usize,
    /// Client keys on probation, first seen within [`PROBATION_FOR`], in
    /// memory only, about 150 bytes each: the oldest goes first. At least 1.
    pub tofu_probation: usize,
    /// Stable client keys, present within [`STABLE_FOR`] and written through
    /// the driver ([`Action::Remember`]), about 100 bytes each: an expired
    /// one goes first, else the least recently present. At least 1.
    pub tofu_stable: usize,
    /// Keys first seen an hour that one prefix (an IPv4 address, an IPv6
    /// /64) may put on probation. A client beyond it is served unrecorded,
    /// and its key taken at a later proof, once the prefix has room again.
    pub tofu_new_per_prefix_hour: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            first_contacts_per_recipient: 20,
            first_contacts_burst: 5,
            handshakes_per_ip: 20,
            handshakes_burst: 20,
            links_per_ip: 64,
            links_per_v6_prefix: 1024,
            unbound_per_prefix: 64,
            max_unbound_links: 4096,
            max_links: 65_536,
            // Longer than a relay dial (15 s): a client whose relay session
            // goes unanswered gives up first, and waits its longer backoff.
            bind_within: Duration::from_secs(20),
            new_links_per_prefix: 2,
            new_links_per_second: 5,
            new_links_burst: 50,
            queue_per_recipient: 256 * 1024,
            link_silence: Duration::from_secs(180),
            not_connected_every: Duration::from_secs(1),
            seekers_per_recipient: 32,
            asked_per_sender: 64,
            // About 100 MB.
            asked_total: 200_000,
            // About 15 MB and 10 MB.
            tofu_probation: 100_000,
            tofu_stable: 100_000,
            tofu_new_per_prefix_hour: 16,
        }
    }
}

/// UDP to a client is proven while an authenticated UDP packet from it arrived
/// this recently (`PROTOCOL.md §6`).
pub const UDP_PROVEN_FOR: Duration = convesso_core::endpoint::UDP_PROVEN_FOR;

/// The largest packet the relay sends a client: a deliver of the largest
/// carried packet, sealed.
const MAX_OUT: usize = 2048;

/// A link gets at most one keep-alive answer this often: those that arrive
/// sooner are answered once, when it is up. A client sends one a minute and
/// waits 20 seconds for its answer, so a second costs it nothing, while a
/// flood of keep-alives costs the relay one answer a second. Sends at most
/// what a client asked for.
const ANSWER_EVERY: Duration = Duration::from_secs(1);

/// A client with no link, no proven UDP and no session for this long is
/// forgotten: nothing could reach it anyway, and a relay open to everyone must
/// not keep every key that ever handshook.
const FORGET_AFTER: Duration = Duration::from_secs(600);

/// The operator's decision about a client key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Refuse it, with this code, in the authenticated refusal.
    Refuse(RefusalCode),
    /// Accept it, with these limits, or the configuration's.
    Accept(Option<Limits>),
}

/// The operator's admission policy.
pub trait Policy {
    /// Whether `peer` may use the relay.
    fn admit(&mut self, peer: &PeerId) -> Admit;
}

/// Anyone may use the relay, within the default limits.
#[derive(Debug, Clone, Copy, Default)]
pub struct Open;

impl Policy for Open {
    fn admit(&mut self, _peer: &PeerId) -> Admit {
        Admit::Accept(None)
    }
}

/// What the driver does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send a UDP datagram.
    Udp {
        /// To whom.
        to: SocketAddr,
        /// The datagram.
        packet: Vec<u8>,
    },
    /// Write bytes on a TCP link: the preamble, or framed packets.
    Link {
        /// The link.
        id: LinkId,
        /// The bytes, framed.
        bytes: Vec<u8>,
    },
    /// Close a TCP link; it is forgotten.
    Close {
        /// The link.
        id: LinkId,
    },
    /// Run a KEM operation of an upgrade (`PROTOCOL.md §3`), and answer it
    /// with [`Relay::kem_done`]; its input is [`Relay::kem_input`]. The relay
    /// goes on meanwhile.
    Kem(KemRequest),
    /// Write this client's stable key, with the time it is written: the
    /// client was present then. Given back with [`Relay::restore_key`] at
    /// start, it keeps the client's key across restarts.
    Remember {
        /// The client.
        peer: PeerId,
        /// The `pq_key_hash` of its static KEM key.
        hash: [u8; 32],
    },
    /// Delete what was written for this client: its entry expired or made
    /// room.
    Forget {
        /// The client.
        peer: PeerId,
    },
    /// A relay session of this client presented another static key than
    /// the one kept, and was closed: for the operator's log. A session that
    /// could not open what the relay encapsulated to the kept key fails as a
    /// lost one does, and is not reported.
    Conflict {
        /// The client.
        peer: PeerId,
        /// The hash kept.
        kept: [u8; 32],
    },
}

/// A token bucket in thousandths of a token, refilled from the time given.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    level: u64,
    at: Instant,
}

impl Bucket {
    fn full(burst: u64, now: Instant) -> Self {
        Self {
            level: burst.saturating_mul(1000),
            at: now,
        }
    }

    fn take(&mut self, amount: u64, rate: u64, burst: u64, now: Instant) -> bool {
        let elapsed = now.as_millis().saturating_sub(self.at.as_millis());
        self.level = self
            .level
            .saturating_add(elapsed.saturating_mul(rate))
            .min(burst.saturating_mul(1000));
        self.at = now;
        let need = amount.saturating_mul(1000);
        if self.level >= need {
            self.level -= need;
            true
        } else {
            false
        }
    }

    /// Whether a token is there at `now`, taking none.
    fn ready(&mut self, rate: u64, burst: u64, now: Instant) -> bool {
        self.take(0, rate, burst, now) && self.level >= 1000
    }

    /// Gives back one token taken, up to the burst.
    fn give_back(&mut self, burst: u64) {
        self.level = self
            .level
            .saturating_add(1000)
            .min(burst.saturating_mul(1000));
    }
}

/// Where a packet came from, or goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Dest {
    Udp(SocketAddr),
    Link(LinkId),
}

impl Dest {
    /// The driver-side source for the core's DoS checks: up to 18 bytes.
    fn label(self) -> ([u8; 19], usize) {
        let mut label = [0u8; 19];
        match self {
            Self::Udp(addr) => {
                let (ip, len) = match addr.ip() {
                    IpAddr::V4(ip) => {
                        label[1..5].copy_from_slice(&ip.octets());
                        (5, 7)
                    }
                    IpAddr::V6(ip) => {
                        label[1..17].copy_from_slice(&ip.octets());
                        (17, 19)
                    }
                };
                label[0] = b'U';
                if let Some(field) = label.get_mut(ip..len) {
                    field.copy_from_slice(&addr.port().to_le_bytes());
                }
                (label, len)
            }
            Self::Link(id) => {
                label[0] = b'L';
                label[1..9].copy_from_slice(&id.to_le_bytes());
                (label, 9)
            }
        }
    }

    /// The destination a label names: the inverse of [`Self::label`].
    fn from_label(label: &[u8]) -> Option<Self> {
        match label {
            [b'U', a, b, c, d, lo, hi] => Some(Self::Udp(SocketAddr::new(
                IpAddr::from([*a, *b, *c, *d]),
                u16::from_le_bytes([*lo, *hi]),
            ))),
            [b'U', rest @ ..] if rest.len() == 18 => {
                let ip: [u8; 16] = rest.get(..16)?.try_into().ok()?;
                let port: [u8; 2] = rest.get(16..)?.try_into().ok()?;
                Some(Self::Udp(SocketAddr::new(
                    IpAddr::from(ip),
                    u16::from_le_bytes(port),
                )))
            }
            [b'L', id @ ..] => Some(Self::Link(u64::from_le_bytes(id.try_into().ok()?))),
            _ => None,
        }
    }
}

/// A client's UDP address in one family, and when it last proved itself.
#[derive(Debug, Clone, Copy)]
struct Udp {
    address: SocketAddr,
    at: Instant,
}

struct Client {
    peer: PeerId,
    limits: Limits,
    address: Option<Address>,
    link: Option<LinkId>,
    /// Its UDP address over IPv4 and over IPv6: a dual-stack client has both.
    udp4: Option<Udp>,
    udp6: Option<Udp>,
    /// When the client last handshook or authenticated a packet.
    seen: Instant,
    bytes: Bucket,
    packets: Bucket,
    first_contacts: Bucket,
}

impl Client {
    fn new(peer: PeerId, limits: Limits, config: &Config, now: Instant) -> Self {
        Self {
            peer,
            limits,
            address: None,
            link: None,
            udp4: None,
            udp6: None,
            seen: now,
            bytes: Bucket::full(limits.bytes_burst, now),
            packets: Bucket::full(limits.packets_burst, now),
            first_contacts: Bucket::full(config.first_contacts_burst, now),
        }
    }

    /// Its UDP address in `address`'s family.
    const fn udp_like(&mut self, address: SocketAddr) -> &mut Option<Udp> {
        if address.is_ipv4() {
            &mut self.udp4
        } else {
            &mut self.udp6
        }
    }

    /// The proven UDP address that last carried an authenticated packet.
    fn udp(&self, now: Instant) -> Option<SocketAddr> {
        [self.udp4, self.udp6]
            .into_iter()
            .flatten()
            .filter(|udp| now < udp.at.saturating_add(UDP_PROVEN_FOR))
            .max_by_key(|udp| udp.at)
            .map(|udp| udp.address)
    }

    fn udp_proven(&self, now: Instant) -> bool {
        self.udp(now).is_some()
    }

    /// Where packets for this client go now, if anywhere.
    fn path(&self, now: Instant) -> Option<Dest> {
        self.udp(now)
            .map(Dest::Udp)
            .or_else(|| self.link.map(Dest::Link))
    }

    /// Whether a packet for this client can reach it now.
    fn reachable(&self, now: Instant) -> bool {
        self.path(now).is_some()
    }
}

struct LinkState {
    from: SocketAddr,
    deframer: Box<Deframer>,
    last_received: Instant,
    bound: Option<[u8; 32]>,
    /// When the relay accepted it.
    opened: Instant,
    /// Not bound yet: counted among its prefix's links waiting for their
    /// binding until it binds or goes.
    waiting: bool,
    backlog: usize,
    /// When the link last got a keep-alive answer.
    answered: Option<Instant>,
    /// A keep-alive arrived too soon after the last answer: it is answered
    /// at `answered + ANSWER_EVERY`.
    answer_owed: bool,
}

struct IpState {
    links: usize,
}

/// What the relay holds for one prefix: an IPv4 address, or an IPv6 /64.
struct PrefixState {
    /// Its links, bound or not.
    links: usize,
    /// Its links waiting for their binding, oldest first.
    unbound: VecDeque<LinkId>,
    handshakes: Bucket,
    new_links: Bucket,
}

/// How many links a prefix may open at once before its rate holds it: as
/// many as it may hold, `links_per_ip` for an IPv4 address and
/// `links_per_v6_prefix` for an IPv6 /64.
fn link_burst(config: &Config, prefix: IpAddr) -> u64 {
    let links = if prefix.is_ipv4() {
        config.links_per_ip
    } else {
        config.links_per_v6_prefix
    };
    u64::try_from(links).unwrap_or(u64::MAX)
}

/// The prefix the relay's limits count an address in: an IPv4 address
/// itself, an IPv6 address's first 64 bits, the IPv4-mapped ones as IPv4.
fn prefix_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let bits = u128::from(v6) & !((1u128 << 64) - 1);
                IpAddr::V6(bits.into())
            }
        },
    }
}

/// The policy as the core's admission: records the limits of each client the
/// operator accepts, and authenticates it by the static KEM key it first
/// proved, or by whichever it proves when it has proved none yet.
struct Admitting<'a, P> {
    policy: &'a mut P,
    clients: &'a mut HashMap<[u8; 32], Client>,
    tofu: &'a Tofu,
    config: &'a Config,
    now: Instant,
}

impl<P: Policy> Admission for Admitting<'_, P> {
    fn admit(&mut self, peer: &PeerId, context: &[u8]) -> Decision {
        if context != relay::CONTEXT {
            return Decision::Refuse {
                code: RefusalCode::BUSY,
                psk: None,
            };
        }
        match self.policy.admit(peer) {
            Admit::Refuse(code) => Decision::Refuse { code, psk: None },
            Admit::Accept(limits) => {
                let limits = limits.unwrap_or(self.config.limits);
                self.clients
                    .entry(*peer.as_bytes())
                    .and_modify(|client| {
                        client.limits = limits;
                        client.seen = self.now;
                    })
                    .or_insert_with(|| Client::new(*peer, limits, self.config, self.now));
                Decision::Accept {
                    psk: None,
                    pq: self.bound(peer),
                }
            }
        }
    }

    /// The relay dials a client only to reach it again: by the key it knows.
    fn pq(&mut self, peer: &PeerId, _context: &[u8]) -> BoundPq {
        self.bound(peer)
    }
}

impl<P> Admitting<'_, P> {
    /// How the upgrade authenticates `peer`: by the key the relay keeps for
    /// it, or, for a client it keeps none of, by whichever it proves, taken
    /// on its first authenticated packet.
    fn bound(&self, peer: &PeerId) -> BoundPq {
        match self.tofu.kept(peer, self.now) {
            Some(hash) => BoundPq::ExpectedHash(hash),
            None => BoundPq::VerifyUpperLayer,
        }
    }
}

/// A relay.
pub struct Relay<P, E> {
    endpoint: Endpoint<Server>,
    /// The relay's own address, which its endpoint holds too.
    address: Address,
    policy: P,
    entropy: E,
    config: Config,
    clients: HashMap<[u8; 32], Client>,
    /// The clients' static KEM keys, trusted on first use.
    tofu: Tofu,
    /// The client each confirmed UDP address or bound link belongs to: where
    /// the endpoint's packets for a session go back to its client.
    owners: HashMap<Dest, [u8; 32]>,
    links: HashMap<LinkId, LinkState>,
    ips: HashMap<IpAddr, IpState>,
    prefixes: HashMap<IpAddr, PrefixState>,
    /// Links waiting for their binding, over all prefixes.
    unbound: usize,
    /// The prefixes with links waiting for their binding, by how many: the
    /// one with the most gives way first when the relay holds as many as it
    /// may.
    crowded: std::collections::BTreeSet<(usize, IpAddr)>,
    new_links: Bucket,
    /// The forwards it could not carry: for the notices it limits and the
    /// arrivals it tells (`PROTOCOL.md §6`), bounded.
    asked: Asked,
    actions: VecDeque<Action>,
    out: Vec<u8>,
    /// The packet being handled already reported its sender's address: a
    /// question it carries needs no second answer.
    reported: bool,
    /// Bytes sent to each address that is not a confirmed client's, and bytes
    /// received from it: what the anti-amplification tests read.
    #[cfg(test)]
    unconfirmed: HashMap<Dest, (usize, usize)>,
    /// Each first contact forwarded, as its recipient and its ephemeral key:
    /// what the tests of a dial's attempts read.
    #[cfg(test)]
    first_contacts_forwarded: Vec<([u8; 32], [u8; 32])>,
    /// Each arrived frame sent: to whom, naming whom, when (ms).
    #[cfg(test)]
    arrivals_sent: Vec<([u8; 32], [u8; 32], u64)>,
}

fn is_first_contact(packet: &[u8]) -> bool {
    matches!(
        packet,
        [VERSION_BYTE, kind, ..] if is_first_contact_type(*kind)
    )
}

impl<P: Policy, E: Entropy> Relay<P, E> {
    /// A relay with `identity` and the static KEM key whose `pq_key_hash` is
    /// `pq_key`, admitting by `policy`, under `config`. The driver holds the
    /// key and its secret, and runs the [`Action::Kem`] operations.
    ///
    /// # Errors
    ///
    /// A [`ResponderError`] if the relay context cannot be served, which does
    /// not happen with a fresh endpoint.
    pub fn new(
        identity: Identity,
        pq_key: [u8; 32],
        policy: P,
        entropy: E,
        config: Config,
        now: Instant,
    ) -> Result<Self, ResponderError> {
        let address = *identity.address();
        let mut endpoint = Endpoint::new(identity, &[])?;
        endpoint.serve_relay_context()?;
        endpoint.set_pq_key(Some(pq_key));
        Ok(Self {
            endpoint,
            address,
            policy,
            entropy,
            config,
            clients: HashMap::new(),
            owners: HashMap::new(),
            links: HashMap::new(),
            ips: HashMap::new(),
            prefixes: HashMap::new(),
            unbound: 0,
            crowded: std::collections::BTreeSet::new(),
            new_links: Bucket::full(config.new_links_burst, now),
            asked: Asked::default(),
            tofu: Tofu::new(
                config.tofu_probation,
                config.tofu_stable,
                config.tofu_new_per_prefix_hour,
            ),
            actions: VecDeque::new(),
            out: vec![0; MAX_OUT],
            #[cfg(test)]
            unconfirmed: HashMap::new(),
            #[cfg(test)]
            first_contacts_forwarded: Vec::new(),
            #[cfg(test)]
            arrivals_sent: Vec::new(),
            reported: false,
        })
    }

    /// The relay's address, which clients pin.
    #[must_use]
    pub fn address(&self) -> Address {
        self.address
    }

    /// Gives the relay's boot an ordered epoch, greater at each start, such
    /// as the Unix time in milliseconds: the freshness of the first contacts
    /// it sends to wake its clients is judged by it (`PROTOCOL.md §3`).
    ///
    /// # Errors
    ///
    /// [`EpochTooLarge`](convesso_core::identity::EpochTooLarge) for an epoch
    /// of 2^63 or more.
    pub fn set_boot_epoch(&self, epoch: u64) -> Result<(), convesso_core::identity::EpochTooLarge> {
        match self.endpoint.identity() {
            Some(identity) => identity.set_boot_epoch(epoch),
            None => Ok(()),
        }
    }

    /// The next thing to do, if any.
    pub fn next_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// The input of the KEM operation `handle` names, when it has one beyond
    /// the request: the key to encapsulate to, or the ciphertext to
    /// decapsulate. Held until the operation is answered.
    #[must_use]
    pub fn kem_input(&self, handle: KemHandle) -> Option<&[u8]> {
        self.endpoint.kem_input(handle)
    }

    /// The answer to the [`Action::Kem`] operation `handle` names, with the
    /// object it made, if any: a key or a ciphertext. An answer that names no
    /// operation in flight, or comes after its upgrade ended, changes
    /// nothing.
    pub fn kem_done(&mut self, handle: KemHandle, result: &KemResult, object: &[u8], now: Instant) {
        if let Some(field) = self.out.get_mut(OBJECT_AT..OBJECT_AT + object.len()) {
            field.copy_from_slice(object);
        }
        let mut admission = Admitting {
            policy: &mut self.policy,
            clients: &mut self.clients,
            tofu: &self.tofu,
            config: &self.config,
            now,
        };
        let output = self.endpoint.kem_done(
            handle,
            result,
            now,
            &mut admission,
            &mut self.entropy,
            &mut self.out,
        );
        if let Output::Transmit { to, len } = output {
            self.emit(to, len, None, now);
        }
        self.drain(now);
    }

    /// A TCP link was accepted from `from`. Returns whether the relay keeps
    /// it; when it does not, an [`Action::Close`] follows.
    pub fn link_opened(&mut self, id: LinkId, from: SocketAddr, now: Instant) -> bool {
        let config = self.config;
        let prefix = prefix_of(from.ip());
        let ip_links = self.ips.get(&from.ip()).map_or(0, |ip| ip.links);
        let state = self.prefixes.entry(prefix).or_insert_with(|| PrefixState {
            links: 0,
            unbound: VecDeque::new(),
            handshakes: Bucket::full(config.handshakes_burst, now),
            new_links: Bucket::full(link_burst(&config, prefix), now),
        });
        let waiting = state.unbound.len();
        let link_burst = link_burst(&config, prefix);
        // Tokens are looked at here and taken only once the link is kept: a
        // refused link spends nothing, so that a device's retries after a
        // refusal still find their prefix's budget.
        let mut refused = self.links.len() >= config.max_links
            || ip_links >= config.links_per_ip
            || (prefix.is_ipv6() && state.links >= config.links_per_v6_prefix)
            || waiting >= config.unbound_per_prefix
            || !state
                .new_links
                .ready(config.new_links_per_prefix, link_burst, now);
        // The global budget bounds links that have not bound. A prefix's
        // first link waiting to bind takes a token if there is one, and is
        // not refused for its lack: a device opens one link at a time, and
        // no flood of anonymous links from elsewhere can keep it out.
        let global = !refused
            && self
                .new_links
                .ready(config.new_links_per_second, config.new_links_burst, now);
        if !refused && !global && waiting > 0 {
            refused = true;
        }
        // When the relay holds as many waiting links as it may, the prefix
        // with the most gives its oldest up, if it has more than this one
        // would.
        if !refused && self.unbound >= config.max_unbound_links {
            match self.crowded.last().copied() {
                Some((count, crowded)) if count > waiting + 1 => {
                    let oldest = self
                        .prefixes
                        .get(&crowded)
                        .and_then(|state| state.unbound.front().copied());
                    if let Some(oldest) = oldest {
                        self.actions.push_back(Action::Close { id: oldest });
                        self.forget_link(oldest);
                    }
                }
                _ => refused = true,
            }
        }
        if refused {
            self.actions.push_back(Action::Close { id });
            return false;
        }
        if global {
            self.new_links
                .take(1, config.new_links_per_second, config.new_links_burst, now);
        }
        self.ips
            .entry(from.ip())
            .or_insert(IpState { links: 0 })
            .links += 1;
        if let Some(state) = self.prefixes.get_mut(&prefix) {
            state
                .new_links
                .take(1, config.new_links_per_prefix, link_burst, now);
            state.links += 1;
            self.crowded.remove(&(state.unbound.len(), prefix));
            state.unbound.push_back(id);
            self.crowded.insert((state.unbound.len(), prefix));
        }
        self.unbound += 1;
        self.links.insert(
            id,
            LinkState {
                from,
                deframer: Box::default(),
                last_received: now,
                bound: None,
                opened: now,
                waiting: true,
                backlog: 0,
                answered: None,
                answer_owed: false,
            },
        );
        self.write_control(id, &PREAMBLE);
        true
    }

    /// The driver has `bytes` written on link `id` but not yet sent.
    pub fn set_link_backlog(&mut self, id: LinkId, bytes: usize) {
        if let Some(link) = self.links.get_mut(&id) {
            link.backlog = bytes;
        }
    }

    /// The link closed.
    pub fn link_closed(&mut self, id: LinkId) {
        self.forget_link(id);
    }

    /// Bytes read from link `id`. Returns how many it took: fewer than
    /// given when a packet among them asked for a KEM operation
    /// ([`Action::Kem`]). The rest is given again once the
    /// actions are done and the operation answered, so that the next object
    /// of the client's burst finds the upgrade's slot free
    /// (`PROTOCOL.md §3`).
    pub fn link_bytes(&mut self, id: LinkId, bytes: &[u8], now: Instant) -> usize {
        let mut at = 0;
        let mut keepalives = false;
        loop {
            let Some(link) = self.links.get_mut(&id) else {
                return bytes.len();
            };
            // Before it binds, a link's bytes are not activity: its deadline
            // to bind holds whatever it sends.
            if !link.waiting {
                link.last_received = now;
            }
            let from = link.from;
            let (used, result) = link.deframer.feed(bytes.get(at..).unwrap_or_default());
            at += used;
            match result {
                Deframed::NeedMore => break,
                // Answered, so that the client can tell a live link from a
                // dead one, once for all those read here; the relay starts
                // none.
                Deframed::KeepAlive => keepalives = true,
                Deframed::Packet(packet) => {
                    let mut packet = packet.to_vec();
                    self.packet(&mut packet, Dest::Link(id), from.ip(), now);
                    // The packet's polls are drained: an operation they
                    // asked for waits among the actions.
                    if self
                        .actions
                        .iter()
                        .any(|action| matches!(action, Action::Kem(_)))
                    {
                        break;
                    }
                }
                Deframed::Closed(_) => {
                    self.actions.push_back(Action::Close { id });
                    self.forget_link(id);
                    return bytes.len();
                }
            }
        }
        if keepalives {
            self.keepalive_received(id, now);
        }
        at
    }

    /// A link carried one or more keep-alives: answered now, or once
    /// [`ANSWER_EVERY`] has passed since the last answer.
    fn keepalive_received(&mut self, id: LinkId, now: Instant) {
        let Some(link) = self.links.get_mut(&id) else {
            return;
        };
        let due = link
            .answered
            .is_none_or(|at| now >= at.saturating_add(ANSWER_EVERY));
        if due {
            link.answered = Some(now);
            link.answer_owed = false;
            self.write_control(id, &framing::KEEPALIVE);
        } else {
            link.answer_owed = true;
        }
    }

    /// Writes bytes the relay owes a link itself, its preamble or a
    /// keep-alive answer. They count against the link's backlog as frames
    /// do; a link that cannot take them has stopped reading, and is closed.
    fn write_control(&mut self, id: LinkId, bytes: &[u8]) {
        let Some(link) = self.links.get_mut(&id) else {
            return;
        };
        if link.backlog + bytes.len() > self.config.queue_per_recipient {
            self.actions.push_back(Action::Close { id });
            self.forget_link(id);
            return;
        }
        link.backlog += bytes.len();
        self.actions.push_back(Action::Link {
            id,
            bytes: bytes.to_vec(),
        });
    }

    /// A UDP datagram from `from`.
    pub fn udp(&mut self, packet: &[u8], from: SocketAddr, now: Instant) {
        // A dual-stack socket names an IPv4 sender in IPv6: it is the IPv4 one.
        let from = match from.ip() {
            IpAddr::V6(ip) => ip
                .to_ipv4_mapped()
                .map_or(from, |v4| SocketAddr::new(IpAddr::V4(v4), from.port())),
            IpAddr::V4(_) => from,
        };
        let mut packet = packet.to_vec();
        self.packet(&mut packet, Dest::Udp(from), from.ip(), now);
    }

    /// Does what is due at `now`, and returns when it next has something to do.
    pub fn poll(&mut self, now: Instant) -> Option<Instant> {
        let silence = self.config.link_silence;
        let bind_within = self.config.bind_within;
        let silent: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, link)| {
                now >= link.last_received.saturating_add(silence)
                    || (link.waiting && now >= link.opened.saturating_add(bind_within))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in silent {
            self.actions.push_back(Action::Close { id });
            self.forget_link(id);
        }
        let owed: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, link)| {
                link.answer_owed
                    && link
                        .answered
                        .is_none_or(|at| now >= at.saturating_add(ANSWER_EVERY))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in owed {
            self.keepalive_received(id, now);
        }
        self.prune(now);
        let mut next = self.drain(now);
        for link in self.links.values() {
            let mut due = link.last_received.saturating_add(silence);
            if link.waiting {
                due = due.min(link.opened.saturating_add(bind_within));
            }
            if link.answer_owed
                && let Some(at) = link.answered
            {
                due = due.min(at.saturating_add(ANSWER_EVERY));
            }
            next = Some(next.map_or(due, |n: Instant| n.min(due)));
        }
        next
    }

    /// Forgets what no longer matters: clients nothing could reach, idle IP
    /// addresses, forwards asked for too long ago, client keys past their
    /// time.
    fn prune(&mut self, now: Instant) {
        self.tofu.sweep(now);
        self.tofu_writes();
        let endpoint = &self.endpoint;
        self.clients.retain(|_, client| {
            client.link.is_some()
                || client.udp_proven(now)
                || client.reachable(now)
                || now < client.seen.saturating_add(FORGET_AFTER)
                || endpoint.is_live(&client.peer, relay::CONTEXT, now)
        });
        let clients = &self.clients;
        self.owners.retain(|_, key| clients.contains_key(key));
        self.asked.prune(now);
        let config = self.config;
        self.ips.retain(|_, ip| ip.links > 0);
        // A prefix with no link and a full bucket holds nothing worth keeping.
        self.prefixes.retain(|prefix, state| {
            let link_burst = link_burst(&config, *prefix);
            let mut handshakes = state.handshakes;
            let mut new_links = state.new_links;
            state.links > 0
                || !handshakes.take(
                    config.handshakes_burst,
                    config.handshakes_per_ip,
                    config.handshakes_burst,
                    now,
                )
                || !new_links.take(link_burst, config.new_links_per_prefix, link_burst, now)
        });
    }

    /// A client's stable key, written with [`Action::Remember`] before a
    /// restart, given back at start: `age` is the time since it was written.
    /// One older than [`STABLE_FOR`] is forgotten, with [`Action::Forget`].
    pub fn restore_key(&mut self, peer: PeerId, hash: [u8; 32], age: Duration, now: Instant) {
        self.tofu.restore(peer, hash, age, now);
        self.tofu_writes();
    }

    /// How many client keys the relay keeps on probation and stable.
    #[must_use]
    pub fn key_sizes(&self) -> (usize, usize) {
        self.tofu.sizes()
    }

    /// How many clients, links, addresses, and pairs of sender and recipient
    /// not connected the relay holds.
    #[must_use]
    pub fn table_sizes(&self) -> (usize, usize, usize, usize) {
        (
            self.clients.len(),
            self.links.len(),
            self.prefixes.len(),
            self.asked.len(),
        )
    }

    fn forget_link(&mut self, id: LinkId) {
        self.owners.remove(&Dest::Link(id));
        if let Some(link) = self.links.remove(&id) {
            if let Some(ip) = self.ips.get_mut(&link.from.ip()) {
                ip.links = ip.links.saturating_sub(1);
            }
            let prefix = prefix_of(link.from.ip());
            if let Some(state) = self.prefixes.get_mut(&prefix) {
                state.links = state.links.saturating_sub(1);
                if link.waiting {
                    self.crowded.remove(&(state.unbound.len(), prefix));
                    state.unbound.retain(|waiting| *waiting != id);
                    if !state.unbound.is_empty() {
                        self.crowded.insert((state.unbound.len(), prefix));
                    }
                }
            }
            if link.waiting {
                self.unbound = self.unbound.saturating_sub(1);
            }
            if let Some(client) = link.bound.and_then(|key| self.clients.get_mut(&key))
                && client.link == Some(id)
            {
                client.link = None;
            }
        }
    }

    /// A packet from `from`, whose IP address is `ip`.
    fn packet(&mut self, packet: &mut [u8], from: Dest, ip: IpAddr, now: Instant) {
        let config = self.config;
        self.reported = false;
        if is_first_contact(packet) {
            let state = self
                .prefixes
                .entry(prefix_of(ip))
                .or_insert_with(|| PrefixState {
                    links: 0,
                    unbound: VecDeque::new(),
                    handshakes: Bucket::full(config.handshakes_burst, now),
                    new_links: Bucket::full(link_burst(&config, prefix_of(ip)), now),
                });
            if !state
                .handshakes
                .take(1, config.handshakes_per_ip, config.handshakes_burst, now)
            {
                return;
            }
        }
        // A link bound to one key carries no other key's session.
        if let Dest::Link(id) = from
            && let Some(bound) = self.links.get(&id).and_then(|link| link.bound)
            && let Some(owner) = self.endpoint.owner_of(packet)
            && *owner.as_bytes() != bound
        {
            return;
        }
        #[cfg(test)]
        {
            self.unconfirmed.entry(from).or_default().1 += packet.len();
        }
        let (label, label_len) = from.label();
        let source = self.source_prefix(from);
        let mut admission = Admitting {
            policy: &mut self.policy,
            clients: &mut self.clients,
            tofu: &self.tofu,
            config: &self.config,
            now,
        };
        let output = self.endpoint.handle_packet(
            packet,
            Source::Direct(label.get(..label_len).unwrap_or_default()),
            now,
            &mut admission,
            &mut self.entropy,
            &mut self.out,
        );
        // What the output carries, owned, so that the endpoint is free again.
        let (transmit, frame) = match output {
            Output::Transmit { to, len } => (Some((to, len)), None),
            Output::Event(Event::Datagram { peer, data, .. }) => {
                (None, Some((peer, data.to_vec())))
            }
            Output::Event(_) | Output::Nothing => (None, None),
        };
        if let Some(authenticated) = self.endpoint.last_authenticated() {
            if !self.proven(authenticated.peer, source, now) {
                let close = self.endpoint.close(
                    authenticated.peer,
                    relay::CONTEXT,
                    CLOSE_UPGRADE_FAILED,
                    now,
                    &mut self.out,
                );
                if let Output::Transmit { to, len } = close {
                    self.emit(to, len, Some(from), now);
                }
                self.drain_from(Some(from), now);
                return;
            }
            self.authenticated(authenticated.peer, authenticated.newest, from, now);
            self.arrived(authenticated.peer, now);
        }
        if let Some((to, len)) = transmit {
            self.emit(to, len, Some(from), now);
        }
        if let Some((sender, data)) = frame {
            self.frame(sender, &data, from, now);
        }
        self.drain_from(Some(from), now);
    }

    /// Whether the session of `peer`, which authenticated a packet from the
    /// prefix `source`, proved the static KEM key the relay keeps for the
    /// client (`PROTOCOL.md §6`). A key first seen goes on probation; one
    /// proved again 2 hours later is stable, and written. A key first seen
    /// from a prefix out of new entries is served unrecorded. A session
    /// proving another key than the one kept is closed before anything it
    /// carries is acted on, and the conflict reported.
    fn proven(&mut self, peer: PeerId, source: Option<IpAddr>, now: Instant) -> bool {
        let Some(proved) = self.endpoint.peer_pq_hash(&peer, relay::CONTEXT) else {
            return false;
        };
        let Some(source) = source else {
            return self.tofu.kept(&peer, now) == Some(proved);
        };
        let kept = match self.tofu.prove(peer, proved, source, now) {
            Proof::Kept => true,
            Proof::Conflict { kept } => {
                self.actions.push_back(Action::Conflict { peer, kept });
                false
            }
            Proof::Unrecorded => true,
        };
        self.tofu_writes();
        // The relay verified the client's key as an application does under
        // `VerifyUpperLayer`: it vouches for the session, which is then never
        // closed for want of a vouch.
        if kept
            && !self.endpoint.is_vouched(&peer, relay::CONTEXT)
            && let Some(binding) = self.endpoint.channel_binding(&peer, relay::CONTEXT)
        {
            self.endpoint.vouch(&peer, relay::CONTEXT, &binding, now);
        }
        kept
    }

    /// A relay session's upgrade refused the static key its client
    /// presented, another than the one kept: reported.
    fn refused_key(&mut self, now: Instant) {
        if let Some((peer, context)) = self.endpoint.take_refused_key()
            && context.as_bytes() == relay::CONTEXT
            && let Some(kept) = self.tofu.kept(&peer, now)
        {
            self.actions.push_back(Action::Conflict { peer, kept });
        }
    }

    /// The prefix a packet from `from` came from.
    fn source_prefix(&self, from: Dest) -> Option<IpAddr> {
        let ip = match from {
            Dest::Udp(address) => address.ip(),
            Dest::Link(id) => self.links.get(&id)?.from.ip(),
        };
        Some(prefix_of(ip))
    }

    /// Moves what the trust on first use wrote onto the actions.
    fn tofu_writes(&mut self) {
        while let Some(write) = self.tofu.next_write() {
            self.actions.push_back(match write {
                Write::Remember(peer, hash) => Action::Remember { peer, hash },
                Write::Forget(peer) => Action::Forget { peer },
            });
        }
    }

    /// `peer` authenticated a packet from `from`: `newest` when its counter
    /// was above every one accepted before. A UDP address is taken only from
    /// the newest packet: a late one, from an address the client has left,
    /// would take its packets back there. A link is taken from any packet on
    /// it: a link is its own ordered stream, opened by the client, so a packet
    /// on it proves it whatever arrived over UDP meanwhile; a stale packet
    /// could only come on a link replaced, and that is closed and forgotten.
    fn authenticated(&mut self, peer: PeerId, newest: bool, from: Dest, now: Instant) {
        if !newest && matches!(from, Dest::Udp(_)) {
            return;
        }
        let Some(client) = self.clients.get_mut(peer.as_bytes()) else {
            return;
        };
        client.seen = now;
        self.owners.insert(from, *peer.as_bytes());
        let observed = match from {
            Dest::Udp(addr) => {
                // One address per family, each news when it becomes proven
                // or changes; packets go on the one that carried this one.
                let slot = client.udp_like(addr);
                let news = slot.is_none_or(|udp| {
                    udp.address != addr || now >= udp.at.saturating_add(UDP_PROVEN_FOR)
                });
                if let Some(old) = slot.filter(|udp| udp.address != addr) {
                    self.owners.remove(&Dest::Udp(old.address));
                }
                *slot = Some(Udp {
                    address: addr,
                    at: now,
                });
                news.then_some((Link::Udp, addr))
            }
            Dest::Link(id) => {
                if client.link == Some(id) {
                    None
                } else {
                    let old = client.link.replace(id);
                    // A new link, newer than anything over UDP: the client
                    // (re)connected, from a restart or another network. The
                    // UDP addresses its earlier packets proved may be gone;
                    // its next UDP packet proves one again, and until then the
                    // link carries what is for it. A packet over UDP newer
                    // than this one proved its address after the link: that
                    // address stays.
                    if newest {
                        for udp in [client.udp4.take(), client.udp6.take()]
                            .into_iter()
                            .flatten()
                        {
                            self.owners.remove(&Dest::Udp(udp.address));
                        }
                    }
                    let Some(link) = self.links.get_mut(&id) else {
                        return;
                    };
                    link.bound = Some(*peer.as_bytes());
                    let addr = link.from;
                    if core::mem::take(&mut link.waiting) {
                        link.last_received = now;
                        self.unbound = self.unbound.saturating_sub(1);
                        // A link that binds gives its global token back.
                        self.new_links.give_back(self.config.new_links_burst);
                        let prefix = prefix_of(addr.ip());
                        let burst = link_burst(&self.config, prefix);
                        if let Some(state) = self.prefixes.get_mut(&prefix) {
                            // And its prefix's: the bucket bounds the churn
                            // of anonymous links, not a LAN's devices.
                            state.new_links.give_back(burst);
                            self.crowded.remove(&(state.unbound.len(), prefix));
                            state.unbound.retain(|waiting| *waiting != id);
                            if !state.unbound.is_empty() {
                                self.crowded.insert((state.unbound.len(), prefix));
                            }
                        }
                    }
                    if let Some(old) = old {
                        self.actions.push_back(Action::Close { id: old });
                        if let Some(link) = self.links.get_mut(&old) {
                            link.bound = None;
                        }
                        self.forget_link(old);
                    }
                    Some((Link::Tcp, addr))
                }
            }
        };
        if let Some((link, address)) = observed {
            let mut frame = [0u8; 21];
            if let Ok(len) = relay::encode(&Frame::Observed { link, address }, &mut frame) {
                self.send_to(peer, frame.get(..len).unwrap_or_default(), now);
                self.reported = true;
            }
        }
    }

    /// A relay frame from `sender`'s session.
    fn frame(&mut self, sender: PeerId, data: &[u8], from: Dest, now: Instant) {
        match relay::decode(data) {
            Ok(Frame::Forward { recipient, packet }) => {
                if recipient == *sender.as_bytes() {
                    return;
                }
                let Some(client) = self.clients.get_mut(sender.as_bytes()) else {
                    return;
                };
                let limits = client.limits;
                let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if !client
                    .packets
                    .take(1, limits.packets_per_second, limits.packets_burst, now)
                    || !client
                        .bytes
                        .take(bytes, limits.bytes_per_second, limits.bytes_burst, now)
                {
                    return;
                }
                self.forward(sender, recipient, packet, now);
            }
            Ok(Frame::Register { address }) => {
                if let Ok(address) = Address::parse(address)
                    && address.peer_id() == sender
                    && let Some(client) = self.clients.get_mut(sender.as_bytes())
                {
                    client.address = Some(address);
                }
            }
            // A client asking where the relay sees it, on the path the
            // question came on: the answer is about that path, and goes
            // back on it (the path that last carried the client's packet).
            // Charged as any packet; as large as the question at most.
            Ok(Frame::Observed { .. }) if !self.reported => {
                let Some(client) = self.clients.get_mut(sender.as_bytes()) else {
                    return;
                };
                let limits = client.limits;
                if !client
                    .packets
                    .take(1, limits.packets_per_second, limits.packets_burst, now)
                {
                    return;
                }
                let observed = match from {
                    Dest::Udp(address) => Some((Link::Udp, address)),
                    Dest::Link(id) => self.links.get(&id).map(|link| (Link::Tcp, link.from)),
                };
                if let Some((link, address)) = observed {
                    let mut frame = [0u8; 21];
                    if let Ok(len) = relay::encode(&Frame::Observed { link, address }, &mut frame) {
                        self.send_to(sender, frame.get(..len).unwrap_or_default(), now);
                    }
                }
            }
            // The relay's own frames, from a client, and anything malformed.
            Ok(
                Frame::Deliver { .. }
                | Frame::NotConnected { .. }
                | Frame::Observed { .. }
                | Frame::Arrived { .. },
            )
            | Err(_) => {}
        }
    }

    /// Carries `packet` from `sender` to `recipient`, or says it cannot.
    fn forward(&mut self, sender: PeerId, recipient: [u8; 32], packet: &[u8], now: Instant) {
        let config = self.config;
        let Some(client) = self
            .clients
            .get_mut(&recipient)
            .filter(|client| client.reachable(now))
        else {
            // Only a dial is helped by an arrival.
            let seeking = is_first_contact(packet);
            self.not_connected(sender, recipient, seeking, now);
            return;
        };
        if is_first_contact(packet)
            && !client.first_contacts.take(
                1,
                config.first_contacts_per_recipient,
                config.first_contacts_burst,
                now,
            )
        {
            return;
        }
        #[cfg(test)]
        if is_first_contact(packet)
            && let Some(ephemeral) = packet.get(10..42).and_then(|e| e.try_into().ok())
        {
            self.first_contacts_forwarded.push((recipient, ephemeral));
        }
        let peer = client.peer;
        let mut frame = vec![0u8; relay::ROUTED_HEADER_LEN + packet.len()];
        let Ok(len) = relay::encode(
            &Frame::Deliver {
                sender: *sender.as_bytes(),
                packet,
            },
            &mut frame,
        ) else {
            return;
        };
        self.send_to(peer, frame.get(..len).unwrap_or_default(), now);
    }

    /// `peer` authenticated a packet and can be reached: each client still
    /// seeking it is told once, with an arrived frame.
    fn arrived(&mut self, peer: PeerId, now: Instant) {
        if self
            .clients
            .get(peer.as_bytes())
            .is_none_or(|client| client.path(now).is_none())
        {
            return;
        }
        let seekers = self.asked.arrived(peer.as_bytes(), now);
        if seekers.is_empty() {
            return;
        }
        let mut frame = [0u8; relay::ROUTED_HEADER_LEN];
        let Ok(len) = relay::encode(
            &Frame::Arrived {
                peer: *peer.as_bytes(),
            },
            &mut frame,
        ) else {
            return;
        };
        for seeker in seekers {
            #[cfg(test)]
            self.arrivals_sent
                .push((*seeker.as_bytes(), *peer.as_bytes(), now.as_millis()));
            self.send_to(seeker, frame.get(..len).unwrap_or_default(), now);
        }
    }

    /// Tells `sender`, at most once per interval, that `recipient` is not
    /// here; when `seeking`, it is told of the recipient's arrival.
    fn not_connected(&mut self, sender: PeerId, recipient: [u8; 32], seeking: bool, now: Instant) {
        let config = self.config;
        let bounds = asked::Bounds {
            per_sender: config.asked_per_sender,
            total: config.asked_total,
            seekers_per_recipient: config.seekers_per_recipient,
        };
        if !self.asked.ask(
            sender,
            recipient,
            seeking,
            bounds,
            config.not_connected_every,
            now,
        ) {
            return;
        }
        let mut frame = [0u8; relay::ROUTED_HEADER_LEN];
        if let Ok(len) = relay::encode(&Frame::NotConnected { recipient }, &mut frame) {
            self.send_to(sender, frame.get(..len).unwrap_or_default(), now);
        }
    }

    /// Sends a relay frame in `peer`'s session: sealed now if it has keys,
    /// otherwise queued; a session without keys is reopened from the client's
    /// registered address, on the client's current path, the frame queued
    /// until the session has keys. The endpoint keeps no session without keys:
    /// where the client is, the relay knows.
    fn send_to(&mut self, peer: PeerId, frame: &[u8], now: Instant) {
        let live = self.endpoint.is_live(&peer, relay::CONTEXT, now);
        let (address, at) = self
            .clients
            .get(peer.as_bytes())
            .map_or((None, None), |client| (client.address, client.path(now)));
        let at = at.map(Dest::label);
        let target = match (&address, &at) {
            (Some(address), Some((label, len))) if !live => {
                Target::AddressAt(address, label.get(..*len).unwrap_or_default())
            }
            (Some(address), None) if !live => Target::Address(address),
            _ => Target::Peer(peer),
        };
        let mut admission = Admitting {
            policy: &mut self.policy,
            clients: &mut self.clients,
            tofu: &self.tofu,
            config: &self.config,
            now,
        };
        let result = self.endpoint.send(
            target,
            relay::CONTEXT,
            frame,
            framing::MAX_FRAME,
            now,
            &mut admission,
            &mut self.entropy,
            &mut self.out,
        );
        // Queued, or dropped: a full queue or an unknown address is a loss.
        if let Ok(Output::Transmit { to, len }) = result {
            self.emit(to, len, None, now);
        }
    }

    /// Sends `out[..len]`: to `answer` for an answer to the packet being
    /// handled, or on a client's path.
    fn emit(&mut self, to: To, len: usize, answer: Option<Dest>, now: Instant) {
        let dest = match to {
            To::Source => answer,
            // The endpoint names where the session was last heard from; the
            // relay sends on its client's current path. While the client has
            // none, as before a packet under the session keys has given it
            // one, the packets go where the endpoint names: for an upgrade,
            // where the handshake came from, which the response verified.
            To::Direct(address) => {
                address
                    .as_direct()
                    .and_then(Dest::from_label)
                    .and_then(|dest| {
                        self.owners
                            .get(&dest)
                            .and_then(|key| self.clients.get(key))
                            .and_then(|client| client.path(now))
                            .or(Some(dest))
                    })
            }
            To::Relay(_) | To::RelayKeepAlive => None,
        };
        let (Some(dest), Some(packet)) = (dest, self.out.get(..len)) else {
            return;
        };
        let packet = packet.to_vec();
        #[cfg(test)]
        {
            self.unconfirmed.entry(dest).or_default().0 += packet.len();
        }
        match dest {
            Dest::Udp(to) => self.actions.push_back(Action::Udp { to, packet }),
            Dest::Link(id) => {
                let Some(link) = self.links.get_mut(&id) else {
                    return;
                };
                let mut bytes = vec![0u8; packet.len() + 2];
                let Some(framed) = framing::frame(&packet, &mut bytes) else {
                    return;
                };
                if link.backlog + framed > self.config.queue_per_recipient {
                    return;
                }
                link.backlog += framed;
                bytes.truncate(framed);
                self.actions.push_back(Action::Link { id, bytes });
            }
        }
    }

    /// Drains the endpoint's polls; returns its next deadline.
    fn drain(&mut self, now: Instant) -> Option<Instant> {
        self.drain_from(None, now)
    }

    fn drain_from(&mut self, answer: Option<Dest>, now: Instant) -> Option<Instant> {
        loop {
            let mut admission = Admitting {
                policy: &mut self.policy,
                clients: &mut self.clients,
                tofu: &self.tofu,
                config: &self.config,
                now,
            };
            let polled = self
                .endpoint
                .poll(now, &mut admission, &mut self.entropy, &mut self.out);
            self.refused_key(now);
            match polled {
                Poll::Transmit { to, len } => self.emit(to, len, answer, now),
                Poll::Kem(request) => self.actions.push_back(Action::Kem(request)),
                // A relay pins no relay: no link commands come from its endpoint.
                Poll::Event(_) | Poll::OpenRelayLink | Poll::CloseRelayLink => {}
                Poll::Wait(at) => return Some(at),
                Poll::Idle => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests;
