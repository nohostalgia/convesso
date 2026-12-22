//! The in-memory network of the firmware's scenarios: endpoints on this
//! device passing their packets to each other until all of them are quiet,
//! with the upgrade's KEM operations answered as a driver answers them
//! (`PROTOCOL.md §3`), by mlkem-native. The scenarios' endpoints authenticate
//! no static key, so only the ephemeral exchange's operations come.

use core::hint::black_box;

use convesso_core::dos::Source;
use convesso_core::endpoint::{Endpoint, Event, Output, Poll, Target, To};
use convesso_core::handshake::{Admission, Decision, Entropy};
use convesso_core::identity::PeerId;
use convesso_core::pq::{ALG_ML_KEM_768, BoundPq, pq_key_hash};
use convesso_core::relay::{self, Frame, Link};
use convesso_core::storage::Mcu;
use convesso_core::time::Instant;
use convesso_core::upgrade::{
    CT_LEN, EK_LEN, KemKey, KemOp, KemResult, KemSecret, OBJECT_AT, SEED_LEN,
};
use convesso_mlkem_native as mlkem;

/// The buffers a packet and an endpoint's output are written into.
pub(crate) const BUFFER: usize = 2048;

/// The largest datagram an endpoint sends here.
pub(crate) const PATH_MAX: usize = 1500;

/// Polls each endpoint is given before the network is taken for stuck.
const MAX_TURNS: usize = 256;

/// Not a source of randomness: a fixed sequence, so the firmware is
/// deterministic. A real driver uses the hardware generator.
pub(crate) struct Sequence(pub(crate) u64);

impl Entropy for Sequence {
    fn fill(&mut self, dest: &mut [u8]) {
        for byte in dest {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (self.0 >> 56) as u8;
        }
    }
}

/// Every peer accepted, and every upgrade with an ephemeral key alone: the
/// scenarios check the exchange, not who is on the other side.
pub(crate) struct AcceptAll;

impl Admission for AcceptAll {
    fn admit(&mut self, _peer: &PeerId, _context: &[u8]) -> Decision {
        Decision::Accept {
            psk: None,
            pq: BoundPq::EphemeralUnauthenticated,
        }
    }

    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        BoundPq::EphemeralUnauthenticated
    }
}

/// How an endpoint's packets travel, and how packets reach it.
#[derive(Clone, Copy)]
pub(crate) enum Role {
    /// Sends straight to endpoint `to`.
    Direct { to: usize },
    /// Sends to its pinned relay, endpoint `relay`, and hears from it.
    Client { relay: usize },
    /// The relay of endpoint `client`: it forwards what the client sends to
    /// endpoint `peer`, as a relay server would.
    Relay { client: usize, peer: usize },
    /// Heard through the relay `relay` by endpoint `client`: what it sends
    /// is delivered to the client.
    Behind { relay: usize, client: usize },
}

/// What an endpoint's events showed.
#[derive(Default, Clone, Copy)]
pub(crate) struct Seen {
    pub(crate) connected: bool,
    /// The last datagram, cut to 16 bytes, and whether it came relayed.
    datagram: Option<([u8; 16], usize, bool)>,
    /// The last close: its code, and whether the peer closed.
    pub(crate) closed: Option<(u16, bool)>,
}

impl Seen {
    fn note(&mut self, event: &Event<'_>) {
        match *event {
            Event::Connected { .. } => self.connected = true,
            Event::Datagram {
                data,
                relayed,
                connected,
                ..
            } => {
                self.connected |= connected;
                let mut copy = [0u8; 16];
                let len = data.len().min(16);
                if let (Some(to), Some(from)) = (copy.get_mut(..len), data.get(..len)) {
                    to.copy_from_slice(from);
                }
                self.datagram = Some((copy, len, relayed));
            }
            Event::Closed { code, by_peer, .. } => self.closed = Some((code, by_peer)),
            _ => {}
        }
    }

    /// Whether the last datagram was `data`, come relayed or not as `relayed`.
    pub(crate) fn got(&self, data: &[u8], relayed: bool) -> bool {
        self.datagram
            .is_some_and(|(copy, len, was)| copy.get(..len) == Some(data) && was == relayed)
    }
}

/// Where a packet in the output buffer goes next.
enum Next {
    /// Sent by the endpoint that output it, to `to`.
    Sent(To),
    /// Forwarded by a relay to endpoint `peer`.
    Forwarded { peer: usize },
}

/// `N` endpoints on this device and how they reach each other.
pub(crate) struct Net<const N: usize> {
    endpoints: [&'static mut Endpoint<Mcu>; N],
    roles: [Role; N],
    /// Where each is, as the others see its packets come from.
    sources: [&'static [u8]; N],
    entropy: [Sequence; N],
    /// The seed of each one's static ML-KEM key, for those that have one.
    statics: [Option<[u8; SEED_LEN]>; N],
    pub(crate) seen: [Seen; N],
    pub(crate) now: Instant,
    /// A packet on its way, and the output of the endpoint handling it.
    carry: [u8; BUFFER],
    out: [u8; BUFFER],
}

impl<const N: usize> Net<N> {
    pub(crate) fn new(
        endpoints: [&'static mut Endpoint<Mcu>; N],
        roles: [Role; N],
        sources: [&'static [u8]; N],
        entropy: [Sequence; N],
        now: Instant,
    ) -> Self {
        Self {
            endpoints,
            roles,
            sources,
            entropy,
            statics: [None; N],
            seen: [Seen::default(); N],
            now,
            carry: [0; BUFFER],
            out: [0; BUFFER],
        }
    }

    /// Endpoint `id` holds the static ML-KEM key of `seed`, which its
    /// driver would keep: it writes the key when asked, and decapsulates with
    /// it. The endpoint is told the key's hash with [`static_key_hash`].
    pub(crate) fn holds_static(&mut self, id: usize, seed: [u8; SEED_LEN]) {
        if let Some(held) = self.statics.get_mut(id) {
            *held = Some(seed);
        }
    }

    /// Endpoint `id`, its entropy and the output buffer, for a call the
    /// scenario makes; [`Net::sent`] takes what the call output.
    pub(crate) fn at(
        &mut self,
        id: usize,
    ) -> Option<(&mut Endpoint<Mcu>, &mut Sequence, &mut [u8; BUFFER])> {
        Some((
            self.endpoints.get_mut(id)?,
            self.entropy.get_mut(id)?,
            &mut self.out,
        ))
    }

    /// Takes what endpoint `id` output into the output buffer, then passes
    /// packets until every endpoint is quiet. Returns whether they became so.
    pub(crate) fn sent(&mut self, id: usize, output: Output<'static>) -> bool {
        let first = self.take(id, output);
        self.settle(first)
    }

    /// Polls the endpoints until none has anything to do, the one that last
    /// received a packet first, so that it answers its KEM operation before
    /// the next packet of a burst comes. Returns whether they became quiet.
    pub(crate) fn settle(&mut self, mut first: Option<usize>) -> bool {
        let mut turn = 0;
        let mut quiet = 0;
        for _ in 0..MAX_TURNS * N {
            if quiet == N {
                return true;
            }
            let id = first.take().unwrap_or(turn % N);
            match self.poll(id) {
                Some(output) => {
                    quiet = 0;
                    first = Some(self.take(id, output).unwrap_or(id));
                }
                None => {
                    quiet += 1;
                    turn = id + 1;
                }
            }
        }
        false
    }

    /// Polls endpoint `id` once, answering the KEM operation it asks for.
    /// `None` when it has nothing to do now.
    fn poll(&mut self, id: usize) -> Option<Output<'static>> {
        let now = self.now;
        let own = self.statics.get(id).copied().flatten();
        let endpoint = self.endpoints.get_mut(id)?;
        let entropy = self.entropy.get_mut(id)?;
        match endpoint.poll(now, &mut AcceptAll, entropy, &mut self.out) {
            Poll::Transmit { to, len } => Some(Output::Transmit { to, len }),
            Poll::Event(event) => Some(Output::Event(event)),
            Poll::Kem(request) => {
                let result = answer(
                    &request.op,
                    own.as_ref(),
                    endpoint.kem_input(request.handle),
                    &mut self.out,
                );
                Some(endpoint.kem_done(
                    request.handle,
                    &result,
                    now,
                    &mut AcceptAll,
                    entropy,
                    &mut self.out,
                ))
            }
            Poll::OpenRelayLink | Poll::CloseRelayLink => Some(Output::Nothing),
            Poll::Wait(_) | Poll::Idle => None,
        }
    }

    /// Takes endpoint `from`'s `output`: notes its event, or carries its
    /// packet, written in the output buffer, from hop to hop while each
    /// endpoint that receives it answers with another. Returns the endpoint
    /// that received last.
    fn take(&mut self, from: usize, output: Output<'_>) -> Option<usize> {
        let (to, len) = match output {
            Output::Transmit { to, len } => (to, len),
            Output::Event(event) => {
                self.seen.get_mut(from)?.note(&event);
                return None;
            }
            Output::Nothing => return None,
        };
        let (mut from, mut next, mut len) = (from, Next::Sent(to), len);
        let mut last = None;
        for _ in 0..4 * N {
            let dest = match next {
                Next::Sent(to) => {
                    let (dest, carried) = self.hop(from, &to, len)?;
                    len = carried;
                    dest
                }
                Next::Forwarded { peer } => {
                    self.carry
                        .get_mut(..len)?
                        .copy_from_slice(self.out.get(..len)?);
                    peer
                }
            };
            last = Some(dest);
            match self.deliver(from, dest, len)? {
                Some((answer, answer_len)) => (from, next, len) = (dest, answer, answer_len),
                None => break,
            }
        }
        last
    }

    /// Moves endpoint `from`'s packet of `len` bytes, in the output buffer,
    /// into the carry buffer, as it travels to `to`. Returns the endpoint
    /// that receives it, and the length of what it receives.
    fn hop(&mut self, from: usize, to: &To, len: usize) -> Option<(usize, usize)> {
        if matches!(to, To::RelayKeepAlive) {
            return None;
        }
        let dest = match *self.roles.get(from)? {
            Role::Direct { to } => to,
            Role::Client { relay } if matches!(to, To::Relay(_)) => relay,
            Role::Client { .. } => return None,
            Role::Relay { client, .. } => client,
            // A relay server would send the packet to the client as a
            // deliver, in its relay session with the client.
            Role::Behind { relay, client } => {
                let sender = self.endpoints.get(from)?.identity()?.peer_id();
                let framed = relay::encode(
                    &Frame::Deliver {
                        sender: *sender.as_bytes(),
                        packet: self.out.get(..len)?,
                    },
                    &mut self.carry,
                )
                .ok()?;
                let receiver = self.endpoints.get(client)?.identity()?.peer_id();
                let Ok(Output::Transmit { len, .. }) = self.endpoints.get_mut(relay)?.send(
                    Target::Peer(receiver),
                    relay::CONTEXT,
                    self.carry.get(..framed)?,
                    PATH_MAX,
                    self.now,
                    &mut AcceptAll,
                    self.entropy.get_mut(relay)?,
                    &mut self.out,
                ) else {
                    return None;
                };
                self.carry
                    .get_mut(..len)?
                    .copy_from_slice(self.out.get(..len)?);
                return Some((client, len));
            }
        };
        self.carry
            .get_mut(..len)?
            .copy_from_slice(self.out.get(..len)?);
        Some((dest, len))
    }

    /// Endpoint `dest` handles the packet of `len` bytes in the carry buffer,
    /// come from endpoint `from`. Returns where its answer, a packet in the
    /// output buffer, goes, if it gave one.
    fn deliver(&mut self, from: usize, dest: usize, len: usize) -> Option<Option<(Next, usize)>> {
        let now = self.now;
        let role = *self.roles.get(dest)?;
        let source = *self.sources.get(from)?;
        let endpoint = self.endpoints.get_mut(dest)?;
        let entropy = self.entropy.get_mut(dest)?;
        let packet = self.carry.get_mut(..len)?;
        let output = match role {
            Role::Client { .. } => endpoint.handle_relay_packet(
                packet,
                Link::Udp,
                now,
                &mut AcceptAll,
                entropy,
                &mut self.out,
            ),
            _ => endpoint.handle_packet(
                packet,
                Source::Direct(source),
                now,
                &mut AcceptAll,
                entropy,
                &mut self.out,
            ),
        };
        let event = match output {
            Output::Transmit { to, len } => return Some(Some((Next::Sent(to), len))),
            Output::Nothing => return Some(None),
            Output::Event(event) => event,
        };
        // What the client sends through its relay, the relay forwards.
        if let (Role::Relay { peer, .. }, Event::Datagram { data, .. }) = (role, &event)
            && let Ok(Frame::Forward { packet, .. }) = relay::decode(data)
        {
            self.out.get_mut(..packet.len())?.copy_from_slice(packet);
            return Some(Some((Next::Forwarded { peer }, packet.len())));
        }
        self.seen.get_mut(dest)?.note(&event);
        Some(None)
    }
}

/// Answers `op`, whose input is `input`, writing its object into `frame` at
/// [`OBJECT_AT`]: the ephemeral exchange's key generation, encapsulation and
/// decapsulation. Not inlined, so that its stack is its own.
#[inline(never)]
fn answer(
    op: &KemOp,
    own: Option<&[u8; SEED_LEN]>,
    input: Option<&[u8]>,
    frame: &mut [u8],
) -> KemResult {
    let mut dk = [0u8; mlkem::DECAPSULATION_KEY_LEN];
    let result = match op {
        KemOp::Keygen { seed } => {
            written(object(frame).map(|ek| mlkem::keygen_derand(seed, ek, &mut dk)))
        }
        // This node's static key, derived from its seed into the frame.
        KemOp::OwnKey => written(
            own.zip(object(frame))
                .map(|(seed, ek)| mlkem::keygen_derand(seed, ek, &mut dk)),
        ),
        KemOp::Encaps {
            to: KemKey::Given,
            coins,
        } => encaps(input, coins, frame),
        // No peer's static key is kept: the core asks the peer for it.
        KemOp::Encaps {
            to: KemKey::Held { .. },
            ..
        } => KemResult::NotHeld,
        KemOp::Decaps { with } => {
            let seed = match with {
                KemSecret::Ephemeral { seed } => Some(seed),
                KemSecret::Static => own,
            };
            let ct = input.and_then(|input| <&[u8; CT_LEN]>::try_from(input).ok());
            let mut shared = [0u8; mlkem::SHARED_SECRET_LEN];
            // The encapsulation key is derived into the frame's field, unused.
            let derived = seed
                .zip(object(frame))
                .map(|(seed, ek)| mlkem::keygen_derand(seed, ek, &mut dk));
            match (ct, derived) {
                (Some(ct), Some(Ok(()))) if mlkem::dec(&dk, ct, &mut shared).is_ok() => {
                    KemResult::Decapsulated { shared }
                }
                _ => KemResult::Failed,
            }
        }
    };
    dk.fill(0);
    black_box(&dk);
    result
}

fn written(made: Option<Result<(), mlkem::Refused>>) -> KemResult {
    match made {
        Some(Ok(())) => KemResult::Written,
        _ => KemResult::Failed,
    }
}

/// The `pq_key_hash` of the static ML-KEM key derived from `seed`, which a
/// node is told it holds (`Endpoint::set_pq_key`) and its peers pin.
#[inline(never)]
pub(crate) fn static_key_hash(seed: &[u8; SEED_LEN]) -> Option<[u8; 32]> {
    let mut ek = [0u8; EK_LEN];
    let mut dk = [0u8; mlkem::DECAPSULATION_KEY_LEN];
    let made = mlkem::keygen_derand(seed, &mut ek, &mut dk);
    dk.fill(0);
    black_box(&dk);
    made.ok()?;
    Some(pq_key_hash(ALG_ML_KEM_768, &ek))
}

fn encaps(input: Option<&[u8]>, coins: &[u8; 32], frame: &mut [u8]) -> KemResult {
    let Some(ek) = input.and_then(|input| <&[u8; EK_LEN]>::try_from(input).ok()) else {
        return KemResult::Failed;
    };
    let Some(ct) = frame
        .get_mut(OBJECT_AT..OBJECT_AT + CT_LEN)
        .and_then(|field| <&mut [u8; CT_LEN]>::try_from(field).ok())
    else {
        return KemResult::Failed;
    };
    let mut shared = [0u8; mlkem::SHARED_SECRET_LEN];
    if mlkem::enc_derand(ek, coins, ct, &mut shared).is_err() {
        return KemResult::Failed;
    }
    KemResult::Encapsulated {
        shared,
        key_hash: pq_key_hash(ALG_ML_KEM_768, ek),
    }
}

/// The frame's field at [`OBJECT_AT`] for a key.
fn object(frame: &mut [u8]) -> Option<&mut [u8; EK_LEN]> {
    frame
        .get_mut(OBJECT_AT..OBJECT_AT + EK_LEN)
        .and_then(|field| <&mut [u8; EK_LEN]>::try_from(field).ok())
}
