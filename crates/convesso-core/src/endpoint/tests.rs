//! The session scenarios (`PROTOCOL.md §5`): two endpoints
//! over a link the test controls, driven by a virtual clock.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::collections::VecDeque;
use std::format;
use std::string::ToString;
use std::vec;
use std::vec::Vec;

use serde_json::Value;

use super::*;
use crate::handshake::{Decision, Psk, RefusalCode};
use crate::pq::BoundPq;
use crate::storage::Mcu;
use crate::transport::{self, inner};
use crate::upgrade::toy::ToyKem;

// --- the harness ------------------------------------------------------------------

fn identity(i: usize) -> Identity {
    let vectors: Value = serde_json::from_str(include_str!("../../vectors/identity.json")).unwrap();
    let key = &vectors["keys"][i];
    let bytes = |v: &Value| -> [u8; 32] {
        let text = v.as_str().unwrap();
        (0..32)
            .map(|j| u8::from_str_radix(&text[2 * j..2 * j + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    };
    Identity::from_parts(
        bytes(&key["x25519_scalar"]),
        Address::parse(bytes(&key["address"])).unwrap(),
    )
    .unwrap()
}

struct TestEntropy(u64);
impl Entropy for TestEntropy {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            self.0 += 1;
            let block = crate::noise::tests_support::hash(&self.0.to_le_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

struct Policy {
    decision: Decision,
    asked: usize,
    /// Peers refused with `REFUSED` whatever `decision` says.
    refuse: Vec<PeerId>,
    /// How it authenticates every peer's static key.
    pq: BoundPq,
}

/// The code `Policy` refuses its `refuse` list with.
const REFUSED: u16 = 0x0123;

impl Admission for Policy {
    fn admit(&mut self, peer: &PeerId, _context: &[u8]) -> Decision {
        self.asked += 1;
        if self.refuse.contains(peer) {
            return Decision::Refuse {
                code: RefusalCode::application(REFUSED).unwrap(),
                psk: None,
            };
        }
        self.decision
    }
    fn psk(&mut self, _peer: &PeerId, _context: &[u8]) -> Option<Psk> {
        None
    }
    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        self.pq
    }
}

/// Polls `endpoint` as a driver does, running at once each KEM operation it
/// asks for with the toy KEM; every node here has the same static key.
fn poll_kem<C: Config>(
    endpoint: &mut Endpoint<C>,
    now: Instant,
    policy: &mut impl Admission,
    entropy: &mut impl Entropy,
    out: &mut [u8],
) -> Poll {
    ToyKem::new([0; SEED_LEN]).poll(endpoint, now, policy, entropy, out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Connected(Vec<u8>),
    Idle(Vec<u8>),
    Datagram(Vec<u8>, Vec<u8>, bool),
    Closed(Vec<u8>, u16, bool),
    ReopenFailed(Vec<u8>, DialError),
    /// A datagram that arrived through the relay.
    Relayed(Vec<u8>, Vec<u8>, bool),
    NotAtRelay(PeerId),
    Observed(crate::relay::Link, core::net::SocketAddr),
    RelayUnavailable(RelayError),
    RelayAvailable,
    PathChanged(crate::paths::PathKind),
    /// A stream frame: context, kind, data, whether it came through the relay.
    Frame(Vec<u8>, FrameKind, Vec<u8>, bool),
}

fn own(event: Event<'_>) -> Ev {
    match event {
        Event::Connected { context, .. } => Ev::Connected(context.as_bytes().to_vec()),
        Event::Idle { context, .. } => Ev::Idle(context.as_bytes().to_vec()),
        Event::Datagram {
            context,
            data,
            connected,
            relayed: false,
            ..
        } => Ev::Datagram(context.as_bytes().to_vec(), data.to_vec(), connected),
        Event::Datagram {
            context,
            data,
            connected,
            relayed: true,
            ..
        } => Ev::Relayed(context.as_bytes().to_vec(), data.to_vec(), connected),
        Event::Closed {
            context,
            code,
            by_peer,
            ..
        } => Ev::Closed(context.as_bytes().to_vec(), code, by_peer),
        Event::ReopenFailed { context, error, .. } => {
            Ev::ReopenFailed(context.as_bytes().to_vec(), error)
        }
        Event::PeerNotAtRelay { peer } => Ev::NotAtRelay(peer),
        Event::ObservedAddress { link, address } => Ev::Observed(link, address),
        Event::RelayUnavailable { error } => Ev::RelayUnavailable(error),
        Event::RelayAvailable => Ev::RelayAvailable,
        Event::PathChanged { path, .. } => Ev::PathChanged(path),
        Event::Frame {
            context,
            kind,
            data,
            relayed,
            ..
        } => Ev::Frame(context.as_bytes().to_vec(), kind, data.to_vec(), relayed),
    }
}

struct Node {
    endpoint: Endpoint<Mcu>,
    policy: Policy,
    entropy: TestEntropy,
    source: [u8; 6],
    events: Vec<Ev>,
    /// Every packet this node transmitted, in order.
    sent: Vec<Vec<u8>>,
}

impl Node {
    fn new(key: usize, source: [u8; 6], seed: u64) -> Self {
        Self {
            endpoint: Endpoint::new(identity(key), &[b"session", b"other"]).unwrap(),
            policy: Policy {
                pq: BoundPq::EphemeralUnauthenticated,
                decision: Decision::Accept {
                    psk: None,
                    pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                },
                asked: 0,
                refuse: Vec::new(),
            },
            entropy: TestEntropy(seed),
            source,
            events: Vec::new(),
            sent: Vec::new(),
        }
    }

    fn address(&self) -> Address {
        *self.endpoint.identity().unwrap().address()
    }

    fn peer_id(&self) -> PeerId {
        self.endpoint.identity().unwrap().peer_id()
    }

    fn first_contacts_sent(&self) -> usize {
        self.sent
            .iter()
            .filter(|p| p[0] == 0x02 && crate::handshake::messages::is_first_contact_type(p[1]))
            .count()
    }
}

const PATH: usize = 1400;

/// Two endpoints and the link between them: A, the initiator, and B.
struct Net {
    a: Node,
    b: Node,
    now: u64,
    /// Packets towards A or B are dropped while set.
    drop_to_a: bool,
    drop_to_b: bool,
}

impl Net {
    fn new() -> Self {
        let mut net = Self {
            a: Node::new(1, [10, 0, 0, 1, 0, 1], 100),
            b: Node::new(0, [10, 0, 0, 2, 0, 2], 200),
            now: 0,
            drop_to_a: false,
            drop_to_b: false,
        };
        // No relay here: each knows where the other is.
        let (a, b) = (net.a.peer_id(), net.b.peer_id());
        let (a_source, b_source) = (net.a.source, net.b.source);
        net.a
            .endpoint
            .set_hints(b, &[&b_source], Instant::from_millis(0))
            .unwrap();
        net.b
            .endpoint
            .set_hints(a, &[&a_source], Instant::from_millis(0))
            .unwrap();
        net
    }

    fn t(&self) -> Instant {
        Instant::from_millis(self.now)
    }

    /// Hands `packet` to the node it is for; returns its answer, if any.
    fn deliver(&mut self, to_b: bool, packet: &[u8]) -> Option<Vec<u8>> {
        let now = self.t();
        let (node, from) = if to_b {
            (&mut self.b, self.a.source)
        } else {
            (&mut self.a, self.b.source)
        };
        let mut buffer = packet.to_vec();
        let mut out = [0u8; 2048];
        match node.endpoint.handle_packet(
            &mut buffer,
            Source::Direct(&from),
            now,
            &mut node.policy,
            &mut node.entropy,
            &mut out,
        ) {
            Output::Transmit { len, .. } => {
                node.sent.push(out[..len].to_vec());
                Some(out[..len].to_vec())
            }
            Output::Event(event) => {
                node.events.push(own(event));
                None
            }
            Output::Nothing => None,
        }
    }

    fn poll_node(&mut self, a: bool, queue: &mut VecDeque<(bool, Vec<u8>)>) -> bool {
        let now = self.t();
        let node = if a { &mut self.a } else { &mut self.b };
        let mut progressed = false;
        loop {
            let mut out = [0u8; 2048];
            match poll_kem(
                &mut node.endpoint,
                now,
                &mut node.policy,
                &mut node.entropy,
                &mut out,
            ) {
                Poll::Transmit { len, .. } => {
                    node.sent.push(out[..len].to_vec());
                    queue.push_back((a, out[..len].to_vec()));
                    progressed = true;
                }
                Poll::Event(event) => {
                    node.events.push(own(event));
                    progressed = true;
                }
                Poll::OpenRelayLink | Poll::CloseRelayLink => {
                    panic!("no relay is pinned here")
                }
                Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => return progressed,
            }
        }
    }

    /// Delivers and polls until nothing moves at the current instant.
    fn settle_with(&mut self, mut queue: VecDeque<(bool, Vec<u8>)>) {
        for _ in 0..1000 {
            let mut moved = self.poll_node(true, &mut queue);
            moved |= self.poll_node(false, &mut queue);
            while let Some((from_a, packet)) = queue.pop_front() {
                moved = true;
                let to_b = from_a;
                if (to_b && self.drop_to_b) || (!to_b && self.drop_to_a) {
                    continue;
                }
                if let Some(answer) = self.deliver(to_b, &packet) {
                    queue.push_back((!from_a, answer));
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the link never settled");
    }

    fn settle(&mut self) {
        self.settle_with(VecDeque::new());
    }

    /// A sends to B (by address), then the link settles.
    fn a_sends(&mut self, data: &[u8]) -> Result<(), SendError> {
        let now = self.t();
        let address = self.b.address();
        let mut out = [0u8; 2048];
        let output = self.a.endpoint.send(
            Target::Address(&address),
            b"session",
            data,
            PATH,
            now,
            &mut self.a.policy,
            &mut self.a.entropy,
            &mut out,
        )?;
        let mut queue = VecDeque::new();
        if let Output::Transmit { len, .. } = output {
            self.a.sent.push(out[..len].to_vec());
            queue.push_back((true, out[..len].to_vec()));
        }
        self.settle_with(queue);
        Ok(())
    }

    /// B sends to A by `PeerId`, then the link settles.
    fn b_replies(&mut self, data: &[u8]) -> Result<(), SendError> {
        let now = self.t();
        let peer = self.a.peer_id();
        let mut out = [0u8; 2048];
        let output = self.b.endpoint.send(
            Target::Peer(peer),
            b"session",
            data,
            PATH,
            now,
            &mut self.b.policy,
            &mut self.b.entropy,
            &mut out,
        )?;
        let mut queue = VecDeque::new();
        if let Output::Transmit { len, .. } = output {
            self.b.sent.push(out[..len].to_vec());
            queue.push_back((false, out[..len].to_vec()));
        }
        self.settle_with(queue);
        Ok(())
    }

    fn at(&mut self, seconds: u64) {
        self.now = seconds * 1000;
        self.settle();
    }

    /// A sends B a stream frame, then the link settles.
    fn a_sends_frame(&mut self, kind: FrameKind, frame: &[u8]) -> Result<(), SendError> {
        let now = self.t();
        let peer = self.b.peer_id();
        let mut out = [0u8; 2048];
        let output = self.a.endpoint.send_frame(
            peer,
            b"session",
            kind,
            frame,
            now,
            &mut self.a.policy,
            &mut self.a.entropy,
            &mut out,
        )?;
        let mut queue = VecDeque::new();
        if let Output::Transmit { len, .. } = output {
            self.a.sent.push(out[..len].to_vec());
            queue.push_back((true, out[..len].to_vec()));
        }
        self.settle_with(queue);
        Ok(())
    }

    fn b_frames(&self) -> Vec<(FrameKind, Vec<u8>)> {
        self.b
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Frame(_, kind, data, _) => Some((*kind, data.clone())),
                _ => None,
            })
            .collect()
    }

    fn connected(&mut self) {
        let now = self.t();
        let address = self.b.address();
        let mut out = [0u8; 2048];
        let output = self
            .a
            .endpoint
            .connect(
                &address,
                b"session",
                now,
                &mut self.a.policy,
                &mut self.a.entropy,
                &mut out,
            )
            .unwrap();
        let mut queue = VecDeque::new();
        if let Output::Transmit { len, .. } = output {
            self.a.sent.push(out[..len].to_vec());
            queue.push_back((true, out[..len].to_vec()));
        }
        self.settle_with(queue);
    }

    /// A, or B when `from_a` is false, connects to the other in `context`,
    /// then the link settles.
    fn connect_in(&mut self, from_a: bool, context: &[u8]) {
        let now = self.t();
        let (node, address) = if from_a {
            (&mut self.a, self.b.address())
        } else {
            (&mut self.b, self.a.address())
        };
        let mut out = [0u8; 2048];
        let output = node
            .endpoint
            .connect(
                &address,
                context,
                now,
                &mut node.policy,
                &mut node.entropy,
                &mut out,
            )
            .unwrap();
        let mut queue = VecDeque::new();
        if let Output::Transmit { len, .. } = output {
            node.sent.push(out[..len].to_vec());
            queue.push_back((from_a, out[..len].to_vec()));
        }
        self.settle_with(queue);
    }

    fn b_datagrams(&self) -> Vec<Vec<u8>> {
        self.b
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Datagram(_, data, _) => Some(data.clone()),
                _ => None,
            })
            .collect()
    }

    fn connections(node: &Node) -> usize {
        node.events
            .iter()
            .filter(|e| matches!(e, Ev::Connected(_)) || matches!(e, Ev::Datagram(_, _, true)))
            .count()
    }
}

fn ctx() -> Context {
    Context::new(b"session").unwrap()
}

// --- confirmation ---------------------------------------------------------------------

/// Scenario: a receive-only initiator still connects.
#[test]
fn a_receive_only_initiator_connects_with_a_keepalive() {
    let mut net = Net::new();
    net.connected();
    assert_eq!(net.a.events, vec![Ev::Connected(b"session".to_vec())]);
    assert_eq!(net.b.events, vec![Ev::Connected(b"session".to_vec())]);
    // A sent its first contact, its ephemeral key and its state under the
    // classical keys, then its address, which confirms.
    let lens: Vec<usize> = net.a.sent.iter().map(Vec::len).collect();
    assert_eq!(
        lens,
        vec![
            crate::handshake::FIRST_CONTACT_LEN,
            crate::upgrade::KEY_PACKET_LEN,
            transport::OVERHEAD + crate::upgrade::STATE_LEN,
            67
        ]
    );
    assert!(
        net.b
            .endpoint
            .is_live(&net.a.peer_id(), b"session", net.t())
    );
}

/// The initiator's address confirms the handshake, and the first datagram,
/// queued behind it, is delivered after it.
#[test]
fn the_address_confirms_and_the_first_datagram_follows() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    assert_eq!(
        net.b.events,
        vec![
            Ev::Connected(b"session".to_vec()),
            Ev::Datagram(b"session".to_vec(), b"hello".to_vec(), false)
        ]
    );
    assert_eq!(net.a.events, vec![Ev::Connected(b"session".to_vec())]);
    assert_eq!(
        net.a.sent.len(),
        5,
        "first contact, the upgrade's key and state, the address, then the datagram"
    );
}

/// Scenario: a replayed first contact never displaces a session.
#[test]
fn a_replayed_first_contact_never_displaces_the_session() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let first_contact = net.a.sent[0].clone();
    net.at(10);
    assert!(
        net.deliver(true, &first_contact).is_some(),
        "it pends, after 5 s"
    );
    net.at(16);
    net.a_sends(b"two").unwrap();
    assert_eq!(net.b_datagrams(), vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(Net::connections(&net.b), 1);
}

/// Scenario: a rekey raises no connection event. Scenario: sending past 120 s
/// starts a rekey.
#[test]
fn a_rekey_is_silent() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    net.at(121);
    let before = net.a.first_contacts_sent();
    net.a_sends(b"two").unwrap();
    assert_eq!(
        net.a.first_contacts_sent(),
        before + 1,
        "the send started a rekey"
    );
    net.at(122);
    net.a_sends(b"three").unwrap();
    assert_eq!(
        net.b_datagrams(),
        vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
    assert_eq!(Net::connections(&net.a), 1);
    assert_eq!(Net::connections(&net.b), 1);
}

// --- the channel binding ---------------------------------------------------------------

fn bindings(net: &Net) -> (Option<ChannelBinding>, Option<ChannelBinding>) {
    (
        net.a.endpoint.channel_binding(&net.b.peer_id(), b"session"),
        net.b.endpoint.channel_binding(&net.a.peer_id(), b"session"),
    )
}

/// Scenarios: both ends see the same binding; a key renewal keeps it; no
/// session, no binding.
#[test]
fn both_ends_keep_one_binding_across_a_rekey() {
    let mut net = Net::new();
    assert_eq!(bindings(&net), (None, None), "no session yet");
    net.a_sends(b"one").unwrap();
    let (a, b) = bindings(&net);
    assert!(a.is_some());
    assert_eq!(a, b);

    net.at(121);
    let before = net.a.first_contacts_sent();
    net.a_sends(b"two").unwrap();
    net.at(122);
    net.a_sends(b"three").unwrap();
    assert_eq!(
        net.a.first_contacts_sent(),
        before + 1,
        "the keys were renewed"
    );
    assert_eq!(bindings(&net), (a, a));

    // Another context is another session, with none.
    assert_eq!(
        net.a.endpoint.channel_binding(&net.b.peer_id(), b"other"),
        None
    );
}

/// Scenario: a reopened session has a new binding; a dormant one has none.
#[test]
fn a_reopened_session_has_a_new_binding() {
    let mut net = Net::new();
    net.a_sends(b"zero").unwrap();
    let (old, _) = bindings(&net);
    net.at(300);
    assert_eq!(bindings(&net), (None, None), "dormant");
    net.a_sends(b"one").unwrap();
    let (a, b) = bindings(&net);
    assert!(a.is_some());
    assert_eq!(a, b);
    assert_ne!(a, old);
}

/// A reopening whose old keys expired but were not yet swept away is a new
/// channel too, not a renewal.
#[test]
fn a_reopening_before_the_sweep_has_a_new_binding() {
    let mut net = Net::new();
    net.a_sends(b"zero").unwrap();
    let (old, _) = bindings(&net);
    net.now = 300_000;
    net.a_sends(b"one").unwrap();
    let (a, b) = bindings(&net);
    assert_eq!(a, b);
    assert_ne!(a, old);
}

// --- slots --------------------------------------------------------------------------

/// Scenario: packets in flight across a rekey are delivered.
#[test]
fn packets_in_flight_across_a_rekey_are_delivered() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    net.at(121);
    // A datagram sealed under the old keys, held back by the link...
    net.drop_to_b = true;
    net.a_sends(b"late").unwrap();
    let late = net
        .a
        .sent
        .iter()
        .rev()
        .find(|p| p[1] == 0x04)
        .unwrap()
        .clone();
    net.drop_to_b = false;
    // ...while the rekey completes on its retry.
    net.at(122);
    net.a_sends(b"new").unwrap();
    // The late one arrives after the new keys took over.
    net.deliver(true, &late);
    let datagrams = net.b_datagrams();
    assert!(datagrams.contains(&b"late".to_vec()), "{datagrams:?}");
    assert!(datagrams.contains(&b"new".to_vec()));
}

/// A packet that arrives late, after a newer one, does not move where the
/// session's packets go: the newest packet decides. Otherwise one packet still
/// in flight on an old path, or reordered between a relay's UDP and its TCP
/// link, takes the session back to a path that may no longer carry anything.
#[test]
fn a_late_packet_does_not_move_the_session_back() {
    let mut net = Net::new();
    net.a_sends(b"open").unwrap();
    // Two datagrams from A, held back by the link.
    net.drop_to_b = true;
    net.a_sends(b"older").unwrap();
    net.a_sends(b"newer").unwrap();
    net.drop_to_b = false;
    let n = net.a.sent.len();
    let (mut older, newer) = (net.a.sent[n - 2].clone(), net.a.sent[n - 1].clone());
    // The newer one arrives from A's address; the older one after it, from
    // another address. Both are accepted: the older is still in the window.
    net.deliver(true, &newer);
    let elsewhere: [u8; 6] = [10, 0, 0, 9, 0, 9];
    let mut out = [0u8; 2048];
    let late = net.b.endpoint.handle_packet(
        &mut older,
        Source::Direct(&elsewhere),
        net.t(),
        &mut net.b.policy,
        &mut net.b.entropy,
        &mut out,
    );
    assert!(matches!(late, Output::Event(Event::Datagram { .. })));
    // B's next packet goes where the newest one came from.
    let peer = net.a.peer_id();
    let now = net.t();
    let output = net
        .b
        .endpoint
        .send(
            Target::Peer(peer),
            b"session",
            b"reply",
            PATH,
            now,
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut out,
        )
        .unwrap();
    let source = net.a.source;
    let Output::Transmit { to, .. } = output else {
        panic!("a packet")
    };
    assert_eq!(to, To::Direct(Source::Direct(&source).key().unwrap()));
}

/// Scenario: a deleted key pair opens nothing (expiry): the packet is
/// answered with the unknown-index signal, and nothing is delivered.
#[test]
fn an_expired_key_pair_opens_nothing() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let packet = net.a.sent[1].clone();
    let index = transport::parse_header(&packet).unwrap().receiver_index;
    net.at(181);
    assert_eq!(
        net.deliver(true, &packet),
        Some(transport::write_unknown_index(index).to_vec())
    );
    assert_eq!(net.b_datagrams(), vec![b"one".to_vec()]);
}

// --- rekey ------------------------------------------------------------------------------

/// Scenario: without the address, the peer renews the keys: a responder
/// whose initiator's address packet was lost starts no handshake, even past
/// the time it would renew keys it answered.
#[test]
fn a_responder_without_the_address_starts_no_handshake() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let key = (net.a.peer_id(), ctx());
    net.b.endpoint.sessions.get_mut(&key).unwrap().address = None;
    net.at(151);
    net.b_replies(b"reply").unwrap();
    assert_eq!(net.b.first_contacts_sent(), 0);
    assert!(
        net.a
            .events
            .contains(&Ev::Datagram(b"session".to_vec(), b"reply".to_vec(), false))
    );
}

/// Scenario: receiving past 120 s does not start a handshake.
#[test]
fn receiving_never_starts_a_handshake() {
    let mut net = Net::new();
    net.a_sends(b"0").unwrap();
    for second in (10..=150).step_by(10) {
        net.at(second);
        net.a_sends(b"x").unwrap();
    }
    assert_eq!(net.b.first_contacts_sent(), 0);
    // B's transport packets are its answers in each upgrade and its
    // confirmation, a keepalive under the session keys: nothing else.
    let upgrade = [
        crate::upgrade::CIPHERTEXT_PACKET_LEN,
        transport::OVERHEAD + crate::upgrade::STATE_LEN,
        transport::OVERHEAD,
    ];
    assert!(
        net.b
            .sent
            .iter()
            .filter(|p| p[1] == transport::TYPE_TRANSPORT)
            .all(|p| upgrade.contains(&p.len()))
    );
}

/// Scenario: keys past 180 s are not used.
#[test]
fn keys_past_180_seconds_are_not_used() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    net.at(181);
    assert_eq!(net.b_replies(b"too late"), Err(SendError::AddressUnknown));
}

// --- dormancy and the queue --------------------------------------------------------------

/// Scenario: a dormant session reopens on the next datagram, with a new
/// connection event after the idle one; scenario: the queue is sent when the
/// keys arrive.
#[test]
fn a_dormant_session_reopens_and_flushes_its_queue_in_order() {
    let mut net = Net::new();
    net.a_sends(b"zero").unwrap();
    net.now = 300_000;
    net.drop_to_b = true; // hold the reopening until the queue fills
    net.a_sends(b"one").unwrap();
    net.a_sends(b"two").unwrap();
    net.a_sends(b"three").unwrap();
    net.drop_to_b = false;
    net.at(301); // the retry at 1 s goes through
    assert_eq!(
        net.b_datagrams(),
        vec![
            b"zero".to_vec(),
            b"one".to_vec(),
            b"two".to_vec(),
            b"three".to_vec()
        ]
    );
    // Each side: connected, idle at the expiry, connected again.
    for node in [&net.a, &net.b] {
        assert_eq!(Net::connections(node), 2, "{:?}", node.events);
        let idle = node
            .events
            .iter()
            .position(|e| *e == Ev::Idle(b"session".to_vec()));
        let last = node
            .events
            .iter()
            .rposition(|e| matches!(e, Ev::Connected(_) | Ev::Datagram(_, _, true)));
        assert!(idle.unwrap() < last.unwrap(), "{:?}", node.events);
    }
}

/// Scenario: a full queue refuses with a named error.
#[test]
fn a_full_queue_refuses_and_keeps_what_it_holds() {
    let mut net = Net::new();
    net.drop_to_b = true;
    net.a_sends(&[1; 500]).unwrap();
    net.a_sends(&[2; 500]).unwrap();
    assert_eq!(
        net.a_sends(&[3; 500]),
        Err(SendError::QueueFull(QueueFull { limit: 1024 }))
    );
    net.drop_to_b = false;
    net.at(1);
    assert_eq!(net.b_datagrams(), vec![vec![1; 500], vec![2; 500]]);
}

/// Scenario: a failed reopening reports why (refused).
#[test]
fn a_refused_reopening_reports_the_code() {
    let mut net = Net::new();
    let code = RefusalCode::application(0x0101).unwrap();
    net.b.policy.decision = Decision::Refuse { code, psk: None };
    net.a_sends(b"queued").unwrap();
    assert_eq!(
        net.a.events,
        vec![Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Refused(code)
        )]
    );
    assert!(net.b_datagrams().is_empty());
}

/// Scenario: a failed reopening reports why (no response).
#[test]
fn an_unanswered_reopening_reports_no_response() {
    let mut net = Net::new();
    net.drop_to_b = true;
    net.a_sends(b"queued").unwrap();
    for second in 1..=16 {
        net.at(second);
    }
    assert_eq!(
        net.a.events,
        vec![Ev::ReopenFailed(b"session".to_vec(), DialError::NoResponse)]
    );
    // It never had keys: no idle event, and nothing kept.
    assert_eq!(net.a.endpoint.session_count(), 0);
}

// --- path size and targets ----------------------------------------------------------------

/// Scenarios: a datagram that fits is sent; one that does not is refused.
#[test]
fn the_path_size_is_respected() {
    let mut net = Net::new();
    net.a_sends(b"open").unwrap();
    let now = net.t();
    let address = net.b.address();
    let mut out = [0u8; 2048];
    let sent = net.a.endpoint.send(
        Target::Address(&address),
        b"session",
        &[0; 1280],
        1400,
        now,
        &mut net.a.policy,
        &mut net.a.entropy,
        &mut out,
    );
    assert!(matches!(sent, Ok(Output::Transmit { len: 1315, .. })));
    let refused = net.a.endpoint.send(
        Target::Address(&address),
        b"session",
        &[0; 1280],
        1280,
        now,
        &mut net.a.policy,
        &mut net.a.entropy,
        &mut out,
    );
    assert_eq!(
        refused,
        Err(SendError::TooLarge {
            packet: 1315,
            path: 1280
        })
    );
}

/// Scenarios: a reply by `PeerId` works while live; a dormant session cannot be
/// reopened by `PeerId`.
#[test]
fn a_peer_id_reaches_only_a_live_session() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    net.b_replies(b"hi").unwrap();
    assert!(
        net.a
            .events
            .contains(&Ev::Datagram(b"session".to_vec(), b"hi".to_vec(), false))
    );
    net.at(400);
    assert_eq!(net.b_replies(b"later"), Err(SendError::AddressUnknown));
}

/// Scenario (relay change): a send by `PeerId` waits for a pending
/// handshake's confirmation, without a dial, and leaves under the new keys.
#[test]
fn a_send_by_peer_id_waits_for_a_pending_handshake() {
    let mut net = Net::new();
    let now = net.t();
    let address = net.b.address();
    let mut out = [0u8; 2048];
    let Ok(Output::Transmit { len, .. }) = net.a.endpoint.connect(
        &address,
        b"session",
        now,
        &mut net.a.policy,
        &mut net.a.entropy,
        &mut out,
    ) else {
        panic!("a dial");
    };
    let first = out[..len].to_vec();
    // B answers, and holds a pending handshake.
    let response = net.deliver(true, &first).unwrap();
    // B sends by PeerId before A confirms: queued, nothing sent, no dial.
    let sent_before = net.b.sent.len();
    let peer_a = net.a.peer_id();
    let result = net.b.endpoint.send(
        Target::Peer(peer_a),
        b"session",
        b"early",
        PATH,
        now,
        &mut net.b.policy,
        &mut net.b.entropy,
        &mut out,
    );
    assert_eq!(result, Ok(Output::Nothing));
    assert_eq!(net.b.sent.len(), sent_before);
    // A completes and confirms; B's datagram leaves.
    net.deliver(false, &response);
    net.settle();
    assert!(
        net.a
            .events
            .contains(&Ev::Datagram(b"session".to_vec(), b"early".to_vec(), false))
    );
    assert_eq!(net.b.first_contacts_sent(), 0, "B never dialled");
}

/// Scenario (relay change): a pending handshake that is never confirmed sends
/// nothing, and no dial starts.
#[test]
fn an_unconfirmed_pending_handshake_sends_nothing() {
    let mut net = Net::new();
    let now = net.t();
    let address = net.b.address();
    let mut out = [0u8; 2048];
    let Ok(Output::Transmit { len, .. }) = net.a.endpoint.connect(
        &address,
        b"session",
        now,
        &mut net.a.policy,
        &mut net.a.entropy,
        &mut out,
    ) else {
        panic!("a dial");
    };
    let first = out[..len].to_vec();
    net.deliver(true, &first).unwrap();
    let peer_a = net.a.peer_id();
    let result = net.b.endpoint.send(
        Target::Peer(peer_a),
        b"session",
        b"never",
        PATH,
        now,
        &mut net.b.policy,
        &mut net.b.entropy,
        &mut out,
    );
    assert_eq!(result, Ok(Output::Nothing));
    let sent = net.b.sent.len();
    // A never hears the response; B's pending handshake expires.
    net.drop_to_a = true;
    net.at(30);
    assert_eq!(net.b.sent.len(), sent);
    assert_eq!(net.b.first_contacts_sent(), 0);
}

// --- close ------------------------------------------------------------------------------------

/// Scenario: a close is reported with its code.
#[test]
fn a_close_is_reported_with_its_code() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let now = net.t();
    let peer_b = net.b.peer_id();
    let mut out = [0u8; 2048];
    let Output::Transmit { len, .. } = net
        .a
        .endpoint
        .close(peer_b, b"session", 0x0101, now, &mut out)
    else {
        panic!("a close is sent");
    };
    net.deliver(true, &out[..len]);
    assert!(
        net.b
            .events
            .contains(&Ev::Closed(b"session".to_vec(), 0x0101, true))
    );
    assert!(!net.a.endpoint.is_live(&peer_b, b"session", now));
    assert!(!net.b.endpoint.is_live(&net.a.peer_id(), b"session", now));
}

/// Scenario: a forged or replayed close closes nothing.
#[test]
fn a_forged_close_closes_nothing() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let mut forged = net.a.sent[1].clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(net.deliver(true, &forged), None);
    assert!(
        net.b
            .endpoint
            .is_live(&net.a.peer_id(), b"session", net.t())
    );
}

/// Scenario: revocation reaches pending handshakes, and every context.
#[test]
fn revocation_closes_everything() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    // A second context.
    let now = net.t();
    let address = net.b.address();
    let mut out = [0u8; 2048];
    if let Ok(Output::Transmit { len, .. }) = net.a.endpoint.send(
        Target::Address(&address),
        b"other",
        b"two",
        PATH,
        now,
        &mut net.a.policy,
        &mut net.a.entropy,
        &mut out,
    ) {
        let packet = out[..len].to_vec();
        net.settle_with(VecDeque::from([(true, packet)]));
    }
    // A pending handshake: a fresh first contact B answers but nobody confirms.
    net.at(10);
    let pending_contact = {
        let mut probe = Node::new(1, [10, 0, 0, 9, 0, 9], 999);
        let b_source = net.b.source;
        probe
            .endpoint
            .set_hints(address.peer_id(), &[&b_source], net.t())
            .unwrap();
        let mut out = [0u8; 2048];
        let Output::Transmit { len, .. } = probe
            .endpoint
            .connect(
                &address,
                b"session",
                net.t(),
                &mut probe.policy,
                &mut probe.entropy,
                &mut out,
            )
            .unwrap()
        else {
            panic!();
        };
        out[..len].to_vec()
    };
    assert!(net.deliver(true, &pending_contact).is_some());

    net.b.endpoint.close_peer(net.a.peer_id(), 0x0102);
    net.settle();
    let closes = net
        .a
        .events
        .iter()
        .filter(|e| matches!(e, Ev::Closed(_, 0x0102, true)))
        .count();
    assert_eq!(closes, 2, "{:?}", net.a.events);
    assert!(
        !net.b
            .endpoint
            .is_live(&net.a.peer_id(), b"session", net.t())
    );
    assert!(!net.b.endpoint.is_live(&net.a.peer_id(), b"other", net.t()));
}

// --- the passive keepalive ---------------------------------------------------------------------

/// Scenario: off by default.
#[test]
fn the_passive_keepalive_is_off_by_default() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let sent = net.b.sent.len();
    for second in 1..=60 {
        net.at(second);
    }
    assert_eq!(net.b.sent.len(), sent);
}

/// Scenario: on when enabled: one keepalive 10 s after received data.
#[test]
fn the_passive_keepalive_when_enabled() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    net.b
        .endpoint
        .set_passive_keepalive(net.a.peer_id(), b"session", true)
        .unwrap();
    let sent = net.b.sent.len();
    for second in 1..=9 {
        net.at(second);
    }
    assert_eq!(net.b.sent.len(), sent);
    net.at(10);
    assert_eq!(net.b.sent.len(), sent + 1);
    assert_eq!(net.b.sent.last().unwrap().len(), 35);
    for second in 11..=60 {
        net.at(second);
    }
    assert_eq!(
        net.b.sent.len(),
        sent + 1,
        "no other until it receives again"
    );
}

// --- inner types and anti-replay ----------------------------------------------------------------

/// Crafts a packet from A to B under A's current keys.
fn crafted(net: &mut Net, inner_type: u8, data: &[u8]) -> Vec<u8> {
    let key = (net.b.peer_id(), ctx());
    let session = net.a.endpoint.sessions.get_mut(&key).unwrap();
    let pair = session.current.as_mut().unwrap();
    let mut out = [0u8; 2048];
    let len = transport::seal(
        &pair.send,
        pair.remote_index,
        pair.next_counter,
        inner_type,
        data,
        &mut out,
    )
    .unwrap();
    pair.next_counter += 1;
    out[..len].to_vec()
}

/// Scenario: a malformed close or keepalive is ignored.
#[test]
fn malformed_closes_and_keepalives_are_ignored() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    for (inner_type, data) in [
        (inner::KEEPALIVE, &b"x"[..]),
        (inner::CLOSE, &[0, 0][..]),
        (inner::CLOSE, &[1][..]),
        (inner::CLOSE, &[1, 0, 0][..]),
    ] {
        let packet = crafted(&mut net, inner_type, data);
        assert_eq!(net.deliver(true, &packet), None);
    }
    assert!(
        net.b
            .endpoint
            .is_live(&net.a.peer_id(), b"session", net.t())
    );
    assert!(!net.b.events.iter().any(|e| matches!(e, Ev::Closed(..))));
}

/// Scenario: a reserved inner type is ignored, and refused as a replay; so
/// are an upgrade's object and state under the session keys, where no
/// upgrade travels.
#[test]
fn a_reserved_inner_type_is_ignored_and_not_replayable() {
    use crate::transport::ReplayWindow as _;
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let events = net.b.events.len();
    let key = (net.a.peer_id(), ctx());
    for inner_type in [inner::UPGRADE_OBJECT, inner::UPGRADE_STATE, 0x0B] {
        let packet = crafted(&mut net, inner_type, b"later");
        assert_eq!(net.deliver(true, &packet), None);
        assert_eq!(net.deliver(true, &packet), None);
        let session = net.b.endpoint.sessions.get(&key).unwrap();
        let window = &session.current.as_ref().unwrap().window;
        let counter = u64::from_le_bytes(packet[10..18].try_into().unwrap());
        assert!(!window.may_accept(counter), "{inner_type:#x} accepted");
    }
    assert_eq!(net.b.events.len(), events);
    // Scenario: a duplicate is refused (a datagram, delivered once).
    let datagram = crafted(&mut net, inner::DATAGRAM, b"once");
    net.deliver(true, &datagram);
    net.deliver(true, &datagram);
    assert_eq!(
        net.b_datagrams()
            .iter()
            .filter(|d| d.as_slice() == b"once")
            .count(),
        1
    );
}

// --- simulation ------------------------------------------------------------------------

/// A deterministic generator for the link's decisions.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// A link that loses, duplicates and delays (so reorders) packets, and knows
/// which datagram each transport packet a sender sealed carries.
struct Lossy {
    net: Net,
    rng: Rng,
    in_flight: Vec<(u64, bool, Vec<u8>)>,
    payload_of: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    /// Datagrams whose packet the link delivered at least once, per direction.
    delivered_to_b: std::collections::BTreeSet<Vec<u8>>,
    delivered_to_a: std::collections::BTreeSet<Vec<u8>>,
}

impl Lossy {
    fn new(seed: u64) -> Self {
        Self {
            net: Net::new(),
            rng: Rng(seed),
            in_flight: Vec::new(),
            payload_of: std::collections::BTreeMap::new(),
            delivered_to_b: std::collections::BTreeSet::new(),
            delivered_to_a: std::collections::BTreeSet::new(),
        }
    }

    fn launch(&mut self, to_b: bool, packet: Vec<u8>) {
        if self.rng.chance(10) {
            return; // lost
        }
        let copies = if self.rng.chance(5) { 2 } else { 1 };
        for _ in 0..copies {
            let delay = 10 + self.rng.next() % 51;
            self.in_flight
                .push((self.net.now + delay, to_b, packet.clone()));
        }
    }

    fn poll_both(&mut self) {
        for a in [true, false] {
            let mut queue = VecDeque::new();
            self.net.poll_node(a, &mut queue);
            for (from_a, packet) in queue {
                self.launch(from_a, packet);
            }
        }
    }

    fn deliver_due(&mut self) {
        let now = self.net.now;
        let mut due: Vec<(u64, bool, Vec<u8>)> = Vec::new();
        self.in_flight.retain(|(at, to_b, packet)| {
            if *at <= now {
                due.push((*at, *to_b, packet.clone()));
                false
            } else {
                true
            }
        });
        due.sort_by_key(|(at, _, _)| *at);
        for (_, to_b, packet) in due {
            if let Some(payload) = self.payload_of.get(&packet) {
                if to_b {
                    self.delivered_to_b.insert(payload.clone());
                } else {
                    self.delivered_to_a.insert(payload.clone());
                }
            }
            if let Some(answer) = self.net.deliver(to_b, &packet) {
                self.launch(!to_b, answer);
            }
        }
    }

    /// A sends by address; B replies by `PeerId`. Returns whether a packet left
    /// at once (live keys), which is the only way datagrams leave in this test.
    fn send(&mut self, from_a: bool, payload: &[u8]) -> bool {
        let now = self.net.t();
        let mut out = [0u8; 2048];
        let b_address = self.net.b.address();
        let a_peer = self.net.a.peer_id();
        let (node, target) = if from_a {
            (&mut self.net.a, Target::Address(&b_address))
        } else {
            (&mut self.net.b, Target::Peer(a_peer))
        };
        let result = node.endpoint.send(
            target,
            b"session",
            payload,
            PATH,
            now,
            &mut node.policy,
            &mut node.entropy,
            &mut out,
        );
        match result {
            Ok(Output::Transmit { len, .. }) if out[1] == 0x04 => {
                let packet = out[..len].to_vec();
                node.sent.push(packet.clone());
                self.payload_of.insert(packet.clone(), payload.to_vec());
                self.launch(from_a, packet);
                true
            }
            _ => false,
        }
    }
}

/// Every datagram delivered was sent, none twice, and the loss seen equals the
/// link's: across several rekeys, over a link that loses 10%, duplicates 5%
/// and reorders by up to 50 ms, each side receives exactly the datagrams whose
/// packet the link delivered.
#[test]
fn datagrams_survive_a_lossy_reordering_duplicating_link() {
    for seed in [1, 2, 3] {
        let mut sim = Lossy::new(seed);
        // Connected over a clean link first.
        sim.net.connected();
        let mut sequence = 0u32;
        let mut sent = 0;
        // Ten minutes: four rekeys' worth.
        while sim.net.now < 600_000 {
            if sim.net.now.is_multiple_of(100) {
                sequence += 1;
                assert!(
                    sim.send(true, &sequence.to_le_bytes()),
                    "seed {seed}: A always has live keys at {} ms",
                    sim.net.now
                );
                sent += 1;
                let mut reply = vec![0xB0];
                reply.extend_from_slice(&sequence.to_le_bytes());
                let _ = sim.send(false, &reply);
            }
            sim.poll_both();
            sim.deliver_due();
            sim.net.now += 5;
        }
        // Let the last packets land.
        for _ in 0..20 {
            sim.deliver_due();
            sim.net.now += 5;
        }
        let received_by_b = sim.net.b_datagrams();
        let received_by_a: Vec<Vec<u8>> = sim
            .net
            .a
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Datagram(_, data, _) => Some(data.clone()),
                _ => None,
            })
            .collect();
        for (side, received, delivered) in [
            ("B", &received_by_b, &sim.delivered_to_b),
            ("A", &received_by_a, &sim.delivered_to_a),
        ] {
            let unique: std::collections::BTreeSet<_> = received.iter().cloned().collect();
            assert_eq!(
                unique.len(),
                received.len(),
                "seed {seed}: {side} got a datagram twice"
            );
            assert_eq!(
                &unique, delivered,
                "seed {seed}: {side} received other than what the link delivered"
            );
        }
        assert!(sent >= 6000);
        assert!(
            received_by_a.len() > 4000,
            "seed {seed}: B's replies flowed too"
        );
        assert!(
            sim.net.a.first_contacts_sent() >= 5,
            "seed {seed}: rekeys happened"
        );
        assert_eq!(Net::connections(&sim.net.a), 1, "seed {seed}");
        assert_eq!(Net::connections(&sim.net.b), 1, "seed {seed}");
    }
}

/// Simultaneous dials: both sides reopen at the same instant. The openings
/// cross, and the one the greater `PeerId` started wins at both ends: one
/// handshake completes, each side raises one connection, both hold the same
/// binding, and datagrams flow both ways.
#[test]
fn simultaneous_dials_converge() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    net.at(400);
    // Both dormant. Both send by address at the same instant.
    let a_address = net.a.address();
    let b_address = net.b.address();
    let now = net.t();
    let mut queue = VecDeque::new();
    for (from_a, address) in [(true, b_address), (false, a_address)] {
        let node = if from_a { &mut net.a } else { &mut net.b };
        let mut out = [0u8; 2048];
        if let Ok(Output::Transmit { len, .. }) = node.endpoint.send(
            Target::Address(&address),
            b"session",
            if from_a { b"from a" } else { b"from b" },
            PATH,
            now,
            &mut node.policy,
            &mut node.entropy,
            &mut out,
        ) {
            node.sent.push(out[..len].to_vec());
            queue.push_back((from_a, out[..len].to_vec()));
        }
    }
    net.settle_with(queue);
    assert!(net.b_datagrams().contains(&b"from a".to_vec()));
    assert!(
        net.a
            .events
            .iter()
            .any(|e| matches!(e, Ev::Datagram(_, data, _) if data.as_slice() == b"from b"))
    );
    // One connection each for the first session, one for this one.
    assert_eq!(Net::connections(&net.a), 2, "{:?}", net.a.events);
    assert_eq!(Net::connections(&net.b), 2, "{:?}", net.b.events);
    let (a_binding, b_binding) = bindings(&net);
    assert!(a_binding.is_some());
    assert_eq!(a_binding, b_binding, "one handshake, one binding");
    // And afterwards, in both directions.
    net.at(401);
    net.a_sends(b"after a").unwrap();
    net.b_replies(b"after b").unwrap();
    assert!(net.b_datagrams().contains(&b"after a".to_vec()));
    assert!(net.a.events.contains(&Ev::Datagram(
        b"session".to_vec(),
        b"after b".to_vec(),
        false
    )));
}

// --- the idle month ---------------------------------------------------------------------

/// Scenario: an idle month sends nothing. The endpoints are polled at every
/// deadline they return; once the keys expire, neither sends a packet nor
/// returns a deadline.
#[test]
fn an_idle_month_sends_nothing() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let month = 30 * 24 * 3600 * 1000u64;
    let mut wakeups = 0;
    loop {
        let mut next = None;
        for a in [true, false] {
            let now = net.t();
            let node = if a { &mut net.a } else { &mut net.b };
            let mut out = [0u8; 2048];
            match poll_kem(
                &mut node.endpoint,
                now,
                &mut node.policy,
                &mut node.entropy,
                &mut out,
            ) {
                Poll::Wait(at) => next = Some(next.map_or(at, |n: Instant| n.min(at))),
                Poll::Idle => {}
                other => panic!("nothing is due at rest, got {other:?}"),
            }
        }
        let Some(at) = next else { break };
        assert!(at.as_millis() < month);
        net.now = at.as_millis();
        net.settle();
        wakeups += 1;
    }
    let packets = net.a.sent.len() + net.b.sent.len();
    std::println!(
        "idle month: {packets} packets in all (all in the first exchange), {wakeups} deadlines, last at {} ms",
        net.now
    );
    assert!(net.now <= 181_000, "the last deadline is the keys' expiry");
    // Nothing more for the rest of the month.
    net.now = month;
    net.settle();
    assert_eq!(net.a.sent.len() + net.b.sent.len(), packets);
    for node in [&mut net.a, &mut net.b] {
        let mut out = [0u8; 2048];
        assert_eq!(
            poll_kem(
                &mut node.endpoint,
                Instant::from_millis(month),
                &mut node.policy,
                &mut node.entropy,
                &mut out
            ),
            Poll::Idle
        );
    }
}

/// The cost of sealing and opening a 1,280-byte datagram, and the throughput of
/// one session in memory. Ignored by default; run it with
/// `cargo test -p convesso-core --release --lib transport_time -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, meaningful only in release"]
fn transport_time() {
    let key = [7u8; 32];
    let data = [0x5a; 1280];
    let mut out = [0u8; 1400];
    let mut seal_times = Vec::with_capacity(10_000);
    let mut open_times = Vec::with_capacity(10_000);
    for counter in 0..10_000u64 {
        let started = std::time::Instant::now();
        let len = transport::seal(&key, 1, counter, inner::DATAGRAM, &data, &mut out).unwrap();
        seal_times.push(started.elapsed());
        let started = std::time::Instant::now();
        let opened = transport::open(&key, &mut out[..len]).unwrap();
        open_times.push(started.elapsed());
        assert_eq!(opened.data.len(), 1280);
    }
    seal_times.sort_unstable();
    open_times.sort_unstable();

    // One session, both directions, through the endpoints.
    let mut net = Net::new();
    net.connected();
    let address = net.b.address();
    let a_peer = net.a.peer_id();
    let started = std::time::Instant::now();
    let rounds = 20_000;
    for i in 0..rounds {
        let now = net.t();
        let mut out = [0u8; 2048];
        let sent = net.a.endpoint.send(
            Target::Address(&address),
            b"session",
            &data,
            PATH,
            now,
            &mut net.a.policy,
            &mut net.a.entropy,
            &mut out,
        );
        let Ok(Output::Transmit { len, .. }) = sent else {
            panic!("round {i}");
        };
        let mut packet = out[..len].to_vec();
        let mut answer = [0u8; 2048];
        let delivered = net.b.endpoint.handle_packet(
            &mut packet,
            Source::Direct(&net.a.source),
            now,
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut answer,
        );
        assert!(matches!(delivered, Output::Event(Event::Datagram { .. })));
        let sent = net.b.endpoint.send(
            Target::Peer(a_peer),
            b"session",
            &data,
            PATH,
            now,
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut answer,
        );
        let Ok(Output::Transmit { len, .. }) = sent else {
            panic!("reply {i}");
        };
        let mut packet = answer[..len].to_vec();
        let delivered = net.a.endpoint.handle_packet(
            &mut packet,
            Source::Direct(&net.b.source),
            now,
            &mut net.a.policy,
            &mut net.a.entropy,
            &mut out,
        );
        assert!(matches!(delivered, Output::Event(Event::Datagram { .. })));
    }
    let elapsed = started.elapsed();
    let datagrams = 2.0 * f64::from(rounds);
    std::println!(
        "1,280-byte datagram, median of 10,000: seal {:?}, open {:?}; one session, both directions: {:.0} datagrams/s ({:.0} Mbit/s of data)",
        seal_times[5000],
        open_times[5000],
        datagrams / elapsed.as_secs_f64(),
        datagrams * 1280.0 * 8.0 / elapsed.as_secs_f64() / 1e6
    );
}

// --- candidates -----------------------------------------------------------------------

fn candidates(generation: u16, addresses: &[&str]) -> Vec<u8> {
    let list: Vec<crate::paths::Candidate> = addresses
        .iter()
        .map(|a| crate::paths::Candidate {
            kind: crate::paths::CandidateKind::Public,
            address: a.parse().unwrap(),
        })
        .collect();
    let mut out = [0u8; crate::paths::MAX_CANDIDATES_LEN];
    let len = crate::paths::encode_candidates(generation, &list, &mut out).unwrap();
    out[..len].to_vec()
}

fn listed(endpoint: &Endpoint<Mcu>, peer: &PeerId) -> Vec<core::net::SocketAddr> {
    endpoint
        .peer_candidates(peer, b"session")
        .iter()
        .map(|c| c.address)
        .collect()
}

fn addr(text: &str) -> core::net::SocketAddr {
    text.parse().unwrap()
}

/// Scenario: path messages never reach the application as data.
#[test]
fn path_messages_never_reach_the_application_as_data() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let events = net.b.events.len();
    for (inner_type, data) in [
        (inner::CANDIDATES, candidates(1, &["192.0.2.1:9"])),
        (inner::ANSWER, vec![7; 15]),
    ] {
        let packet = crafted(&mut net, inner_type, &data);
        assert_eq!(net.deliver(true, &packet), None);
    }
    // A probe is answered, with a packet, never an event.
    let packet = crafted(&mut net, inner::PROBE, &[7; 8]);
    assert!(net.deliver(true, &packet).is_some());
    assert_eq!(net.b.events.len(), events);
}

/// Scenario: stream frames never reach the application as datagrams; they
/// are handed up as frames, unread, once each.
#[test]
fn stream_frames_are_handed_up_never_as_datagrams() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let datagrams = net.b_datagrams().len();
    let mut packets = Vec::new();
    for (inner_type, data) in [
        (inner::STREAM_DATA, &b"any bytes, unread"[..]),
        (inner::STREAM_ACK, &[0xff; 3][..]),
        (inner::STREAM_DATA, &[][..]),
    ] {
        let packet = crafted(&mut net, inner_type, data);
        assert_eq!(
            net.deliver(true, &packet),
            None,
            "nothing is sent for a frame"
        );
        packets.push(packet);
    }
    for packet in &packets {
        net.deliver(true, packet);
    }
    let frames: Vec<_> = net
        .b
        .events
        .iter()
        .filter_map(|e| match e {
            Ev::Frame(context, kind, data, relayed) => {
                Some((context.clone(), *kind, data.clone(), *relayed))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        frames,
        [
            (
                ctx().as_bytes().to_vec(),
                FrameKind::Data,
                b"any bytes, unread".to_vec(),
                false
            ),
            (
                ctx().as_bytes().to_vec(),
                FrameKind::Ack,
                vec![0xff; 3],
                false
            ),
            (ctx().as_bytes().to_vec(), FrameKind::Data, vec![], false),
        ],
        "each frame once, replays refused"
    );
    assert_eq!(net.b_datagrams().len(), datagrams);
}

/// A frame goes as a datagram would: one packet, 35 bytes longer than the
/// frame, handed up whole; and datagrams keep flowing beside frames.
#[test]
fn a_frame_is_sent_as_a_datagram_would_be() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let sent = net.a.sent.len();
    let frame = vec![0x5a; 1345];
    net.a_sends_frame(FrameKind::Data, &frame).unwrap();
    assert_eq!(net.a.sent.len(), sent + 1);
    assert_eq!(net.a.sent[sent].len(), 1380);
    net.a_sends_frame(FrameKind::Ack, b"ack").unwrap();
    assert_eq!(
        net.b_frames(),
        vec![(FrameKind::Data, frame), (FrameKind::Ack, b"ack".to_vec())]
    );
    net.a_sends(b"after").unwrap();
    assert_eq!(
        net.b_datagrams(),
        vec![b"hello".to_vec(), b"after".to_vec()]
    );
}

/// Scenario: a frame on a dormant session is refused, not queued, and starts
/// no handshake.
#[test]
fn a_frame_on_a_dormant_session_is_refused_not_queued() {
    let mut net = Net::new();
    let contacts = net.a.first_contacts_sent();
    assert_eq!(
        net.a_sends_frame(FrameKind::Data, b"frame"),
        Err(SendError::NoKeys),
        "no session yet"
    );
    net.a_sends(b"hello").unwrap();
    net.at(200);
    let contacts_after = net.a.first_contacts_sent();
    let sent = net.a.sent.len();
    assert_eq!(
        net.a_sends_frame(FrameKind::Data, b"frame"),
        Err(SendError::NoKeys),
        "keys expired"
    );
    assert_eq!(net.a.first_contacts_sent(), contacts_after);
    assert_eq!(net.a.sent.len(), sent, "nothing sent");
    let key = (net.b.peer_id(), ctx());
    assert!(net.a.endpoint.queues.is_empty(&key), "nothing queued");
    assert!(contacts_after > contacts);
    assert!(net.b_frames().is_empty());
}

/// Scenario: an oversized frame is refused, naming both sizes.
#[test]
fn an_oversized_frame_is_refused() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let sent = net.a.sent.len();
    assert_eq!(
        net.a_sends_frame(FrameKind::Data, &[0; 1346]),
        Err(SendError::TooLarge {
            packet: 1381,
            path: 1380
        })
    );
    assert_eq!(net.a.sent.len(), sent);
}

/// A frame sent past 120 s starts a rekey, as a datagram does.
#[test]
fn a_frame_past_120_seconds_starts_a_rekey() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    net.at(121);
    let before = net.a.first_contacts_sent();
    net.a_sends_frame(FrameKind::Data, b"frame").unwrap();
    assert_eq!(net.a.first_contacts_sent(), before + 1);
    assert_eq!(net.b_frames(), vec![(FrameKind::Data, b"frame".to_vec())]);
}

/// Scenario: an old or malformed list changes nothing, and is not answered.
#[test]
fn an_old_or_malformed_list_changes_nothing() {
    let mut net = Net::new();
    net.b.endpoint.set_local_addresses(&[addr("10.0.0.2:2")]);
    net.a_sends(b"hello").unwrap();
    let a = net.a.peer_id();
    let before = net.b.sent.len();

    // A list, received whole: B keeps it, and tells A its own, once.
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(5, &["192.0.2.1:9"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    assert_eq!(listed(&net.b.endpoint, &a), [addr("192.0.2.1:9")]);
    let b = net.b.peer_id();
    assert_eq!(
        net.a.endpoint.peer_candidates(&b, b"session"),
        net.b.endpoint.candidates(),
        "B told A its own"
    );
    let sent = net.b.sent.len();
    assert!(sent > before);

    let mut count_nine = candidates(1, &["192.0.2.2:9"; 8]);
    count_nine[2] = 9;
    let mut family_five = candidates(9, &["192.0.2.3:9"]);
    family_five[4] = 0x05;
    for data in [
        candidates(5, &["192.0.2.4:9"]),
        candidates(4, &["192.0.2.5:9"]),
        count_nine,
        family_five,
    ] {
        let packet = crafted(&mut net, inner::CANDIDATES, &data);
        net.settle_with(VecDeque::from([(true, packet)]));
    }
    assert_eq!(listed(&net.b.endpoint, &a), [addr("192.0.2.1:9")]);
    assert_eq!(net.b.sent.len(), sent, "nothing in response");

    // A higher generation replaces it, and needs no answer either. It holds
    // the address A's packets come from, as a real list does: one without it
    // would say A moved, and B would check its path (`a_new_list_without_the_
    // path_s_address_ends_a_path_taken_from_packets`).
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(6, &["192.0.2.6:9", "10.0.0.1:1"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    assert_eq!(
        listed(&net.b.endpoint, &a),
        [addr("192.0.2.6:9"), addr("10.0.0.1:1")]
    );
    assert_eq!(net.b.sent.len(), sent);
}

/// Scenario: an excluded prefix is never offered nor used. B excludes the
/// prefix A is in: what A proposes there is dropped, and packets from A's
/// address do not become the session's path.
#[test]
fn an_excluded_prefix_never_becomes_a_path() {
    let mut net = Net::new();
    net.b
        .endpoint
        .exclude_prefix("10.0.0.0".parse().unwrap(), 30)
        .unwrap();
    net.a_sends(b"hello").unwrap();
    assert_eq!(net.b_datagrams(), [b"hello".to_vec()]);
    let a = net.a.peer_id();
    let key = (a, ctx());
    assert_eq!(net.b.endpoint.sessions.get(&key).unwrap().last_source, None);

    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(1, &["10.0.0.1:1", "192.0.2.1:9"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    assert_eq!(listed(&net.b.endpoint, &a), [addr("192.0.2.1:9")]);

    // B has no path to A: neither the source nor its hint, which is excluded.
    let sent = net.b.sent.len();
    net.b_replies(b"back").unwrap();
    assert_eq!(net.b.sent.len(), sent);
}

/// A prefix excluded while it is a session's path stops being one.
#[test]
fn excluding_the_current_path_ends_it() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let key = (net.a.peer_id(), ctx());
    assert!(
        net.b
            .endpoint
            .sessions
            .get(&key)
            .unwrap()
            .last_source
            .is_some()
    );
    net.b
        .endpoint
        .exclude_prefix("10.0.0.1".parse().unwrap(), 32)
        .unwrap();
    assert_eq!(net.b.endpoint.sessions.get(&key).unwrap().last_source, None);
}

/// New keys: the peer may have restarted, so each side's list is sent again,
/// and the next list received is taken whatever its generation.
#[test]
fn new_keys_send_the_list_again() {
    let mut net = Net::new();
    net.a.endpoint.set_local_addresses(&[addr("10.0.0.1:1")]);
    net.b.endpoint.set_local_addresses(&[addr("10.0.0.2:2")]);
    net.a_sends(b"hello").unwrap();
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(5, &["192.0.2.1:9"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    let sent = net.b.sent.len();

    // Past REKEY_AFTER, A's send starts a handshake; B answers it and sends
    // its list again under the new keys.
    net.at(130);
    net.a_sends(b"later").unwrap();
    assert!(net.b.sent.len() >= sent + 2, "a response, then B's list");
    // A's own list, of a generation below the 5 accepted before, is taken
    // under the new keys.
    let a = net.a.peer_id();
    let own = net.a.endpoint.candidates().to_vec();
    assert!(!own.is_empty());
    assert!(net.a.endpoint.own.list.generation < 5);
    assert_eq!(net.b.endpoint.peer_candidates(&a, b"session"), own);
}

/// A session that goes dormant forgets the peer's candidates with its keys.
#[test]
fn a_dormant_session_forgets_the_peer_candidates() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(1, &["192.0.2.1:9"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    let a = net.a.peer_id();
    assert_eq!(listed(&net.b.endpoint, &a).len(), 1);
    net.at(200);
    assert!(listed(&net.b.endpoint, &a).is_empty());
}

fn answer(nonce: [u8; 8], seen: &str) -> Vec<u8> {
    let mut out = [0u8; 27];
    let len = crate::paths::encode_answer(&nonce, addr(seen), &mut out).unwrap();
    out[..len].to_vec()
}

/// Scenario: a forged probe or answer moves nothing. B probes A's candidate
/// 192.0.2.1:9, and its probes are lost. Answers from A's address (10.0.0.1:1)
/// with another nonce, or with the right nonce but from an address B did not
/// probe, or that do not open under the keys, validate no path, and B sends
/// nothing in response.
#[test]
fn a_forged_answer_moves_nothing() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    net.drop_to_a = true;
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(1, &["192.0.2.1:9"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    let key = (net.a.peer_id(), ctx());
    let attempt = net.b.endpoint.sessions.get(&key).unwrap().paths.attempt;
    let nonce = attempt.as_ref().expect("an attempt").nonces[0];
    let sent = net.b.sent.len();

    let mut forged = vec![
        crafted(&mut net, inner::ANSWER, &answer([0xEE; 8], "10.0.0.2:2")),
        crafted(&mut net, inner::ANSWER, &answer(nonce, "10.0.0.2:2")),
    ];
    let mut unopenable = forged[1].clone();
    let last = unopenable.len() - 1;
    unopenable[last] ^= 1;
    forged.push(unopenable);
    for packet in forged {
        net.settle_with(VecDeque::from([(true, packet)]));
    }
    let session = net.b.endpoint.sessions.get(&key).unwrap();
    assert!(session.paths.direct.is_none());
    assert!(!session.paths.attempt.as_ref().unwrap().stopped);
    assert_eq!(net.b.sent.len(), sent, "nothing in response");
    let info = net.b.endpoint.path_info(&key.0, b"session").unwrap();
    assert_eq!(info.validated_after, None);
}

/// A list lost on the way: B's list never reaches A, so A never probes. When
/// B's attempt is over without a path and without a probe from A, B sends its
/// list once more, and A has it.
#[test]
fn a_list_lost_on_the_way_is_sent_again_after_a_silent_attempt() {
    let mut net = Net::new();
    net.b.endpoint.set_local_addresses(&[addr("10.0.0.2:2")]);
    net.a_sends(b"hello").unwrap();
    let b = net.b.peer_id();
    net.drop_to_a = true;
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(1, &["192.0.2.1:9"]),
    );
    net.settle_with(VecDeque::from([(true, packet)]));
    assert!(
        net.a.endpoint.peer_candidates(&b, b"session").is_empty(),
        "lost"
    );

    // B's attempt: rounds until 2 s, answers until 3 s; nothing from A.
    net.drop_to_a = false;
    for ms in [250, 500, 1000, 2000, 3000] {
        net.now = ms;
        net.settle();
    }
    assert_eq!(
        net.a.endpoint.peer_candidates(&b, b"session"),
        net.b.endpoint.candidates(),
        "sent again, and received"
    );
}

/// When B's attempts in its session with A started, B receiving from A a new
/// list at each instant of `lists` (in ms), and the clock run to `until`.
fn attempts_on_lists(lists: &[u64], until: u64) -> Vec<u64> {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    // A's probes and answers never arrive: no path ends B's attempts early.
    net.drop_to_a = true;
    let key = (net.a.peer_id(), ctx());
    let mut starts = Vec::new();
    let mut generation = 0u16;
    let mut ms = 0;
    while ms <= until {
        net.now = ms;
        if lists.contains(&ms) {
            generation += 1;
            let address = format!("192.0.2.{}:9", generation % 200 + 1);
            let packet = crafted(
                &mut net,
                inner::CANDIDATES,
                &candidates(generation, &[address.as_str()]),
            );
            net.settle_with(VecDeque::from([(true, packet)]));
        } else {
            net.settle();
        }
        let started = net
            .b
            .endpoint
            .sessions
            .get(&key)
            .unwrap()
            .paths
            .last_attempt;
        if let Some(at) = started.map(Instant::as_millis)
            && starts.last() != Some(&at)
        {
            starts.push(at);
        }
        ms += 100;
    }
    starts
}

/// Scenario: a flood of lists becomes at most 3 attempts, then one every
/// 10 s. A sends B a new list every 100 ms for 30 seconds: B starts 3
/// attempts at once, then one each time its budget has one again.
#[test]
fn a_flood_of_lists_becomes_a_few_attempts() {
    let lists: Vec<u64> = (0..=300).map(|n| n * 100).collect();
    assert_eq!(
        attempts_on_lists(&lists, 30_000),
        [0, 100, 200, 10_000, 20_000, 30_000]
    );
}

/// Scenario: a peer that moves is followed at once. A list, then 5 seconds
/// later another from where the peer moved: B starts each attempt the moment
/// the list arrives. And an attempt owed while the budget is spent starts
/// when it has one again, not later.
#[test]
fn a_peer_that_moves_is_followed_at_once() {
    assert_eq!(attempts_on_lists(&[0, 5_000], 6_000), [0, 5_000]);
    assert_eq!(
        attempts_on_lists(&[0, 100, 200, 300], 12_000),
        [0, 100, 200, 10_000]
    );
}

/// B's probes in its session with A, by probing window: when each window
/// began and the probes B sent in it, `step` acting on the link every 100 ms
/// up to `until`. A's probes and answers never arrive.
fn probes_by_window(until: u64, mut step: impl FnMut(&mut Net, u64)) -> Vec<(u64, u32)> {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    net.drop_to_a = true;
    let key = (net.a.peer_id(), ctx());
    let probes = |net: &Net| net.b.endpoint.sessions.get(&key).unwrap().paths.probes_sent;
    let mut windows: Vec<(u64, u32)> = Vec::new();
    let mut ms = 0;
    while ms <= until {
        net.now = ms;
        let before = probes(&net);
        step(&mut net, ms);
        net.settle();
        let paths = &net.b.endpoint.sessions.get(&key).unwrap().paths;
        if let Some(window) = paths.window.get() {
            let started = window.started.as_millis();
            if windows.last().map(|w| w.0) != Some(started) {
                windows.push((started, 0));
            }
        }
        if let Some(last) = windows.last_mut() {
            last.1 += probes(&net) - before;
        }
        ms += 100;
    }
    windows
}

/// A sends B a list of `addresses` of `generation`.
fn list_to_b(net: &mut Net, generation: u16, addresses: &[std::string::String]) {
    let addresses: Vec<&str> = addresses.iter().map(std::string::String::as_str).collect();
    let packet = crafted(net, inner::CANDIDATES, &candidates(generation, &addresses));
    net.settle_with(VecDeque::from([(true, packet)]));
}

/// `count` addresses from `first` on.
fn addresses(first: u32, count: u32) -> Vec<std::string::String> {
    (first..first + count)
        .map(|n| format!("198.51.{}.{}:9", n / 200, n % 200 + 1))
        .collect()
}

/// Scenario: a list of seven, then the same with an eighth, costs 40 probes,
/// not 47: the seven are counted once in the window, and only the eighth
/// gets rounds of its own.
#[test]
fn seven_and_then_one_make_40_probes() {
    let windows = probes_by_window(4_000, |net, ms| match ms {
        0 => list_to_b(net, 1, &addresses(0, 7)),
        300 => list_to_b(net, 2, &addresses(0, 8)),
        _ => {}
    });
    assert_eq!(windows, [(0, 40)]);
}

/// Scenario: lists beyond the bound make no more than 40 probes a window. A
/// sends B a list of 8 new addresses every 100 ms for a minute: each window
/// counts at most 8 addresses, and a window opens at most every 30 s.
#[test]
fn lists_beyond_the_bound_make_no_more_than_40_probes_a_window() {
    let windows = probes_by_window(60_000, |net, ms| {
        let n = u32::try_from(ms / 100).unwrap();
        list_to_b(net, u16::try_from(n + 1).unwrap(), &addresses(n * 8, 8));
    });
    assert!(windows.len() >= 2, "{windows:?}");
    assert!(windows.iter().all(|w| w.1 <= 40), "{windows:?}");
    assert!(
        windows
            .windows(2)
            .all(|pair| pair[1].0 - pair[0].0 >= 30_000)
    );
}

/// Scenario: an unreachable peer with a fixed list costs no more probes. The
/// same list again after `ATTEMPT_EVERY`, then a part of it, and B's own use
/// of the session, open no window.
#[test]
fn the_same_list_again_makes_no_probe() {
    let windows = probes_by_window(40_000, |net, ms| match ms {
        0 => list_to_b(net, 1, &addresses(0, 8)),
        31_000 => list_to_b(net, 2, &addresses(0, 8)),
        32_000 => list_to_b(net, 3, &addresses(0, 4)),
        33_000 => net.b_replies(b"in use").unwrap(),
        _ => {}
    });
    // B's use sends one probe, and only one: the check of the stale path it
    // last heard A on, not an attempt.
    assert_eq!(windows, [(0, 40 + 1)]);
}

/// Scenario: a list with a new address after `ATTEMPT_EVERY` opens a window,
/// where the current candidates start again with 5 rounds.
#[test]
fn a_new_address_after_attempt_every_opens_a_window() {
    let windows = probes_by_window(40_000, |net, ms| match ms {
        0 => list_to_b(net, 1, &addresses(0, 8)),
        31_000 => list_to_b(net, 2, &addresses(1, 8)),
        _ => {}
    });
    assert_eq!(windows, [(0, 40), (31_000, 40)]);
}

/// Scenario: a change of this endpoint's network opens a window: B's next use
/// of the session probes the same list again from where B is now.
#[test]
fn a_change_of_the_local_network_opens_a_window() {
    let windows = probes_by_window(40_000, |net, ms| match ms {
        0 => list_to_b(net, 1, &addresses(0, 8)),
        31_000 => {
            let now = net.t();
            net.b.endpoint.network_changed(now);
            net.b_replies(b"from elsewhere").unwrap();
        }
        _ => {}
    });
    assert_eq!(windows, [(0, 40), (31_000, 40)]);
}

/// Scenario: a hostile peer alternating two lists of 8 addresses every
/// 100 ms for 90 s costs no more than 40 probes a window, and windows at
/// least 30 s apart.
#[test]
fn a_peer_alternating_two_lists_stays_within_40_probes_a_window() {
    let windows = probes_by_window(90_000, |net, ms| {
        let n = ms / 100;
        let first = if n % 2 == 0 { 0 } else { 8 };
        list_to_b(net, u16::try_from(n + 1).unwrap(), &addresses(first, 8));
    });
    assert!(windows.len() >= 2, "{windows:?}");
    assert!(windows.iter().all(|w| w.1 <= 40), "{windows:?}");
    assert!(
        windows
            .windows(2)
            .all(|pair| pair[1].0 - pair[0].0 >= 30_000)
    );
}

/// What the core costs per datagram, sealing at one end and opening at the
/// other, with no socket: a measurement, run on demand in release with
/// `cargo test -p convesso-core --release --lib -- --ignored per_datagram --nocapture`.
#[test]
#[ignore = "a measurement, run on demand in release"]
fn per_datagram_cost_of_the_core() {
    let mut net = Net::new();
    net.a_sends(b"open").unwrap();
    let address = net.b.address();
    let data = [7u8; 1300];
    let mut out = [0u8; 2048];
    let n = 200_000u32;
    let mut packets = Vec::with_capacity(1);
    let started = std::time::Instant::now();
    let mut sealing = std::time::Duration::ZERO;
    for _ in 0..n {
        let t = std::time::Instant::now();
        let output = net
            .a
            .endpoint
            .send(
                Target::Address(&address),
                b"session",
                &data,
                PATH,
                net.t(),
                &mut net.a.policy,
                &mut net.a.entropy,
                &mut out,
            )
            .unwrap();
        sealing += t.elapsed();
        let Output::Transmit { len, .. } = output else {
            panic!("a packet")
        };
        packets.clear();
        packets.push(out[..len].to_vec());
        let source = net.a.source;
        let mut reply = [0u8; 2048];
        let handled = net.b.endpoint.handle_packet(
            &mut packets[0],
            Source::Direct(&source),
            net.t(),
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut reply,
        );
        assert!(matches!(handled, Output::Event(Event::Datagram { .. })));
    }
    let total = started.elapsed();
    std::println!(
        "per datagram: {:.2} us in all, {:.2} us sealing ({:.0} Mbit/s for the core alone)",
        total.as_secs_f64() * 1e6 / f64::from(n),
        sealing.as_secs_f64() * 1e6 / f64::from(n),
        f64::from(n) * 1300.0 * 8.0 / total.as_secs_f64() / 1e6
    );
}

/// The AEAD alone, as the transport packet uses it: a measurement.
#[test]
#[ignore = "a measurement, run on demand in release"]
fn per_datagram_cost_of_the_aead() {
    let key = [9u8; 32];
    let data = [7u8; 1300];
    let mut out = [0u8; 2048];
    let n = 200_000u64;
    let started = std::time::Instant::now();
    for counter in 0..n {
        let len = transport::seal(&key, 1, counter, inner::DATAGRAM, &data, &mut out).unwrap();
        core::hint::black_box(len);
    }
    let elapsed = started.elapsed();
    std::println!(
        "seal alone: {:.2} us per 1,300-byte datagram",
        elapsed.as_secs_f64() * 1e6 / n as f64
    );
}

// --- contexts served at runtime -------------------------------------------------------

/// Scenario: a context served while running admits from then on.
#[test]
fn a_context_served_while_running_admits_from_then_on() {
    let mut net = Net::new();
    net.connected();
    let sent = net.b.sent.len();

    // Not served yet: silence, and admission is not asked.
    net.connect_in(true, b"late");
    assert_eq!(net.b.sent.len(), sent);
    assert_eq!(net.b.policy.asked, 1);
    assert_eq!(net.b.endpoint.responder.pending_count(), 0);

    net.b.endpoint.serve(b"late", Access::Policy).unwrap();
    net.at(1);
    net.connect_in(true, b"late");
    let late = Ev::Connected(b"late".to_vec());
    assert!(net.a.events.contains(&late));
    assert!(net.b.events.contains(&late));
    let now = net.t();
    for context in [&b"session"[..], b"late"] {
        assert!(net.b.endpoint.is_live(&net.a.peer_id(), context, now));
    }
}

/// Scenario: one context more than the profile allows is refused.
#[test]
fn one_context_more_than_the_profile_allows_is_refused() {
    let mut endpoint: Endpoint<Mcu> = Endpoint::new(identity(0), &[b"a", b"b", b"c"]).unwrap();
    endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();

    let refused = endpoint.serve(b"d", Access::Policy);
    assert_eq!(
        refused,
        Err(ResponderError::TooManyContexts { capacity: 4 })
    );
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("the contexts table is full")
    );
    assert_eq!(endpoint.contexts_served(), 4);
    for context in [&b"a"[..], b"b", b"c", crate::relay::CONTEXT] {
        assert!(endpoint.serves(context));
    }
    assert!(!endpoint.serves(b"d"));

    // Pinning a relay takes a slot too.
    let mut full: Endpoint<Mcu> = Endpoint::new(identity(0), &[b"a", b"b", b"c", b"d"]).unwrap();
    assert_eq!(
        full.pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0)
        ),
        Err(ResponderError::TooManyContexts { capacity: 4 })
    );
    assert!(full.relay().is_none());
}

/// Scenario: the relay context and a duplicate are refused.
#[test]
fn the_relay_context_and_a_duplicate_are_refused() {
    let mut endpoint: Endpoint<Mcu> = Endpoint::new(identity(0), &[b"session"]).unwrap();
    assert_eq!(
        endpoint.serve(crate::relay::CONTEXT, Access::Policy),
        Err(ResponderError::RelayContext)
    );
    assert_eq!(
        endpoint.set_context_settings(
            crate::relay::CONTEXT,
            Settings {
                passive_keepalive: true,
            }
        ),
        Err(ResponderError::RelayContext)
    );
    assert_eq!(
        endpoint.serve(
            b"session",
            Access::Bound {
                peer: identity(1).peer_id(),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated
            }
        ),
        Err(ResponderError::AlreadyServed)
    );
    assert_eq!(endpoint.contexts_served(), 1);
    assert!(!endpoint.serves(crate::relay::CONTEXT));
    assert_eq!(
        endpoint
            .responder
            .access(&Context::new(b"session").unwrap()),
        Some(Access::Policy)
    );
    assert!(matches!(
        Endpoint::<Mcu>::new(identity(0), &[crate::relay::CONTEXT]),
        Err(ResponderError::RelayContext)
    ));
}

/// Scenario: an endpoint serving no context answers no one, and still dials
/// in any context.
#[test]
fn an_endpoint_serving_no_context_answers_no_one() {
    let mut net = Net::new();
    net.b.endpoint = Endpoint::new(identity(0), &[]).unwrap();
    let a_source = net.a.source;
    let a = net.a.peer_id();
    net.b
        .endpoint
        .set_hints(a, &[&a_source], Instant::from_millis(0))
        .unwrap();

    net.connect_in(true, b"session");
    assert!(net.b.sent.is_empty());
    assert!(net.b.events.is_empty());
    assert_eq!(net.b.policy.asked, 0);
    assert_eq!(net.b.endpoint.responder.pending_count(), 0);

    net.at(1);
    net.connect_in(false, b"other");
    assert!(net.b.events.contains(&Ev::Connected(b"other".to_vec())));
    assert!(net.b.endpoint.is_live(&a, b"other", net.t()));
}

/// Fifty contexts on the server profile, each answered.
#[cfg(feature = "alloc")]
#[test]
fn fifty_contexts_on_the_server_profile() {
    use crate::storage::Server;

    let mut server: Endpoint<Server> = Endpoint::new(identity(0), &[]).unwrap();
    let names: Vec<Vec<u8>> = (0..50)
        .map(|i| std::format!("app/{i}/1").into_bytes())
        .collect();
    for name in &names {
        server.serve(name, Access::Policy).unwrap();
    }
    assert_eq!(server.contexts_served(), 50);

    let mut client: Endpoint<Mcu> = Endpoint::new(identity(1), &[]).unwrap();
    let server_source = [10, 0, 0, 2, 0, 2];
    let client_source = [10, 0, 0, 1, 0, 1];
    let now = Instant::from_millis(0);
    client
        .set_hints(identity(0).peer_id(), &[&server_source], now)
        .unwrap();
    let mut policy = Policy {
        pq: BoundPq::EphemeralUnauthenticated,
        decision: Decision::Accept {
            psk: None,
            pq: crate::pq::BoundPq::EphemeralUnauthenticated,
        },
        asked: 0,
        refuse: Vec::new(),
    };
    let mut entropy = TestEntropy(5000);
    for name in [&names[0], &names[49]] {
        let mut out = [0u8; 2048];
        let Ok(Output::Transmit { len, .. }) = client.connect(
            identity(0).address(),
            name,
            now,
            &mut policy,
            &mut entropy,
            &mut out,
        ) else {
            panic!("a first contact")
        };
        let mut packet = out[..len].to_vec();
        let mut answer = [0u8; 2048];
        let output = server.handle_packet(
            &mut packet,
            Source::Direct(&client_source),
            now,
            &mut policy,
            &mut entropy,
            &mut answer,
        );
        assert!(
            matches!(
                output,
                Output::Transmit {
                    len: crate::handshake::RESPONSE_LEN,
                    ..
                }
            ),
            "answered in {}",
            std::string::String::from_utf8_lossy(name)
        );
    }
    assert_eq!(policy.asked, 2);
}

crate::profile! {
    /// The microcontroller profile with two contexts and eight sessions.
    Device: Mcu { contexts: 2, sessions: 8 }
}

/// Scenario: a profile derived from the reference changes only what it names:
/// the endpoint built on it serves 2 contexts.
#[test]
fn an_endpoint_on_a_derived_profile_serves_its_contexts() {
    let mut endpoint: Endpoint<Device> = Endpoint::new(identity(0), &[b"a"]).unwrap();
    endpoint.serve(b"b", Access::Policy).unwrap();
    assert_eq!(
        endpoint.serve(b"c", Access::Policy),
        Err(ResponderError::TooManyContexts { capacity: 2 })
    );
    assert_eq!(endpoint.sessions.capacity(), Some(8));
    assert_eq!(endpoint.dials.capacity(), Some(2));
}

// --- access changes and closing contexts ----------------------------------------------

/// Endpoints on one link, each reaching every other directly: node `i` has
/// identity `i` and its own source.
struct Mesh {
    nodes: Vec<Node>,
    now: u64,
}

impl Mesh {
    fn new(count: usize) -> Self {
        let source = |i: usize| {
            let b = u8::try_from(i + 1).unwrap();
            [10, 0, 0, b, 0, b]
        };
        let mut nodes: Vec<Node> = (0..count)
            .map(|i| Node::new(i, source(i), 1000 * (i as u64 + 1)))
            .collect();
        for i in 0..count {
            for j in 0..count {
                if i != j {
                    let (peer, from) = (nodes[j].peer_id(), nodes[j].source);
                    nodes[i]
                        .endpoint
                        .set_hints(peer, &[&from], Instant::from_millis(0))
                        .unwrap();
                }
            }
        }
        Self { nodes, now: 0 }
    }

    fn t(&self) -> Instant {
        Instant::from_millis(self.now)
    }

    fn node_at(&self, to: &SourceKey) -> usize {
        let bytes = to.as_direct().unwrap();
        self.nodes
            .iter()
            .position(|n| n.source[..] == *bytes)
            .unwrap()
    }

    /// Delivers and polls until nothing moves at the current instant. Each
    /// queued packet is (from, to, bytes).
    fn settle_with(&mut self, mut queue: VecDeque<(usize, usize, Vec<u8>)>) {
        let now = self.t();
        for _ in 0..1000 {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                loop {
                    let mut out = [0u8; 2048];
                    let node = &mut self.nodes[i];
                    match poll_kem(
                        &mut node.endpoint,
                        now,
                        &mut node.policy,
                        &mut node.entropy,
                        &mut out,
                    ) {
                        Poll::Transmit {
                            to: To::Direct(to),
                            len,
                        } => {
                            node.sent.push(out[..len].to_vec());
                            let packet = out[..len].to_vec();
                            let to = self.node_at(&to);
                            queue.push_back((i, to, packet));
                        }
                        Poll::Event(event) => node.events.push(own(event)),
                        Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => break,
                        other => panic!("unexpected {other:?}"),
                    }
                    moved = true;
                }
            }
            while let Some((from, to, packet)) = queue.pop_front() {
                moved = true;
                let mut buffer = packet;
                let mut out = [0u8; 2048];
                let source = self.nodes[from].source;
                let node = &mut self.nodes[to];
                match node.endpoint.handle_packet(
                    &mut buffer,
                    Source::Direct(&source),
                    now,
                    &mut node.policy,
                    &mut node.entropy,
                    &mut out,
                ) {
                    Output::Transmit { to: target, len } => {
                        node.sent.push(out[..len].to_vec());
                        let target = match target {
                            To::Source => from,
                            To::Direct(key) => self.node_at(&key),
                            other => panic!("unexpected {other:?}"),
                        };
                        queue.push_back((to, target, out[..len].to_vec()));
                    }
                    Output::Event(event) => node.events.push(own(event)),
                    Output::Nothing => {}
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the mesh never settled");
    }

    fn settle(&mut self) {
        self.settle_with(VecDeque::new());
    }

    /// Node `from` connects to node `to` in `context`, then the mesh settles.
    fn connect(&mut self, from: usize, to: usize, context: &[u8]) {
        let now = self.t();
        let address = self.nodes[to].address();
        let node = &mut self.nodes[from];
        let mut out = [0u8; 2048];
        let output = node
            .endpoint
            .connect(
                &address,
                context,
                now,
                &mut node.policy,
                &mut node.entropy,
                &mut out,
            )
            .unwrap();
        let mut queue = VecDeque::new();
        if let Output::Transmit { to: target, len } = output {
            node.sent.push(out[..len].to_vec());
            let target = match target {
                To::Direct(key) => self.node_at(&key),
                other => panic!("unexpected {other:?}"),
            };
            queue.push_back((from, target, out[..len].to_vec()));
        }
        self.settle_with(queue);
    }

    fn live(&self, at: usize, with: usize, context: &[u8]) -> bool {
        let peer = self.nodes[with].peer_id();
        self.nodes[at].endpoint.is_live(&peer, context, self.t())
    }

    fn closed(&self, at: usize, context: &[u8]) -> Vec<(u16, bool)> {
        self.nodes[at]
            .events
            .iter()
            .filter_map(|e| match e {
                Ev::Closed(c, code, by_peer) if c == context => Some((*code, *by_peer)),
                _ => None,
            })
            .collect()
    }
}

/// Scenario: a context no longer served meets silence.
#[test]
fn a_context_no_longer_served_meets_silence() {
    let mut net = Net::new();
    net.connected();
    net.b
        .endpoint
        .set_access(b"session", None, 0x0200, &mut net.b.policy)
        .unwrap();
    net.settle();
    // The session B accepted is closed, with an authenticated close.
    assert!(
        net.a
            .events
            .contains(&Ev::Closed(b"session".to_vec(), 0x0200, true))
    );
    assert!(!net.b.endpoint.serves(b"session"));

    let (sent, asked) = (net.b.sent.len(), net.b.policy.asked);
    net.at(1);
    net.connect_in(true, b"session");
    assert_eq!(net.b.sent.len(), sent);
    assert_eq!(net.b.policy.asked, asked);
    assert_eq!(net.b.endpoint.responder.pending_count(), 0);
    assert!(
        !net.b
            .endpoint
            .is_live(&net.a.peer_id(), b"session", net.t())
    );
}

/// Scenario: narrowing access closes only the sessions no longer admitted.
#[test]
fn narrowing_access_closes_only_the_sessions_no_longer_admitted() {
    // B is node 0; A, C and D are nodes 1, 2 and 3.
    let mut mesh = Mesh::new(4);
    mesh.connect(1, 0, b"session");
    mesh.connect(2, 0, b"session");
    mesh.connect(0, 3, b"session");
    for peer in [1, 2, 3] {
        assert!(mesh.live(0, peer, b"session"));
    }

    // The policy now admits A only: C and D would be refused.
    let (c, d) = (mesh.nodes[2].peer_id(), mesh.nodes[3].peer_id());
    let b = &mut mesh.nodes[0];
    b.policy.refuse = vec![c, d];
    b.endpoint
        .set_access(b"session", Some(Access::Policy), 0x0200, &mut b.policy)
        .unwrap();
    mesh.settle();

    assert_eq!(mesh.closed(2, b"session"), vec![(REFUSED, true)]);
    assert!(!mesh.live(0, 2, b"session"));
    // A was accepted and is admitted; D was dialled by B.
    assert!(mesh.live(0, 1, b"session"));
    assert!(mesh.live(0, 3, b"session"));
    assert!(mesh.closed(1, b"session").is_empty());
    assert!(mesh.closed(3, b"session").is_empty());
}

/// Scenario: closing a context leaves the others untouched.
#[test]
fn closing_a_context_leaves_the_others_untouched() {
    // B is node 0; A and C are nodes 1 and 2.
    let mut mesh = Mesh::new(3);
    mesh.connect(1, 0, b"session");
    mesh.connect(0, 2, b"session");
    mesh.connect(1, 0, b"other");

    mesh.nodes[0]
        .endpoint
        .close_context(b"session", 0x0201)
        .unwrap();
    mesh.settle();

    assert_eq!(mesh.closed(1, b"session"), vec![(0x0201, true)]);
    assert_eq!(mesh.closed(2, b"session"), vec![(0x0201, true)]);
    assert_eq!(mesh.closed(0, b"session"), Vec::new());
    assert!(!mesh.live(0, 1, b"session"));
    assert!(!mesh.live(0, 2, b"session"));
    assert!(mesh.live(0, 1, b"other"));
    assert!(mesh.live(1, 0, b"other"));
    assert!(!mesh.nodes[0].endpoint.serves(b"session"));
    assert!(mesh.nodes[0].endpoint.serves(b"other"));
    assert_eq!(
        mesh.nodes[0]
            .endpoint
            .close_context(crate::relay::CONTEXT, 1),
        Err(ResponderError::RelayContext)
    );
}

/// A session reopened by the peer after dormancy is judged by a change of
/// access; one reopened by this side is not.
#[test]
fn only_a_session_the_peer_reopened_is_judged() {
    let somebody = identity(3).peer_id();
    for b_reopens in [true, false] {
        let mut net = Net::new();
        net.connected();
        // Dormant: past every key's life.
        net.at(200);
        assert!(
            !net.b
                .endpoint
                .is_live(&net.a.peer_id(), b"session", net.t())
        );
        net.connect_in(!b_reopens, b"session");
        assert!(
            net.b
                .endpoint
                .is_live(&net.a.peer_id(), b"session", net.t())
        );

        net.b
            .endpoint
            .set_access(
                b"session",
                Some(Access::Bound {
                    peer: somebody,
                    pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                }),
                0x0202,
                &mut net.b.policy,
            )
            .unwrap();
        net.settle();
        let closed = net
            .a
            .events
            .contains(&Ev::Closed(b"session".to_vec(), 0x0202, true));
        assert_eq!(closed, !b_reopens, "b_reopens: {b_reopens}");
        assert_eq!(
            net.b
                .endpoint
                .is_live(&net.a.peer_id(), b"session", net.t()),
            b_reopens
        );
    }
}

/// A change of access discards the pending handshakes it would not admit.
#[test]
fn a_change_of_access_discards_pending_handshakes_it_would_not_admit() {
    let mut net = Net::new();
    // B answers, but its acceptance never reaches A: B holds it pending.
    net.drop_to_a = true;
    net.connect_in(true, b"session");
    assert_eq!(net.b.endpoint.responder.pending_count(), 1);
    net.b
        .endpoint
        .set_access(b"session", Some(Access::Policy), 0x0200, &mut net.b.policy)
        .unwrap();
    assert_eq!(net.b.endpoint.responder.pending_count(), 1);
    net.b.policy.refuse = vec![net.a.peer_id()];
    net.b
        .endpoint
        .set_access(b"session", Some(Access::Policy), 0x0200, &mut net.b.policy)
        .unwrap();
    assert_eq!(net.b.endpoint.responder.pending_count(), 0);
}

// --- address hints ----------------------------------------------------------------------

/// The hints `endpoint` holds for `peer`, in order, as their first bytes.
fn hints_of<C: Config>(endpoint: &mut Endpoint<C>, peer: &PeerId) -> Vec<u8> {
    endpoint
        .use_hints(peer, Instant::from_millis(0))
        .iter()
        .map(|hint| hint.as_direct().unwrap()[0])
        .collect()
}

/// Scenario: more than 8 hints are refused, or more than the table holds,
/// or one that is not a usable direct source; the peer keeps its hints.
#[test]
fn more_than_8_hints_are_refused() {
    use crate::storage::Server;

    let peer = identity(1).peer_id();
    let mut server: Endpoint<Server> = Endpoint::new(identity(0), &[]).unwrap();
    server
        .set_hints(peer, &[[1u8]], Instant::from_millis(0))
        .unwrap();
    let nine: Vec<[u8; 1]> = (1..=9).map(|i| [i]).collect();
    assert_eq!(
        server.set_hints(peer, &nine, Instant::from_millis(1)),
        Err(HintError::TooMany { hints: 9, max: 8 })
    );
    assert_eq!(
        server.set_hints(peer, &nine[..8], Instant::from_millis(1)),
        Ok(())
    );
    assert_eq!(hints_of(&mut server, &peer), (1..=8).collect::<Vec<u8>>());

    // The microcontroller's table holds 4 hints, all peers together.
    let mut mcu: Endpoint<Mcu> = Endpoint::new(identity(0), &[]).unwrap();
    mcu.set_hints(peer, &[[7u8]], Instant::from_millis(0))
        .unwrap();
    assert_eq!(
        mcu.set_hints(peer, &nine[..5], Instant::from_millis(1)),
        Err(HintError::TooMany { hints: 5, max: 4 })
    );
    let too_long: [&[u8]; 2] = [&[1], &[0; 33]];
    assert_eq!(
        mcu.set_hints(peer, &too_long, Instant::from_millis(1)),
        Err(HintError::TooLong(HintTooLong { len: 33 }))
    );
    assert_eq!(hints_of(&mut mcu, &peer), vec![7], "as they were");
}

/// Hints given replace the peer's; none forgets them.
#[test]
fn hints_replace_and_are_forgotten() {
    let peer = identity(1).peer_id();
    let mut endpoint: Endpoint<Mcu> = Endpoint::new(identity(0), &[]).unwrap();
    endpoint
        .set_hints(peer, &[[1u8], [2]], Instant::from_millis(0))
        .unwrap();
    endpoint
        .set_hints(peer, &[[3u8]], Instant::from_millis(1))
        .unwrap();
    assert_eq!(hints_of(&mut endpoint, &peer), vec![3]);
    endpoint
        .set_hints::<[u8; 1]>(peer, &[], Instant::from_millis(2))
        .unwrap();
    assert!(hints_of(&mut endpoint, &peer).is_empty());
    assert!(!endpoint.has_path(&peer, Instant::from_millis(2)));
}

/// Hints that do not fit forget every hint of the peer whose hints were used
/// least recently, and no other.
#[test]
fn hints_that_do_not_fit_forget_the_least_recently_used_peer() {
    let (one, two, three) = (
        identity(1).peer_id(),
        identity(2).peer_id(),
        identity(3).peer_id(),
    );
    let t = Instant::from_millis;
    let mut endpoint: Endpoint<Mcu> = Endpoint::new(identity(0), &[]).unwrap();
    endpoint.set_hints(one, &[[1u8], [2]], t(1)).unwrap();
    endpoint.set_hints(two, &[[3u8], [4]], t(2)).unwrap();
    // One is used again: two is now the least recent.
    let _ = endpoint.use_hints(&one, t(3));
    endpoint.set_hints(three, &[[5u8]], t(4)).unwrap();
    assert!(
        hints_of(&mut endpoint, &two).is_empty(),
        "both of its hints go"
    );
    assert_eq!(hints_of(&mut endpoint, &one), vec![1, 2]);
    assert_eq!(hints_of(&mut endpoint, &three), vec![5]);
}

// --- a dial fanned out to every hint -----------------------------------------------------

/// An endpoint dialling with the test's policy and entropy.
struct Dialler {
    endpoint: Endpoint<Mcu>,
    policy: Policy,
    entropy: TestEntropy,
}

impl Dialler {
    fn new(key: usize) -> Self {
        Self {
            endpoint: Endpoint::new(identity(key), &[b"session"]).unwrap(),
            policy: Policy {
                pq: BoundPq::EphemeralUnauthenticated,
                decision: Decision::Accept {
                    psk: None,
                    pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                },
                asked: 0,
                refuse: Vec::new(),
            },
            entropy: TestEntropy(9000 + key as u64),
        }
    }

    /// Dials `to` at `now`; returns where the first packet goes, and it.
    fn connect(&mut self, to: usize, now: u64) -> (To, Vec<u8>) {
        let mut out = [0u8; 2048];
        let output = self
            .endpoint
            .connect(
                identity(to).address(),
                b"session",
                Instant::from_millis(now),
                &mut self.policy,
                &mut self.entropy,
                &mut out,
            )
            .unwrap();
        let Output::Transmit { to, len } = output else {
            panic!("a first contact")
        };
        (to, out[..len].to_vec())
    }

    /// Every packet the endpoint sends at `now`, with where it goes.
    fn drain(&mut self, now: u64) -> Vec<(To, Vec<u8>)> {
        let mut sent = Vec::new();
        loop {
            let mut out = [0u8; 2048];
            match poll_kem(
                &mut self.endpoint,
                Instant::from_millis(now),
                &mut self.policy,
                &mut self.entropy,
                &mut out,
            ) {
                Poll::Transmit { to, len } => sent.push((to, out[..len].to_vec())),
                Poll::Event(_) => {}
                _ => return sent,
            }
        }
    }
}

fn direct(source: &[u8]) -> To {
    To::Direct(Source::Direct(source).key().unwrap())
}

/// Scenario: every hint is tried at once: the first contact goes to three
/// hints, the third of which is the peer, which answers; the session's
/// packets then go there.
#[test]
fn every_hint_is_tried_at_once() {
    let mut a = Dialler::new(1);
    let b_peer = identity(0).peer_id();
    let (h1, h2, h3) = (
        [10, 0, 0, 7, 0, 1],
        [10, 0, 0, 8, 0, 1],
        [10, 0, 0, 2, 0, 2],
    );
    a.endpoint
        .set_hints(b_peer, &[h1, h2, h3], Instant::from_millis(0))
        .unwrap();
    let (first_to, first) = a.connect(0, 0);
    assert_eq!(first_to, direct(&h1));
    let rest = a.drain(0);
    assert_eq!(
        rest.iter().map(|(to, _)| *to).collect::<Vec<_>>(),
        vec![direct(&h2), direct(&h3)]
    );
    assert!(
        rest.iter().all(|(_, bytes)| *bytes == first),
        "one first contact"
    );

    // The peer, at the third, answers; the session's packets go there.
    let mut b = Dialler::new(0);
    let mut packet = first.clone();
    let mut out = [0u8; 2048];
    let Output::Transmit { len, .. } = b.endpoint.handle_packet(
        &mut packet,
        Source::Direct(&[10, 0, 0, 1, 0, 1]),
        Instant::from_millis(10),
        &mut b.policy,
        &mut b.entropy,
        &mut out,
    ) else {
        panic!("a response")
    };
    let mut response = out[..len].to_vec();
    let _ = a.endpoint.handle_packet(
        &mut response,
        Source::Direct(&h3),
        Instant::from_millis(20),
        &mut a.policy,
        &mut a.entropy,
        &mut out,
    );
    let confirm = a.drain(20);
    assert!(!confirm.is_empty());
    assert!(
        confirm.iter().all(|(to, _)| *to == direct(&h3)),
        "{confirm:?}"
    );
}

/// Scenario: a hint that does not answer falls back to the relay: the first
/// attempt goes to every hint, and through the relay 250 ms later; the second,
/// one second in, to every hint and through the relay together.
#[test]
fn a_dial_falls_back_from_every_hint_to_the_relay() {
    let mut a = Dialler::new(1);
    a.endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();
    let b_peer = identity(0).peer_id();
    let (h1, h2) = ([10, 0, 0, 7, 0, 1], [10, 0, 0, 8, 0, 1]);
    a.endpoint
        .set_hints(b_peer, &[h1, h2], Instant::from_millis(0))
        .unwrap();
    let (first_to, _) = a.connect(0, 0);
    assert_eq!(first_to, direct(&h1));
    let to = |sent: Vec<(To, Vec<u8>)>| sent.into_iter().map(|(to, _)| to).collect::<Vec<_>>();
    assert_eq!(to(a.drain(0)), vec![direct(&h2)]);
    assert_eq!(to(a.drain(249)), Vec::new(), "the relay waits");
    let relayed = to(a.drain(250));
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    assert!(matches!(relayed[0], To::Relay(_)), "{relayed:?}");
    // The second attempt goes to every hint again. Its copy for the relay
    // waits here behind the relay session, which opens with the first copy
    // and has no relay to answer it; the simulator, with one, sees it go.
    let second = to(a.drain(1000));
    assert!(
        second.contains(&direct(&h1)) && second.contains(&direct(&h2)),
        "{second:?}"
    );
}

/// A dial whose peer has no hint goes through the relay alone, from its first
/// attempt.
#[test]
fn a_dial_without_hints_goes_through_the_relay_alone() {
    let mut a = Dialler::new(1);
    a.endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();
    let (first_to, _) = a.connect(0, 0);
    assert!(matches!(first_to, To::Relay(_)), "{first_to:?}");
    for at in [0, 250, 1000] {
        assert!(
            a.drain(at).iter().all(|(to, _)| matches!(to, To::Relay(_))),
            "at {at} ms"
        );
    }
}

/// Scenario: new hints bring the next attempt forward: given at 2 s, they get
/// the third attempt then; the fourth stays at 5 s, and the rest at theirs.
/// Scenario: new hints after the last attempt send nothing.
#[test]
fn new_hints_bring_the_next_attempt_forward() {
    let mut a = Dialler::new(1);
    let b_peer = identity(0).peer_id();
    let (h1, h2) = ([10, 0, 0, 7, 0, 1], [10, 0, 0, 8, 0, 1]);
    a.endpoint
        .set_hints(b_peer, &[h1], Instant::from_millis(0))
        .unwrap();
    let _ = a.connect(0, 0);
    let _ = a.drain(0);
    assert_eq!(a.drain(1000).len(), 1, "the second attempt, to h1");
    a.endpoint
        .set_hints(b_peer, &[h2], Instant::from_millis(2000))
        .unwrap();
    let at_two = a.drain(2000);
    assert_eq!(
        at_two.iter().map(|(to, _)| *to).collect::<Vec<_>>(),
        vec![direct(&h2)],
        "the third attempt, now"
    );
    assert_eq!(a.drain(3000).len(), 0, "not again at 3 s");
    assert_eq!(a.drain(5000).len(), 1, "the fourth at 5 s");
    for at in [7000, 9000, 11_000, 13_000] {
        assert_eq!(a.drain(at).len(), 1, "an attempt at {at} ms");
    }
    a.endpoint
        .set_hints(b_peer, &[h1], Instant::from_millis(14_000))
        .unwrap();
    assert_eq!(a.drain(14_000).len(), 0, "no ninth attempt");
}

/// Scenario: a response to an attempt no longer kept is ignored, on a bounded
/// endpoint: after five attempts, a response to the first opens nothing, and
/// one to the second, still kept, opens the session.
#[test]
fn a_response_to_an_attempt_no_longer_kept_is_ignored() {
    let mut net = Net::new();
    net.drop_to_b = true;
    let _ = net.a_sends(b"hello");
    for second in [1, 3, 5, 7] {
        net.at(second);
    }
    let attempts: Vec<Vec<u8>> = net
        .a
        .sent
        .iter()
        .filter(|p| p[0] == 0x02 && crate::handshake::messages::is_first_contact_type(p[1]))
        .cloned()
        .collect();
    assert_eq!(attempts.len(), 5);
    net.drop_to_b = false;
    // A responder that saw none of them yet: B as it would be after a restart.
    net.b = Node::new(0, [10, 0, 0, 2, 0, 2], 999);
    let first = net
        .deliver(true, &attempts[0])
        .expect("a response to the first");
    assert_eq!(net.deliver(false, &first), None);
    assert!(!net.a.events.iter().any(|e| matches!(e, Ev::Connected(_))));
    let second = net
        .deliver(true, &attempts[1])
        .expect("a response to the second");
    let _ = net.deliver(false, &second);
    net.settle();
    assert!(net.a.events.iter().any(|e| matches!(e, Ev::Connected(_))));
}

/// Scenario: without a relay every attempt goes to every hint, until the
/// dial gives up.
#[test]
fn without_a_relay_every_attempt_goes_to_every_hint() {
    let mut a = Dialler::new(1);
    let b_peer = identity(0).peer_id();
    let (h1, h2) = ([10, 0, 0, 7, 0, 1], [10, 0, 0, 8, 0, 1]);
    a.endpoint
        .set_hints(b_peer, &[h1, h2], Instant::from_millis(0))
        .unwrap();
    let (first_to, _) = a.connect(0, 0);
    let mut sent = vec![first_to];
    sent.extend(a.drain(0).into_iter().map(|(to, _)| to));
    for at in [1000, 3000, 5000, 7000, 9000, 11_000, 13_000, 15_000] {
        sent.extend(a.drain(at).into_iter().map(|(to, _)| to));
    }
    let attempts = crate::handshake::ATTEMPT_OFFSETS.len();
    assert_eq!(sent.len(), 2 * attempts, "{sent:?}");
    for pair in sent.chunks(2) {
        assert_eq!(pair, [direct(&h1), direct(&h2)]);
    }
}

/// Two dials started together both fan out to every hint.
#[test]
fn two_dials_started_together_both_fan_out() {
    let mut a = Dialler::new(1);
    let (b, c) = (identity(0).peer_id(), identity(2).peer_id());
    let (b1, b2) = ([10, 0, 0, 7, 0, 1], [10, 0, 0, 8, 0, 1]);
    let (c1, c2) = ([10, 0, 1, 7, 0, 1], [10, 0, 1, 8, 0, 1]);
    a.endpoint
        .set_hints(b, &[b1, b2], Instant::from_millis(0))
        .unwrap();
    a.endpoint
        .set_hints(c, &[c1, c2], Instant::from_millis(0))
        .unwrap();
    let (to_b, _) = a.connect(0, 0);
    let (to_c, _) = a.connect(2, 0);
    assert_eq!((to_b, to_c), (direct(&b1), direct(&c1)));
    let rest: Vec<To> = a.drain(0).into_iter().map(|(to, _)| to).collect();
    assert_eq!(rest, vec![direct(&b2), direct(&c2)]);
}

// --- the relay replaced at runtime --------------------------------------------------------

/// What `poll` gives at `now` until it waits: transmits, link requests and
/// events, by kind.
fn polled(dialler: &mut Dialler, now: u64) -> Vec<&'static str> {
    let mut seen = Vec::new();
    for _ in 0..64 {
        let mut out = [0u8; 2048];
        match poll_kem(
            &mut dialler.endpoint,
            Instant::from_millis(now),
            &mut dialler.policy,
            &mut dialler.entropy,
            &mut out,
        ) {
            Poll::Transmit { .. } => seen.push("transmit"),
            Poll::OpenRelayLink => seen.push("open"),
            Poll::CloseRelayLink => seen.push("close"),
            Poll::Event(Event::RelayUnavailable { .. }) => seen.push("unavailable"),
            Poll::Event(Event::RelayAvailable) => seen.push("available"),
            Poll::Event(_) => seen.push("event"),
            Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => return seen,
        }
    }
    seen
}

/// A first contact from `from` to `to` in the relay context.
fn relay_first_contact(from: usize, to: usize) -> Vec<u8> {
    let mut dialler = Dialler::new(from);
    dialler.endpoint = Endpoint::new(identity(from), &[]).unwrap();
    dialler
        .endpoint
        .set_hints(
            identity(to).peer_id(),
            &[[10, 0, 0, 9, 0, 9]],
            Instant::from_millis(0),
        )
        .unwrap();
    let mut out = [0u8; 2048];
    let Ok(Output::Transmit { len, .. }) = dialler.endpoint.connect(
        identity(to).address(),
        crate::relay::CONTEXT,
        Instant::from_millis(0),
        &mut dialler.policy,
        &mut dialler.entropy,
        &mut out,
    ) else {
        panic!("a first contact")
    };
    out[..len].to_vec()
}

/// Whether `dialler` answers `first`, from a direct source.
fn answers(dialler: &mut Dialler, first: &[u8], now: u64) -> bool {
    let mut packet = first.to_vec();
    let mut out = [0u8; 2048];
    matches!(
        dialler.endpoint.handle_packet(
            &mut packet,
            Source::Direct(&[192, 0, 2, 1, 0, 1]),
            Instant::from_millis(now),
            &mut dialler.policy,
            &mut dialler.entropy,
            &mut out,
        ),
        Output::Transmit { .. }
    )
}

/// Scenario: the old relay is not trusted after the swap: its first contact
/// in the relay context, answered before, meets silence after.
#[test]
fn the_old_relay_is_not_trusted_after_the_swap() {
    let (r1, r2) = (4, 3);
    let mut a = Dialler::new(1);
    a.endpoint
        .pin_relay(
            *identity(r1).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();
    assert!(answers(&mut a, &relay_first_contact(r1, 1), 0));

    a.endpoint
        .set_relay(
            Some((
                *identity(r2).address(),
                crate::pq::BoundPq::EphemeralUnauthenticated,
            )),
            Instant::from_millis(10),
        )
        .unwrap();
    assert_eq!(a.endpoint.relay(), Some(identity(r2).peer_id()));
    assert!(!answers(&mut a, &relay_first_contact(r1, 1), 20), "silence");
    assert!(answers(&mut a, &relay_first_contact(r2, 1), 30));
    // The old relay's session is gone.
    let old = (
        identity(r1).peer_id(),
        Context::new(crate::relay::CONTEXT).unwrap(),
    );
    assert!(a.endpoint.sessions.get(&old).is_none());
}

/// Scenario: a swap is not unavailability: the old link is asked closed and
/// the new one opened, with no relay-unavailable event.
#[test]
fn a_swap_is_not_unavailability() {
    let mut a = Dialler::new(1);
    a.endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();
    a.endpoint.set_reachable(true, Instant::from_millis(0));
    assert_eq!(polled(&mut a, 0), vec!["open"]);
    a.endpoint.relay_link_opened(Instant::from_millis(10));
    let _ = polled(&mut a, 10);

    a.endpoint
        .set_relay(
            Some((
                *identity(3).address(),
                crate::pq::BoundPq::EphemeralUnauthenticated,
            )),
            Instant::from_millis(100),
        )
        .unwrap();
    let after = polled(&mut a, 100);
    assert_eq!(after, vec!["close", "open"], "{after:?}");
}

/// Scenario: removing the relay leaves direct paths and hints only: its link
/// is asked closed, a send with neither fails with no path, and the relay
/// context meets every first contact with silence.
#[test]
fn removing_the_relay_leaves_direct_paths_and_hints_only() {
    let mut a = Dialler::new(1);
    a.endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();
    a.endpoint.set_reachable(true, Instant::from_millis(0));
    assert_eq!(polled(&mut a, 0), vec!["open"]);
    a.endpoint.relay_link_opened(Instant::from_millis(10));
    let _ = polled(&mut a, 10);

    a.endpoint
        .set_relay(None, Instant::from_millis(100))
        .unwrap();
    assert_eq!(polled(&mut a, 100), vec!["close"]);
    assert_eq!(a.endpoint.relay(), None);
    let mut out = [0u8; 2048];
    assert_eq!(
        a.endpoint
            .connect(
                identity(0).address(),
                b"session",
                Instant::from_millis(110),
                &mut a.policy,
                &mut a.entropy,
                &mut out,
            )
            .err(),
        Some(SendError::NoPath)
    );
    assert!(!answers(&mut a, &relay_first_contact(4, 1), 120));
    assert!(polled(&mut a, 3_600_000).is_empty(), "nothing at rest");
}

/// Scenario: pinning the same relay again changes nothing.
#[test]
fn pinning_the_same_relay_again_changes_nothing() {
    let mut a = Dialler::new(1);
    a.endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            Instant::from_millis(0),
        )
        .unwrap();
    a.endpoint.set_reachable(true, Instant::from_millis(0));
    assert_eq!(polled(&mut a, 0), vec!["open"]);
    a.endpoint.relay_link_opened(Instant::from_millis(10));
    let before = polled(&mut a, 10);
    a.endpoint
        .set_relay(
            Some((
                *identity(4).address(),
                crate::pq::BoundPq::EphemeralUnauthenticated,
            )),
            Instant::from_millis(20),
        )
        .unwrap();
    assert!(
        !polled(&mut a, 20)
            .iter()
            .any(|p| *p == "close" || *p == "open"),
        "the link stays ({before:?})"
    );
}

// --- a direct path follows a peer that moved ------------------------------------------

/// B with a session with A on a fresh direct path, from A's address
/// 10.0.0.1:1, and a relay pinned (never reached here): where B's packets go
/// shows in their `To`. `validated`: whether B's probe of A was answered.
/// A's packets then came on the path.
fn direct_session(validated: bool) -> (Net, Key) {
    direct_session_used(validated, true)
}

/// [`direct_session`], with A's packets on the path or not yet (`used`): a
/// path not yet used must be validated, or there would be none.
fn direct_session_used(validated: bool, used: bool) -> (Net, Key) {
    let mut net = Net::new();
    net.b
        .endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            net.t(),
        )
        .unwrap();
    net.a_sends(b"hello").unwrap();
    // A's list holds the address its packets come from; B's probes of it are
    // lost when the path is to be taken from A's packets only.
    net.drop_to_a = !validated;
    let packet = crafted(&mut net, inner::CANDIDATES, &candidates(1, &["10.0.0.1:1"]));
    net.settle_with(VecDeque::from([(true, packet)]));
    net.drop_to_a = false;
    let key = (net.a.peer_id(), ctx());
    if used {
        net.a_sends(b"direct").unwrap();
    } else {
        // Here everything goes directly, A's list included; on a network
        // where A has no path to B yet, A's packets take the relay.
        let session = net.b.endpoint.sessions.get_mut(&key).unwrap();
        if let Some(direct) = session.paths.direct.as_mut() {
            direct.carried = false;
        }
    }
    let paths = &net.b.endpoint.sessions.get(&key).unwrap().paths;
    assert!(paths.fresh(net.t()).is_some(), "a fresh direct path");
    assert_eq!(paths.direct.as_ref().unwrap().validated, validated);
    assert_eq!(paths.direct.as_ref().unwrap().carried, used);
    (net, key)
}

/// Hands B `packet` from A as the relay delivers it.
fn to_b_through_relay(net: &mut Net, packet: &[u8]) {
    let now = net.t();
    let a = net.a.peer_id();
    let mut buffer = packet.to_vec();
    let mut out = [0u8; 2048];
    if let Output::Event(event) = net.b.endpoint.handle_packet(
        &mut buffer,
        Source::Relayed(a),
        now,
        &mut net.b.policy,
        &mut net.b.entropy,
        &mut out,
    ) {
        net.b.events.push(own(event));
    }
    // What B owes after it (an event held behind a transmit): its events
    // kept, its packets, which go to a relay not reached here, dropped.
    loop {
        let mut out = [0u8; 2048];
        match poll_kem(
            &mut net.b.endpoint,
            now,
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut out,
        ) {
            Poll::Event(event) => net.b.events.push(own(event)),
            Poll::Transmit { .. } => {}
            _ => break,
        }
    }
}

/// Where B's next datagram to A goes, and the direct packets B sends after it
/// (a probe on the path): each with its bytes.
fn b_sends(net: &mut Net) -> (To, Vec<(To, Vec<u8>)>) {
    let now = net.t();
    let peer = net.a.peer_id();
    let mut out = [0u8; 2048];
    let Ok(Output::Transmit { to, .. }) = net.b.endpoint.send(
        Target::Peer(peer),
        b"session",
        b"data",
        PATH,
        now,
        &mut net.b.policy,
        &mut net.b.entropy,
        &mut out,
    ) else {
        panic!("a datagram");
    };
    let mut after = Vec::new();
    for _ in 0..16 {
        let mut out = [0u8; 2048];
        match poll_kem(
            &mut net.b.endpoint,
            now,
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut out,
        ) {
            Poll::Transmit { to, len } => after.push((to, out[..len].to_vec())),
            Poll::Event(_) => {}
            _ => break,
        }
    }
    (to, after)
}

/// Scenario: the peer of a client that moved is not sent to at its old
/// address: A's newest packet arrives through the relay, B's next datagram
/// goes through the relay with one probe on the direct path, and once the
/// probe is answered B is direct again.
#[test]
fn a_newer_packet_through_the_relay_ends_a_fresh_direct_path() {
    let (mut net, _) = direct_session(true);
    let packet = crafted(&mut net, inner::DATAGRAM, b"from elsewhere");
    to_b_through_relay(&mut net, &packet);

    let (to, after) = b_sends(&mut net);
    assert!(matches!(to, To::Relay(_)), "{to:?}");
    let probes: Vec<_> = after
        .iter()
        .filter(|(to, _)| *to == direct(&net.a.source))
        .collect();
    assert_eq!(probes.len(), 1, "one probe on the path: {after:?}");

    // A still reaches B there: the probe's answer makes the path fresh.
    let answer = net.deliver(false, &probes[0].1).expect("A answers");
    net.deliver(true, &answer);
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
}

/// Scenario: a late relayed packet does not undo a direct path: one sent
/// before a packet that came directly leaves the path fresh.
#[test]
fn a_late_relayed_packet_leaves_the_direct_path_fresh() {
    let (mut net, _) = direct_session(true);
    let late = crafted(&mut net, inner::DATAGRAM, b"sent first");
    let newer = crafted(&mut net, inner::DATAGRAM, b"sent second");
    net.deliver(true, &newer);
    to_b_through_relay(&mut net, &late);
    assert!(
        net.b
            .events
            .iter()
            .any(|e| matches!(e, Ev::Relayed(_, data, _) if data == b"sent first")),
        "accepted, through the relay"
    );
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
}

/// Scenario: a replayed relayed packet moves nothing: a copy of one that came
/// directly is refused, and the path stays fresh.
#[test]
fn a_replayed_relayed_packet_moves_nothing() {
    let (mut net, _) = direct_session(true);
    let packet = crafted(&mut net, inner::DATAGRAM, b"once");
    net.deliver(true, &packet);
    let before = net.b_datagrams().len();
    to_b_through_relay(&mut net, &packet);
    assert_eq!(net.b_datagrams().len(), before, "refused");
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
}

/// The newest packet of the previous key pair, through the relay, after new
/// keys: older than every packet of the current pair, it leaves the path
/// fresh.
#[test]
fn a_relayed_packet_of_the_previous_keys_leaves_the_direct_path_fresh() {
    let (mut net, key) = direct_session(true);
    // Past REKEY_AFTER: new keys, and a packet under them, directly.
    net.at(130);
    net.a_sends(b"under new keys").unwrap();
    let b_key = (net.b.peer_id(), ctx());
    let session = net.a.endpoint.sessions.get_mut(&b_key).unwrap();
    let pair = session.previous.as_mut().expect("the previous keys");
    let mut out = [0u8; 2048];
    let len = transport::seal(
        &pair.send,
        pair.remote_index,
        pair.next_counter,
        inner::DATAGRAM,
        b"old keys",
        &mut out,
    )
    .unwrap();
    pair.next_counter += 1;
    assert!(
        net.b
            .endpoint
            .sessions
            .get(&key)
            .unwrap()
            .paths
            .fresh(net.t())
            .is_some(),
        "fresh under the new keys"
    );
    to_b_through_relay(&mut net, &out[..len]);
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
}

/// Scenario: a path taken from the peer's packets follows a peer that moved:
/// never validated by a probe, it is stale as soon as A's newer list no
/// longer holds its address.
#[test]
fn a_new_list_without_the_path_s_address_ends_a_path_taken_from_packets() {
    let (mut net, _) = direct_session(false);
    let packet = crafted(
        &mut net,
        inner::CANDIDATES,
        &candidates(2, &["192.0.2.9:9"]),
    );
    // Delivered directly: only the list says A moved.
    net.drop_to_a = true;
    net.deliver(true, &packet);
    let (to, _) = b_sends(&mut net);
    assert!(matches!(to, To::Relay(_)), "{to:?}");
}

/// Scenario: a path the peer has not used yet stays direct: B validated it,
/// A has sent nothing on it, and A's newest packet through the relay leaves it
/// fresh; B's next datagram goes there, so that A takes it from B's packets.
#[test]
fn a_path_the_peer_has_not_used_yet_stays_direct() {
    let (mut net, _) = direct_session_used(true, false);
    let packet = crafted(&mut net, inner::DATAGRAM, b"still through the relay");
    to_b_through_relay(&mut net, &packet);
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
}

/// Scenario: a session dialled at a hint follows a network change. Its peer
/// last heard directly, no candidates exchanged: after the network changed,
/// with a relay pinned, B's next datagram takes the relay.
#[test]
fn a_network_change_sends_a_session_heard_directly_through_the_relay() {
    let mut net = Net::new();
    net.b
        .endpoint
        .pin_relay(
            *identity(4).address(),
            crate::pq::BoundPq::EphemeralUnauthenticated,
            net.t(),
        )
        .unwrap();
    net.a_sends(b"hello").unwrap();
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
    net.b.endpoint.network_changed(net.t());
    let (to, _) = b_sends(&mut net);
    assert!(matches!(to, To::Relay(_)), "{to:?}");
}

/// Without a relay, the source a session last heard from is still the best
/// guess after a change of network: B keeps sending there.
#[test]
fn without_a_relay_a_network_change_keeps_the_last_source() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    net.b.endpoint.network_changed(net.t());
    let (to, _) = b_sends(&mut net);
    assert_eq!(to, direct(&net.a.source));
}

/// Every packet B's poll gives at `now`, until it waits.
fn b_polled(net: &mut Net) -> Vec<To> {
    let now = net.t();
    let mut sent = Vec::new();
    for _ in 0..16 {
        let mut out = [0u8; 2048];
        match poll_kem(
            &mut net.b.endpoint,
            now,
            &mut net.b.policy,
            &mut net.b.entropy,
            &mut out,
        ) {
            Poll::Transmit { to, .. } => sent.push(to),
            Poll::Event(_) => {}
            _ => break,
        }
    }
    sent
}

/// A change of network sends one packet through the relay to each session
/// with live keys, even with nothing to send: the peer learns from it that
/// this endpoint moved.
#[test]
fn a_network_change_tells_each_live_session_through_the_relay() {
    let (mut net, _) = direct_session(true);
    let _ = b_polled(&mut net);
    net.b.endpoint.network_changed(net.t());
    let sent = b_polled(&mut net);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(matches!(sent[0], To::Relay(_)), "{sent:?}");
}

/// A dormant session is not woken by a change of network: nothing is sent.
#[test]
fn a_network_change_wakes_no_dormant_session() {
    let (mut net, _) = direct_session(true);
    net.at(200);
    let _ = b_polled(&mut net);
    net.b.endpoint.network_changed(net.t());
    assert_eq!(b_polled(&mut net), Vec::new());
}

// --- a dial's attempts waiting for the relay ---------------------------------

/// A, with a relay pinned that it has no link to and no keys with: what it
/// sends to peers waits in the relay session's queue.
struct Waiting<C: Config> {
    endpoint: Endpoint<C>,
    policy: Policy,
    entropy: TestEntropy,
}

impl<C: Config> Waiting<C> {
    fn new(contexts: &[&[u8]]) -> Self {
        let mut endpoint = Endpoint::new(identity(1), contexts).unwrap();
        endpoint
            .pin_relay(
                *identity(4).address(),
                crate::pq::BoundPq::EphemeralUnauthenticated,
                Instant::from_millis(0),
            )
            .unwrap();
        Self {
            endpoint,
            policy: Policy {
                pq: BoundPq::EphemeralUnauthenticated,
                decision: Decision::Accept {
                    psk: None,
                    pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                },
                asked: 0,
                refuse: Vec::new(),
            },
            entropy: TestEntropy(9001),
        }
    }

    /// A sends a datagram to `to` in `context` at `now`, then polls.
    fn send(&mut self, to: usize, context: &[u8], now: u64) {
        let mut out = [0u8; 2048];
        self.endpoint
            .send(
                Target::Address(identity(to).address()),
                context,
                b"hello",
                PATH,
                Instant::from_millis(now),
                &mut self.policy,
                &mut self.entropy,
                &mut out,
            )
            .unwrap();
        self.poll(now);
    }

    /// Polls at `now` until nothing more is due.
    fn poll(&mut self, now: u64) {
        for _ in 0..64 {
            let mut out = [0u8; 2048];
            if matches!(
                poll_kem(
                    &mut self.endpoint,
                    Instant::from_millis(now),
                    &mut self.policy,
                    &mut self.entropy,
                    &mut out,
                ),
                Poll::Wait(_) | Poll::Idle
            ) {
                return;
            }
        }
    }

    fn relay_key() -> Key {
        (
            identity(4).peer_id(),
            Context::new(crate::relay::CONTEXT).unwrap(),
        )
    }

    /// Queues `frame` in the relay session, as a send does.
    fn queue_relay_frame(&mut self, frame: &[u8]) {
        assert!(self.endpoint.sessions.get(&Self::relay_key()).is_some());
        self.endpoint.queues.push(Self::relay_key(), frame).unwrap();
    }

    /// The relay session's queue, in order, left as it was.
    fn queued(&mut self) -> Vec<Vec<u8>> {
        let key = Self::relay_key();
        let queues = &mut self.endpoint.queues;
        let mut frames = Vec::new();
        while let Some(frame) = queues.front(&key) {
            frames.push(frame.to_vec());
            queues.pop(&key);
        }
        for frame in &frames {
            queues.push(key, frame).unwrap();
        }
        frames
    }
}

/// What a queued relay frame is: a first contact forwarded to a peer, with
/// its ephemeral key, or something else forwarded to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Queued {
    Attempt([u8; 32], [u8; 32]),
    Other([u8; 32]),
}

fn queued(frame: &[u8]) -> Queued {
    assert_eq!(frame[0], crate::relay::frame_type::FORWARD);
    let peer: [u8; 32] = frame[2..34].try_into().unwrap();
    match frame[34..36] {
        [0x02, 0x01] => Queued::Attempt(peer, frame[40..72].try_into().unwrap()),
        _ => Queued::Other(peer),
    }
}

fn kinds(frames: &[Vec<u8>]) -> Vec<Queued> {
    frames.iter().map(|frame| queued(frame)).collect()
}

/// Scenario: a dial's newer attempt replaces its earlier ones. A dial to B
/// makes its attempts at 0, 1 and 3 s while the relay session has no keys:
/// the queue holds only the newest, in the place of the one before.
#[test]
fn a_dials_newer_attempt_replaces_its_earlier_ones() {
    let mut a: Waiting<Mcu> = Waiting::new(&[b"session"]);
    let b = *identity(2).peer_id().as_bytes();
    a.send(2, b"session", 0);
    let first = kinds(&a.queued());
    assert!(matches!(first[..], [Queued::Attempt(peer, _)] if peer == b));

    let mut seen = vec![first[0]];
    for now in [1000, 3000] {
        a.poll(now);
        let kinds = kinds(&a.queued());
        assert_eq!(kinds.len(), 1, "{kinds:?} at {now} ms");
        assert!(matches!(kinds[0], Queued::Attempt(peer, _) if peer == b));
        assert!(!seen.contains(&kinds[0]), "a new attempt at {now} ms");
        seen.push(kinds[0]);
    }
}

/// Scenario: datagrams and other dials' attempts stay in the queue. A dial to
/// B, a dial to C, a dial to B in another context, and a datagram for C. Each
/// dial's new attempt takes its earlier one's place; the datagram, and the
/// order, stay.
#[test]
fn datagrams_and_other_dials_attempts_stay_in_the_queue() {
    use crate::storage::Server;

    let mut a: Waiting<Server> = Waiting::new(&[b"session", b"other"]);
    let (b, c) = (
        *identity(2).peer_id().as_bytes(),
        *identity(3).peer_id().as_bytes(),
    );
    a.send(2, b"session", 0);
    a.send(3, b"session", 0);
    a.send(2, b"other", 0);
    // A datagram for C, as a session with keys through the relay queues it.
    let mut datagram = vec![crate::relay::frame_type::FORWARD, 0x01];
    datagram.extend_from_slice(&c);
    datagram.extend_from_slice(&[0x02, 0x04, 0, 0, 0, 0]);
    datagram.extend_from_slice(&[0; 40]);
    a.queue_relay_frame(&datagram);
    let before = kinds(&a.queued());
    let [
        to_b @ Queued::Attempt(..),
        to_c @ Queued::Attempt(..),
        other @ Queued::Attempt(..),
        Queued::Other(_),
    ] = before[..]
    else {
        panic!("{before:?}");
    };

    a.poll(1000);
    let frames = a.queued();
    let after = kinds(&frames);
    assert_eq!(after.len(), 4, "{after:?}");
    assert!(matches!(after[0], Queued::Attempt(peer, _) if peer == b) && after[0] != to_b);
    assert!(matches!(after[1], Queued::Attempt(peer, _) if peer == c) && after[1] != to_c);
    assert!(matches!(after[2], Queued::Attempt(peer, _) if peer == b) && after[2] != other);
    assert_eq!(frames[3], datagram, "the datagram stays, in its place");
}

// --- peers met and gone -------------------------------------------------------------

/// An endpoint of any profile, with what a test drives it with.
/// Vouches, at `now`, for each of `endpoint`'s sessions that waits for a
/// vouch, with its binding: what an application under `VerifyUpperLayer`
/// does once it verified the peer.
fn vouch_waiting<C: Config>(endpoint: &mut Endpoint<C>, now: Instant) {
    let mut waiting = Vec::new();
    endpoint.sessions.for_each(|key, session| {
        if session.vouched_at.is_none()
            && session.vouch_by.is_some()
            && let Some(binding) = session.binding
        {
            waiting.push((*key, binding));
        }
    });
    for ((peer, context), binding) in waiting {
        assert!(endpoint.vouch(&peer, context.as_bytes(), &binding, now));
    }
}

struct Peer<C: Config> {
    endpoint: Endpoint<C>,
    policy: Policy,
    entropy: TestEntropy,
    source: [u8; 6],
    events: Vec<Ev>,
}

impl<C: Config> Peer<C> {
    fn new(identity: Identity, source: [u8; 6], seed: u64) -> Self {
        Self {
            endpoint: Endpoint::new(identity, &[b"session"]).unwrap(),
            policy: Policy {
                pq: BoundPq::EphemeralUnauthenticated,
                decision: Decision::Accept {
                    psk: None,
                    pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                },
                asked: 0,
                refuse: Vec::new(),
            },
            entropy: TestEntropy(seed),
            source,
            events: Vec::new(),
        }
    }

    fn address(&self) -> Address {
        *self.endpoint.identity().unwrap().address()
    }

    /// Everything the endpoint has to send at `now`; its events kept.
    fn drain(&mut self, now: Instant) -> Vec<Vec<u8>> {
        vouch_waiting(&mut self.endpoint, now);
        let mut sent = Vec::new();
        for _ in 0..100_000 {
            let mut out = [0u8; 2048];
            match poll_kem(
                &mut self.endpoint,
                now,
                &mut self.policy,
                &mut self.entropy,
                &mut out,
            ) {
                Poll::Transmit { len, .. } => sent.push(out[..len].to_vec()),
                Poll::Event(event) => self.events.push(own(event)),
                Poll::OpenRelayLink | Poll::CloseRelayLink => panic!("no relay here"),
                Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => break,
            }
        }
        sent
    }

    /// Hands it `packet` from `from`; returns its answer, if any.
    fn take(&mut self, packet: &[u8], from: [u8; 6], now: Instant) -> Option<Vec<u8>> {
        let mut buffer = packet.to_vec();
        let mut out = [0u8; 2048];
        match self.endpoint.handle_packet(
            &mut buffer,
            Source::Direct(&from),
            now,
            &mut self.policy,
            &mut self.entropy,
            &mut out,
        ) {
            Output::Transmit { len, .. } => Some(out[..len].to_vec()),
            Output::Event(event) => {
                self.events.push(own(event));
                None
            }
            Output::Nothing => None,
        }
    }

    /// Sends `data` to `to` by its address at `now`; returns the packet.
    fn send_to(&mut self, to: &Address, data: &[u8], now: Instant) -> Option<Vec<u8>> {
        let mut out = [0u8; 2048];
        match self
            .endpoint
            .send(
                Target::Address(to),
                b"session",
                data,
                PATH,
                now,
                &mut self.policy,
                &mut self.entropy,
                &mut out,
            )
            .unwrap()
        {
            Output::Transmit { len, .. } => Some(out[..len].to_vec()),
            _ => None,
        }
    }
}

/// Carries packets between `a` and `b` at `now`, starting with `first` from
/// `a`, until neither has anything to send.
fn settle_pair<A: Config, B: Config>(
    a: &mut Peer<A>,
    b: &mut Peer<B>,
    first: Option<Vec<u8>>,
    now: Instant,
) {
    let mut queue: VecDeque<(bool, Vec<u8>)> = first.into_iter().map(|p| (true, p)).collect();
    for _ in 0..1000 {
        queue.extend(a.drain(now).into_iter().map(|p| (true, p)));
        queue.extend(b.drain(now).into_iter().map(|p| (false, p)));
        let Some((from_a, packet)) = queue.pop_front() else {
            return;
        };
        let answer = if from_a {
            b.take(&packet, a.source, now)
        } else {
            a.take(&packet, b.source, now)
        };
        if let Some(answer) = answer {
            queue.push_back((!from_a, answer));
        }
    }
    panic!("the pair never settled");
}

/// A peer of identity `i`, made from a seed.
#[cfg(feature = "ed25519-seed")]
fn seeded(i: u32) -> Identity {
    let mut seed = [7u8; 32];
    seed[..4].copy_from_slice(&i.to_le_bytes());
    Identity::from_ed25519_seed(&seed).unwrap()
}

/// Scenario: peers met and gone leave no state. A server-profile endpoint
/// opens a session with each of 100 peers, each sends it a datagram, and
/// all keys expire: it holds no session, and a datagram to one of them by
/// address opens a session again, with a connection event.
#[cfg(feature = "ed25519-seed")]
#[test]
fn peers_met_and_gone_leave_no_state() {
    use crate::storage::Server;

    let server_source = [10, 0, 0, 2, 0, 2];
    let mut server: Peer<Server> = Peer::new(identity(0), server_source, 200);
    let mut first = None;
    for i in 0..100u32 {
        let [hi, lo, ..] = (i as u16).to_be_bytes().map(u32::from).map(|b| b as u8)[..] else {
            unreachable!()
        };
        let source = [10, 1, hi, lo, 0, 1];
        let mut client: Peer<Mcu> = Peer::new(seeded(i), source, 1_000 + u64::from(i));
        let now = Instant::from_millis(u64::from(i));
        let server_peer = server.endpoint.identity().unwrap().peer_id();
        client
            .endpoint
            .set_hints(server_peer, &[&server_source], now)
            .unwrap();
        let packet = client.send_to(&server.address(), b"hello", now);
        settle_pair(&mut client, &mut server, packet, now);
        if i == 0 {
            first = Some(client);
        }
    }
    assert_eq!(server.endpoint.sessions.len(), 100, "every peer met");

    // Every key expired: polled at its deadlines, the server holds nothing.
    let later = Instant::from_millis(100 + 181_000);
    let _ = server.drain(later);
    assert_eq!(
        server.endpoint.sessions.len(),
        0,
        "peers gone, nothing kept"
    );

    // The first peer, by address, opens a session again, with an event.
    let mut client = first.unwrap();
    client.events.clear();
    server.events.clear();
    let client_peer = client.endpoint.identity().unwrap().peer_id();
    server
        .endpoint
        .set_hints(client_peer, &[&client.source], later)
        .unwrap();
    let packet = server.send_to(&client.address(), b"again", later);
    settle_pair(&mut server, &mut client, packet, later);
    assert!(
        server.events.contains(&Ev::Connected(b"session".to_vec())),
        "{:?}",
        server.events
    );
}

/// The cost of one datagram each way between two server-profile endpoints
/// that have met 1, 1,000, 10,000 and 100,000 peers whose keys expired.
/// Ignored by default; run it with
/// `cargo test -p convesso-core --all-features --release --lib a_packet_with_peers_met -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, meaningful only in release"]
fn a_packet_with_peers_met() {
    use crate::storage::Server;

    for met in [1u32, 1_000, 10_000, 100_000] {
        let (a_source, b_source) = ([10, 0, 0, 1, 0, 1], [10, 0, 0, 2, 0, 2]);
        let mut a: Peer<Server> = Peer::new(identity(1), a_source, 100);
        let mut b: Peer<Server> = Peer::new(identity(0), b_source, 200);
        let start = Instant::from_millis(0);
        let (a_peer, b_peer) = (
            a.endpoint.identity().unwrap().peer_id(),
            b.endpoint.identity().unwrap().peer_id(),
        );
        a.endpoint.set_hints(b_peer, &[&b_source], start).unwrap();
        b.endpoint.set_hints(a_peer, &[&a_source], start).unwrap();

        // The peers met: sessions whose keys are gone, as they are left.
        let (mut made, mut i) = (0, 0u32);
        while made < met {
            let mut bytes = [9u8; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            bytes[31] = 0x40;
            i += 1;
            let Ok(peer) = PeerId::from_static(bytes) else {
                continue;
            };
            made += 1;
            for node in [&mut a.endpoint, &mut b.endpoint] {
                let _ = node.sessions.insert_empty((peer, ctx()));
            }
        }

        let address = b.address();
        let packet = a.send_to(&address, b"open", start);
        settle_pair(&mut a, &mut b, packet, start);

        let rounds = 2_000u64;
        let started = std::time::Instant::now();
        for round in 0..rounds {
            let now = Instant::from_millis(1 + round);
            let packet = a.send_to(&address, b"ping", now).expect("a live session");
            let _ = a.drain(now);
            assert!(b.take(&packet, a_source, now).is_none());
            let _ = b.drain(now);
            let mut out = [0u8; 2048];
            let Ok(Output::Transmit { len, .. }) = b.endpoint.send(
                Target::Peer(a_peer),
                b"session",
                b"pong",
                PATH,
                now,
                &mut b.policy,
                &mut b.entropy,
                &mut out,
            ) else {
                panic!("round {round}");
            };
            let _ = b.drain(now);
            assert!(a.take(&out[..len], b_source, now).is_none());
            let _ = a.drain(now);
        }
        let per_round = started.elapsed() / u32::try_from(rounds).unwrap();
        std::println!(
            "{met:>7} peers met: {per_round:?} a round (two datagrams, their polls); sessions held {}",
            a.endpoint.sessions.len()
        );
    }
}

// --- idle and forgotten ---------------------------------------------------------------

/// Scenario: the keys' expiry raises the idle event, on both sides, sends
/// nothing, and leaves no session.
#[test]
fn the_keys_expiry_raises_the_idle_event() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let sent = (net.a.sent.len(), net.b.sent.len());
    net.at(179);
    assert!(!net.a.events.contains(&Ev::Idle(b"session".to_vec())));
    net.at(181);
    for node in [&net.a, &net.b] {
        let idles = node
            .events
            .iter()
            .filter(|e| **e == Ev::Idle(b"session".to_vec()))
            .count();
        assert_eq!(idles, 1, "{:?}", node.events);
        assert_eq!(node.endpoint.session_count(), 0);
    }
    assert_eq!((net.a.sent.len(), net.b.sent.len()), sent, "nothing sent");
}

/// Scenario: a closed session raises no idle event, on either side.
#[test]
fn a_closed_session_raises_no_idle_event() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    let now = net.t();
    let peer_b = net.b.peer_id();
    let mut out = [0u8; 2048];
    let Output::Transmit { len, .. } = net
        .a
        .endpoint
        .close(peer_b, b"session", 0x0101, now, &mut out)
    else {
        panic!("a close is sent");
    };
    net.deliver(true, &out[..len]);
    net.at(200);
    for node in [&net.a, &net.b] {
        assert!(
            !node.events.iter().any(|e| matches!(e, Ev::Idle(_))),
            "{:?}",
            node.events
        );
        assert_eq!(node.endpoint.session_count(), 0);
    }
}

/// Scenario: a renewal raises no event: a session that keeps sending renews
/// its keys past 120 s, and is never reported idle or connected again.
#[test]
fn a_renewal_raises_no_event() {
    let mut net = Net::new();
    for second in 0..400 {
        net.now = second * 1000;
        net.a_sends(b"tick").unwrap();
    }
    for node in [&net.a, &net.b] {
        assert_eq!(Net::connections(node), 1, "{:?}", node.events);
        assert!(!node.events.iter().any(|e| matches!(e, Ev::Idle(_))));
    }
}

/// A full table on the microcontroller profile whose four sessions are held
/// refuses a fifth peer, and the four are untouched: nothing is evicted.
#[cfg(feature = "ed25519-seed")]
#[test]
fn a_full_table_refuses_and_evicts_nothing() {
    let a_source = [10, 0, 0, 1, 0, 1];
    let mut a: Peer<Mcu> = Peer::new(identity(1), a_source, 100);
    let mut peers: Vec<Peer<Mcu>> = Vec::new();
    let now = Instant::from_millis(0);
    for i in 0..5u8 {
        let source = [10, 0, 1, i + 1, 0, 1];
        let peer: Peer<Mcu> = Peer::new(seeded(u32::from(i) + 500), source, 300 + u64::from(i));
        peers.push(peer);
    }
    // The profile holds 4 peers' hints: each is given just before its send.
    for peer in peers.iter_mut().take(4) {
        let id = peer.endpoint.identity().unwrap().peer_id();
        a.endpoint.set_hints(id, &[&peer.source], now).unwrap();
        let packet = a.send_to(&peer.address(), b"hello", now);
        settle_pair(&mut a, peer, packet, now);
        a.endpoint.hold(id, b"session", true).unwrap();
    }
    assert_eq!(a.endpoint.session_count(), 4);
    let mut out = [0u8; 2048];
    let fifth = peers[4].address();
    let fifth_id = peers[4].endpoint.identity().unwrap().peer_id();
    a.endpoint
        .set_hints(fifth_id, &[&peers[4].source], now)
        .unwrap();
    assert_eq!(
        a.endpoint
            .send(
                Target::Address(&fifth),
                b"session",
                b"hello",
                PATH,
                now,
                &mut a.policy,
                &mut a.entropy,
                &mut out,
            )
            .err(),
        Some(SendError::Capacity)
    );
    for peer in peers.iter().take(4) {
        let id = peer.endpoint.identity().unwrap().peer_id();
        assert!(a.endpoint.is_live(&id, b"session", now));
    }
}

/// A send at a source the caller knows reopens the session there, with no
/// hint and no relay; a source longer than any the core keeps is refused.
#[test]
fn a_send_at_a_known_source_dials_there() {
    let mut a = Dialler::new(1);
    let b = identity(0);
    let source = [10, 0, 0, 9, 0, 9];
    let mut out = [0u8; 2048];
    let sent = a.endpoint.send(
        Target::AddressAt(b.address(), &source),
        b"session",
        b"hello",
        PATH,
        Instant::from_millis(0),
        &mut a.policy,
        &mut a.entropy,
        &mut out,
    );
    let Ok(Output::Transmit { to, .. }) = sent else {
        panic!("{sent:?}");
    };
    assert_eq!(to, direct(&source));
    let long = [0u8; 64];
    assert_eq!(
        a.endpoint
            .send(
                Target::AddressAt(b.address(), &long),
                b"session",
                b"hello",
                PATH,
                Instant::from_millis(0),
                &mut a.policy,
                &mut a.entropy,
                &mut out,
            )
            .err(),
        Some(SendError::SourceTooLong { len: 64 })
    );
}

// --- context settings ------------------------------------------------------------------

/// Settings given before a context is served, or after, hold alike; the
/// default takes them back; and a table full of settings refuses one more
/// context.
#[test]
fn context_settings_apply_whenever_given() {
    let on = Settings {
        passive_keepalive: true,
    };
    let mut endpoint: Endpoint<Mcu> = Endpoint::new(identity(0), &[]).unwrap();
    let name = |c: &[u8]| Context::new(c).unwrap();

    endpoint.set_context_settings(b"before", on).unwrap();
    endpoint.serve(b"before", Access::Policy).unwrap();
    assert_eq!(endpoint.settings_of(&name(b"before")), on);

    endpoint.serve(b"after", Access::Policy).unwrap();
    assert_eq!(endpoint.settings_of(&name(b"after")), Settings::default());
    endpoint.set_context_settings(b"after", on).unwrap();
    assert_eq!(endpoint.settings_of(&name(b"after")), on);
    endpoint
        .set_context_settings(b"after", Settings::default())
        .unwrap();
    assert_eq!(endpoint.settings_of(&name(b"after")), Settings::default());

    // A dial-only context keeps its settings too; the profile holds four.
    endpoint.set_context_settings(b"dial-a", on).unwrap();
    endpoint.set_context_settings(b"dial-b", on).unwrap();
    endpoint.set_context_settings(b"dial-c", on).unwrap();
    assert_eq!(
        endpoint.set_context_settings(b"dial-d", on),
        Err(ResponderError::TooManyContexts { capacity: 4 })
    );
    // Closing a context frees its settings.
    endpoint.close_context(b"before", 1).unwrap();
    endpoint.set_context_settings(b"dial-d", on).unwrap();
}

/// How many keepalives (35-byte transport packets) `node` sends at `now`.
fn keepalives_at<C: Config>(node: &mut Peer<C>, now: Instant) -> usize {
    node.drain(now).iter().filter(|p| p.len() == 35).count()
}

/// Scenario: a context's default applies to every session: two peers each
/// send B a datagram in a context whose default is on, and each of B's
/// sessions sends one keepalive 10 s later.
#[cfg(feature = "ed25519-seed")]
#[test]
fn a_contexts_default_applies_to_every_session() {
    let b_source = [10, 0, 0, 2, 0, 2];
    let mut b: Peer<Mcu> = Peer::new(identity(0), b_source, 200);
    let on = Settings {
        passive_keepalive: true,
    };
    b.endpoint.set_context_settings(b"session", on).unwrap();
    let start = Instant::from_millis(0);
    for i in 0..2u8 {
        let mut a: Peer<Mcu> = Peer::new(
            seeded(600 + u32::from(i)),
            [10, 0, 0, 10 + i, 0, 1],
            100 + u64::from(i),
        );
        let b_peer = b.endpoint.identity().unwrap().peer_id();
        a.endpoint.set_hints(b_peer, &[&b_source], start).unwrap();
        let packet = a.send_to(&b.address(), b"hello", start);
        settle_pair(&mut a, &mut b, packet, start);
    }
    assert_eq!(keepalives_at(&mut b, Instant::from_millis(9_000)), 0);
    assert_eq!(keepalives_at(&mut b, Instant::from_millis(10_000)), 2);
}

/// Scenario: an override lasts for its session only; scenario: no session,
/// no setting.
#[test]
fn an_override_lasts_for_its_session_only() {
    let mut net = Net::new();
    let on = Settings {
        passive_keepalive: true,
    };
    net.b.endpoint.set_context_settings(b"session", on).unwrap();
    let a = net.a.peer_id();
    // No session yet: refused, and nothing changes.
    assert_eq!(
        net.b.endpoint.set_passive_keepalive(a, b"session", false),
        Err(NoSession)
    );
    net.a_sends(b"hello").unwrap();
    net.b
        .endpoint
        .set_passive_keepalive(a, b"session", false)
        .unwrap();
    let sent = net.b.sent.len();
    for second in 1..=20 {
        net.at(second);
    }
    assert_eq!(net.b.sent.len(), sent, "the override holds");

    // The keys expire; the next session takes the context's default.
    net.at(200);
    assert_eq!(net.b.endpoint.session_count(), 0);
    net.a_sends(b"again").unwrap();
    let sent = net.b.sent.len();
    net.at(210);
    assert_eq!(net.b.sent.len(), sent + 1, "the default again");
}

// --- no early data -----------------------------------------------------------------------

/// Scenario: a first contact carries nothing but the handshake. The first
/// datagram to a peer waits in the queue, and arrives once, under the keys,
/// after the connection.
#[test]
fn the_first_datagram_leaves_under_the_keys() {
    let mut net = Net::new();
    net.a_sends(b"hello").unwrap();
    assert_eq!(net.a.sent[0][..2], [0x02, 0x01]);
    assert_eq!(net.a.sent[0].len(), crate::handshake::FIRST_CONTACT_LEN);
    assert_eq!(net.b_datagrams(), vec![b"hello".to_vec()]);
    let datagram = net
        .b
        .events
        .iter()
        .position(|e| matches!(e, Ev::Datagram(_, d, _) if d.as_slice() == b"hello"))
        .unwrap();
    let connected = net
        .b
        .events
        .iter()
        .position(|e| matches!(e, Ev::Connected(_) | Ev::Datagram(_, _, true)))
        .unwrap();
    assert!(connected <= datagram, "{:?}", net.b.events);
}

#[cfg(feature = "ed25519-seed")]
crate::profile! {
    /// The server profile with room for many sessions with keys, admitting
    /// handshakes as fast as a measurement makes them.
    Wide: Server { load_rate_per_second: 10_000_000, load_burst: 10_000_000 }
}

/// The cost of one datagram each way between a server-profile endpoint and
/// one of N peers it holds a session with keys with: how a busy relay or
/// server scales. Ignored by default; run it with
/// `cargo test -p convesso-core --all-features --release --lib a_packet_with_sessions_live -- --ignored --nocapture`.
#[cfg(feature = "ed25519-seed")]
#[test]
#[ignore = "a measurement, meaningful only in release"]
fn a_packet_with_sessions_live() {
    for n in [1u32, 1_000, 10_000] {
        let b_source = [192, 0, 2, 1, 0x1f, 0x40];
        let mut b: Peer<Wide> = Peer::new(identity(0), b_source, 1);
        // The check walks every session, which is what is measured.
        b.endpoint.set_index_check(false);
        let b_peer = b.endpoint.identity().unwrap().peer_id();
        let b_address = b.address();
        let built = std::time::Instant::now();
        let mut last = None;
        for i in 0..n {
            let now = Instant::from_millis(u64::from(i));
            let [_, x, y, z] = i.to_be_bytes();
            let mut c: Peer<Mcu> = Peer::new(
                seeded(10_000 + i),
                [10, x, y, z, 0x1f, 0x40],
                7 + u64::from(i),
            );
            c.endpoint.set_hints(b_peer, &[&b_source], now).unwrap();
            let packet = c.send_to(&b_address, b"hi", now);
            settle_pair(&mut c, &mut b, packet, now);
            if i + 1 == n {
                last = Some(c);
            }
        }
        let built = built.elapsed();
        let mut c = last.unwrap();
        let c_peer = c.endpoint.identity().unwrap().peer_id();
        let start = u64::from(n) + 1;
        assert!(
            b.endpoint
                .is_live(&c_peer, b"session", Instant::from_millis(start))
        );
        let rounds = 2_000u64;
        let started = std::time::Instant::now();
        for round in 0..rounds {
            let now = Instant::from_millis(start + round);
            let packet = c.send_to(&b_address, b"ping", now).expect("a live session");
            let _ = c.drain(now);
            let _ = b.take(&packet, c.source, now);
            let _ = b.drain(now);
            let mut out = [0u8; 2048];
            let Ok(Output::Transmit { len, .. }) = b.endpoint.send(
                Target::Peer(c_peer),
                b"session",
                b"pong",
                PATH,
                now,
                &mut b.policy,
                &mut b.entropy,
                &mut out,
            ) else {
                panic!("round {round}");
            };
            let _ = b.drain(now);
            let _ = c.take(&out[..len], b.source, now);
            let _ = c.drain(now);
        }
        let per_round = started.elapsed() / u32::try_from(rounds).unwrap();
        std::println!(
            "{n:>6} sessions with keys: {per_round:?} a round; {} held; opened in {built:?}",
            b.endpoint.session_count()
        );
    }
}

/// A renewal that outlives the keys: A renews at 179.5 s, its first attempt
/// is lost, and the retry reaches B after B's keys expired. B answers it as
/// opening a session; A, whose idle the renewal held back, takes it so too:
/// both hold the same binding, and the datagram is delivered.
#[test]
fn a_renewal_that_outlives_the_keys_keeps_both_ends_agreed() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let (before, _) = bindings(&net);
    net.now = 179_500;
    net.drop_to_b = true;
    net.a_sends(b"two").unwrap();
    net.drop_to_b = false;
    net.at(181);
    let (at_a, at_b) = bindings(&net);
    assert!(at_a.is_some());
    assert_eq!(at_a, at_b, "one binding at both ends");
    assert_ne!(at_a, before, "the session opened again");
    assert!(net.b_datagrams().contains(&b"one".to_vec()));
}

// --- an endpoint started in place --------------------------------------------------

/// An endpoint of the microcontroller profile built at compile time, in a
/// `static`, as an integrator places one.
static IN_PLACE: std::sync::Mutex<Endpoint<Mcu>> = std::sync::Mutex::new(Endpoint::EMPTY);

/// Scenario: an endpoint in static memory is started in place, serves its
/// context, and refuses a second start, keeping its identity.
#[test]
fn an_endpoint_in_static_memory_is_started_in_place() {
    let mut endpoint = IN_PLACE.lock().unwrap();
    assert!(endpoint.identity().is_none());
    endpoint.start(identity(1), &[b"session"]).unwrap();
    assert_eq!(
        endpoint.identity().unwrap().address(),
        identity(1).address()
    );
    assert!(endpoint.serves(b"session"));
    assert_eq!(
        endpoint.start(identity(0), &[b"other"]),
        Err(ResponderError::Started)
    );
    assert_eq!(
        endpoint.identity().unwrap().address(),
        identity(1).address()
    );
    assert!(!endpoint.serves(b"other"));
}

/// An endpoint started in place talks as one made by `new` does: a session
/// opens, and a datagram goes each way.
#[test]
fn an_endpoint_started_in_place_opens_a_session() {
    let now = Instant::from_millis(0);
    let b_source = [192, 0, 2, 2, 0x1f, 0x40];
    let mut a: Peer<Mcu> = Peer::new(identity(0), [192, 0, 2, 1, 0x1f, 0x40], 1);
    let mut b: Peer<Mcu> = Peer::new(identity(0), b_source, 2);
    b.endpoint = Endpoint::EMPTY;
    b.endpoint.start(identity(1), &[b"session"]).unwrap();
    let b_peer = b.endpoint.identity().unwrap().peer_id();
    a.endpoint.set_hints(b_peer, &[&b_source], now).unwrap();
    let first = a.send_to(&b.address(), b"to b", now);
    settle_pair(&mut a, &mut b, first, now);
    let a_address = a.address();
    let back = b.send_to(&a_address, b"to a", now);
    settle_pair(&mut b, &mut a, back, now);
    let datagrams = |events: &[Ev]| -> Vec<Vec<u8>> {
        events
            .iter()
            .filter_map(|e| match e {
                Ev::Datagram(_, data, _) => Some(data.clone()),
                _ => None,
            })
            .collect()
    };
    assert_eq!(datagrams(&b.events), vec![b"to b".to_vec()]);
    assert_eq!(datagrams(&a.events), vec![b"to a".to_vec()]);
}

/// Scenario: an endpoint built from its empty state and started with one
/// context meets a first contact for a context it never registered, named or
/// empty, with silence: no answer, no admission asked, nothing pending, no
/// upgrade. A free slot of the contexts' table is all zero bytes, the empty
/// name and [`Access::Policy`]; it serves nothing.
#[test]
fn a_first_contact_to_an_unregistered_context_meets_silence() {
    let now = Instant::from_millis(0);
    // The context served last: the same first contact is answered.
    for context in [&b"unserved"[..], &b""[..], &b"session"[..]] {
        let served = context == b"session";
        let mut a: Peer<Mcu> = Peer::new(identity(0), [192, 0, 2, 1, 0x1f, 0x40], 1);
        let mut b: Peer<Mcu> = Peer::new(identity(1), [192, 0, 2, 2, 0x1f, 0x40], 2);
        b.endpoint = Endpoint::EMPTY;
        b.endpoint.start(identity(1), &[b"session"]).unwrap();
        assert_eq!(b.endpoint.serves(context), served);
        let b_address = b.address();
        a.endpoint
            .set_hints(b_address.peer_id(), &[&b.source], now)
            .unwrap();
        let mut out = [0u8; 2048];
        let first = match a
            .endpoint
            .send(
                Target::Address(&b_address),
                context,
                b"hello",
                PATH,
                now,
                &mut a.policy,
                &mut a.entropy,
                &mut out,
            )
            .unwrap()
        {
            Output::Transmit { len, .. } => out[..len].to_vec(),
            _ => panic!("the first contact goes out at once"),
        };
        let answer = b.take(&first, a.source, now);
        if served {
            assert!(answer.is_some(), "the context served answers");
            assert_eq!(b.policy.asked, 1);
            continue;
        }
        assert_eq!(answer, None, "{context:?}");
        assert!(b.events.is_empty(), "{context:?}");
        assert_eq!(b.policy.asked, 0, "{context:?}: admission is not asked");
        assert_eq!(b.endpoint.responder.pending_count(), 0, "{context:?}");
        assert_eq!(b.endpoint.upgrades.len(), 0, "{context:?}");
        assert!(b.drain(now).is_empty(), "{context:?}");
    }
}

/// Scenario: an endpoint not started is silent: it answers no first contact,
/// polls idle, and refuses every send.
#[test]
fn an_endpoint_not_started_is_silent() {
    let now = Instant::from_millis(0);
    let mut a: Peer<Mcu> = Peer::new(identity(0), [192, 0, 2, 1, 0x1f, 0x40], 1);
    let mut b: Peer<Mcu> = Peer::new(identity(1), [192, 0, 2, 2, 0x1f, 0x40], 2);
    let b_address = b.address();
    a.endpoint
        .set_hints(b_address.peer_id(), &[&b.source], now)
        .unwrap();
    let first = a.send_to(&b_address, b"hello", now).unwrap();
    b.endpoint = Endpoint::EMPTY;
    b.endpoint.serve(b"session", Access::Policy).unwrap();
    assert_eq!(b.take(&first, a.source, now), None);
    assert!(b.events.is_empty());
    assert!(b.drain(now).is_empty());
    let mut out = [0u8; 2048];
    assert_eq!(
        poll_kem(
            &mut b.endpoint,
            now,
            &mut b.policy,
            &mut b.entropy,
            &mut out
        ),
        Poll::Idle
    );
    let a_address = a.address();
    assert_eq!(
        b.endpoint.send(
            Target::Address(&a_address),
            b"session",
            b"x",
            PATH,
            now,
            &mut b.policy,
            &mut b.entropy,
            &mut out
        ),
        Err(SendError::NotStarted)
    );
    assert_eq!(
        b.endpoint.connect(
            &a_address,
            b"session",
            now,
            &mut b.policy,
            &mut b.entropy,
            &mut out
        ),
        Err(SendError::NotStarted)
    );
}

/// A start refused leaves the endpoint as it was: not started, and serving
/// none of the contexts it was given.
#[test]
fn a_start_refused_changes_nothing() {
    let mut endpoint: Endpoint<Device> = Endpoint::EMPTY;
    assert_eq!(
        endpoint.start(identity(0), &[b"a", b"b", b"c"]),
        Err(ResponderError::TooManyContexts { capacity: 2 })
    );
    assert!(endpoint.identity().is_none());
    assert!(!endpoint.serves(b"a") && !endpoint.serves(b"b"));
    assert_eq!(
        endpoint.start(identity(0), &[b"a", crate::relay::CONTEXT]),
        Err(ResponderError::RelayContext)
    );
    assert!(endpoint.identity().is_none());
    endpoint.start(identity(0), &[b"a", b"b"]).unwrap();
    assert!(endpoint.serves(b"a") && endpoint.serves(b"b"));
}

mod room;
mod signal;
mod upgrade;

// --- the initiator's address -------------------------------------------------------------

/// Scenario: a responder learns its initiator's address, and renews the keys
/// it answered once they are 150 seconds old, as their initiator renews its
/// own at 120.
#[test]
fn a_responder_that_learned_the_address_renews() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let key = (net.a.peer_id(), ctx());
    assert_eq!(
        net.b.endpoint.sessions.get(&key).unwrap().address,
        Some(net.a.address())
    );
    net.at(121);
    net.b_replies(b"not yet").unwrap();
    assert_eq!(net.b.first_contacts_sent(), 0, "the initiator renews first");
    net.at(151);
    net.b_replies(b"now").unwrap();
    assert_eq!(net.b.first_contacts_sent(), 1);
    net.b_replies(b"after").unwrap();
    assert!(
        net.a
            .events
            .contains(&Ev::Datagram(b"session".to_vec(), b"after".to_vec(), false))
    );
}

/// Scenario: an address of another identity, or of another length, is
/// ignored: the session keeps the address it had, and nothing is sent.
#[test]
fn an_address_of_another_identity_is_ignored() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let key = (net.a.peer_id(), ctx());
    net.b.endpoint.sessions.get_mut(&key).unwrap().address = None;
    let other = *identity(2).address();
    let own = net.a.address();
    for data in [&other.as_bytes()[..], &own.as_bytes()[..31]] {
        let packet = crafted(&mut net, inner::ADDRESS, data);
        let sent = net.b.sent.len();
        assert_eq!(net.deliver(true, &packet), None);
        assert_eq!(net.b.sent.len(), sent);
        assert_eq!(net.b.endpoint.sessions.get(&key).unwrap().address, None);
    }
    let packet = crafted(&mut net, inner::ADDRESS, own.as_bytes());
    assert_eq!(net.deliver(true, &packet), None);
    assert_eq!(
        net.b.endpoint.sessions.get(&key).unwrap().address,
        Some(own)
    );
}

// --- a crossing's losing side keeps its dial -----------------------------------------

impl Net {
    /// The node with the greater `PeerId` (the winner of a crossing), and
    /// whether it is A.
    fn greater_is_a(&self) -> bool {
        self.a.peer_id() > self.b.peer_id()
    }

    /// Node `a` (or B) sends `data` to the other by address, at the current
    /// instant, without settling: the first packet it produced.
    fn send_unsettled(&mut self, from_a: bool, data: &[u8]) -> Vec<u8> {
        let now = self.t();
        let (node, address) = if from_a {
            (&mut self.a, self.b.address())
        } else {
            (&mut self.b, self.a.address())
        };
        let mut out = [0u8; 2048];
        match node
            .endpoint
            .send(
                Target::Address(&address),
                b"session",
                data,
                PATH,
                now,
                &mut node.policy,
                &mut node.entropy,
                &mut out,
            )
            .unwrap()
        {
            Output::Transmit { len, .. } => {
                node.sent.push(out[..len].to_vec());
                out[..len].to_vec()
            }
            other => panic!("a first contact, got {other:?}"),
        }
    }

    fn node(&self, a: bool) -> &Node {
        if a { &self.a } else { &self.b }
    }
}

/// Scenario: a replayed opening does not cancel a dial. L, the lesser, dials
/// G with a datagram queued; before G answers, a first contact of G recorded
/// long before reaches L. L's dial goes on, G receives the datagram at once,
/// and L is told of the connection.
#[test]
fn a_replayed_opening_does_not_cancel_a_dial() {
    let mut net = Net::new();
    let g_is_a = net.greater_is_a();
    let recorded = net.send_unsettled(g_is_a, b"from g");
    net.settle_with(VecDeque::from([(g_is_a, recorded.clone())]));
    // Long after: both dormant. L dials G.
    net.at(400);
    let connected_before = Net::connections(net.node(!g_is_a));
    let l_dial = net.send_unsettled(!g_is_a, b"from l");
    // The replay reaches L first; L answers it.
    let answer = net.deliver(g_is_a, &recorded);
    let mut queue = VecDeque::from([(!g_is_a, l_dial)]);
    if let Some(answer) = answer {
        queue.push_back((!g_is_a, answer));
    }
    net.settle_with(queue);
    let g = net.node(g_is_a);
    assert!(
        g.events
            .iter()
            .any(|e| matches!(e, Ev::Datagram(_, d, _) if d.as_slice() == b"from l")),
        "G got L's datagram at once: {:?}",
        g.events
    );
    assert!(
        Net::connections(net.node(!g_is_a)) > connected_before,
        "L is told of the connection"
    );
}

/// Scenario: a crossing whose winner never confirms leaves the loser dialling.
/// G's opening reaches L while L dials it, and nothing L sends reaches G any
/// more: L's dial goes on, and ends with an event at 15 seconds, never in
/// silence.
#[test]
fn a_crossing_whose_winner_never_confirms_leaves_the_loser_dialling() {
    let mut net = Net::new();
    let g_is_a = net.greater_is_a();
    net.at(1);
    let l_dial = net.send_unsettled(!g_is_a, b"from l");
    let g_opening = net.send_unsettled(g_is_a, b"from g");
    // Nothing reaches G from here: neither L's dial nor its answer.
    if g_is_a {
        net.drop_to_a = true;
    } else {
        net.drop_to_b = true;
    }
    let _ = l_dial;
    let answer = net.deliver(g_is_a, &g_opening);
    let mut queue = VecDeque::new();
    if let Some(answer) = answer {
        queue.push_back((!g_is_a, answer));
    }
    net.settle_with(queue);
    for second in 2..=17 {
        net.at(second);
    }
    let l = net.node(!g_is_a);
    assert!(
        l.events
            .iter()
            .any(|e| matches!(e, Ev::ReopenFailed(_, DialError::NoResponse))),
        "L's dial ended with an event: {:?}",
        l.events
    );
    let attempts = l.first_contacts_sent();
    assert!(
        attempts >= 8,
        "L's dial kept its schedule: {attempts} first contacts"
    );
}

// --- the first contact's type, bound by the prologue ----------------------------------

/// Byte 1 of a first contact changed in transit, and `mac1` computed again
/// from the responder's address, as anyone on the path can.
fn retyped(packet: &[u8], kind: u8, responder: &Address) -> Vec<u8> {
    let mut packet = packet.to_vec();
    packet[1] = kind;
    let n = packet.len();
    let mac1 = crate::wire::Mac1Key::for_address(responder.as_bytes()).compute(&packet[..n - 32]);
    packet[n - 32..n - 16].copy_from_slice(&mac1);
    packet
}

/// A's first contacts produced at `now` by its polls, the others queued.
fn first_contacts_of_a(net: &mut Net, queue: &mut VecDeque<(bool, Vec<u8>)>) -> Vec<Vec<u8>> {
    let now = net.t();
    let mut caught = Vec::new();
    loop {
        let mut out = [0u8; 2048];
        match poll_kem(
            &mut net.a.endpoint,
            now,
            &mut net.a.policy,
            &mut net.a.entropy,
            &mut out,
        ) {
            Poll::Transmit { len, .. } => {
                let packet = out[..len].to_vec();
                net.a.sent.push(packet.clone());
                if crate::handshake::messages::is_first_contact_type(packet[1]) {
                    caught.push(packet);
                } else {
                    queue.push_back((true, packet));
                }
            }
            Poll::Event(event) => net.a.events.push(own(event)),
            _ => return caught,
        }
    }
}

/// Scenario: a renewal turned into an opening in transit is silent. A
/// renews at 121 s; a party on the path makes its renewal an opening, with
/// `mac1` computed again. B, which holds live keys, cannot decrypt it, sends
/// nothing and raises nothing, and both sides keep one binding.
#[test]
fn a_renewal_turned_into_an_opening_in_transit_is_silent() {
    let mut net = Net::new();
    net.a_sends(b"one").unwrap();
    let before = bindings(&net);
    let b_connections = Net::connections(&net.b);
    net.at(121);
    let now = net.t();
    let address = net.b.address();
    let mut out = [0u8; 2048];
    let output = net
        .a
        .endpoint
        .send(
            Target::Address(&address),
            b"session",
            b"two",
            PATH,
            now,
            &mut net.a.policy,
            &mut net.a.entropy,
            &mut out,
        )
        .unwrap();
    let mut queue = VecDeque::new();
    if let Output::Transmit { len, .. } = output {
        queue.push_back((true, out[..len].to_vec()));
    }
    let caught = first_contacts_of_a(&mut net, &mut queue);
    let renewal = caught
        .iter()
        .find(|p| p[1] == crate::handshake::messages::TYPE_RENEWAL)
        .expect("a renewal was sent");
    let forged = retyped(
        renewal,
        crate::handshake::messages::TYPE_INITIATION,
        &address,
    );
    assert!(net.deliver(true, &forged).is_none(), "B is silent");
    net.settle_with(queue);
    net.at(122);
    net.a_sends(b"three").unwrap();
    assert_eq!(
        Net::connections(&net.b),
        b_connections,
        "B raised no connection"
    );
    assert_eq!(bindings(&net), before, "both keep the session's binding");
    assert!(net.b_datagrams().contains(&b"three".to_vec()));
}

/// Scenario: an opening turned into a renewal in transit is silent. A's first
/// attempt arrives as a renewal; B cannot decrypt it and keeps nothing, and
/// A's next attempt, unchanged, completes the handshake.
#[test]
fn an_opening_turned_into_a_renewal_in_transit_is_silent() {
    let mut net = Net::new();
    let now = net.t();
    let address = net.b.address();
    let mut out = [0u8; 2048];
    let Output::Transmit { len, .. } = net
        .a
        .endpoint
        .send(
            Target::Address(&address),
            b"session",
            b"hello",
            PATH,
            now,
            &mut net.a.policy,
            &mut net.a.entropy,
            &mut out,
        )
        .unwrap()
    else {
        panic!("a first contact");
    };
    let opening = out[..len].to_vec();
    assert_eq!(opening[1], crate::handshake::messages::TYPE_INITIATION);
    let forged = retyped(&opening, crate::handshake::messages::TYPE_RENEWAL, &address);
    assert!(net.deliver(true, &forged).is_none(), "B is silent");
    assert_eq!(net.b.policy.asked, 0, "and asked nothing");
    for second in 1..=2 {
        net.at(second);
    }
    assert!(net.b_datagrams().contains(&b"hello".to_vec()));
    let (a, b) = bindings(&net);
    assert!(a.is_some() && a == b, "one handshake, one binding");
}

// --- freshness, end to end --------------------------------------------------------------

/// Scenario: a stale initiator's datagram is not lost. A sends under an
/// ordered epoch; A restarts with a lower epoch and sends again while B
/// remembers the newer one. B's pending handshake is stale until A confirms
/// it; the datagram arrives once, under the session's keys.
#[test]
fn a_stale_initiators_datagram_is_not_lost() {
    let mut net = Net::new();
    net.a
        .endpoint
        .identity()
        .unwrap()
        .set_boot_epoch(2_000)
        .unwrap();
    net.a_sends(b"first").unwrap();
    assert!(net.b_datagrams().contains(&b"first".to_vec()));
    // A restarts, its epoch set back, while B's session is gone.
    net.at(400);
    let source = net.a.source;
    net.a = Node::new(1, source, 900);
    net.a
        .endpoint
        .set_hints(net.b.peer_id(), &[&net.b.source], net.t())
        .unwrap();
    net.a
        .endpoint
        .identity()
        .unwrap()
        .set_boot_epoch(1_000)
        .unwrap();
    net.a_sends(b"second").unwrap();
    let delivered = net
        .b
        .events
        .iter()
        .filter(|e| matches!(e, Ev::Datagram(_, d, _) if d.as_slice() == b"second"))
        .count();
    assert_eq!(delivered, 1, "delivered once, under the keys");
}
