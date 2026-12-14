//! The upgrade between two endpoints (`PROTOCOL.md §3`): what travels under
//! the classical keys, the confirmation that erases them, the ways it fails
//! closed, and what the session keys depend on. An attacker who broke X25519
//! is played by the wire, which opens and seals under the classical keys it
//! reads from the endpoints.

use super::*;

use crate::upgrade::toy::{ToyKem, toy_encaps};
use crate::upgrade::{EK_LEN, KemRequest, OPERATION_DEADLINE, SEED_LEN, State, UpgradeError, kind};

/// One side: its endpoint, its policy, and its driver's KEM.
struct Side {
    endpoint: Endpoint<Mcu>,
    policy: Policy,
    entropy: TestEntropy,
    kem: ToyKem,
    source: [u8; 6],
    events: Vec<Ev>,
    /// Where each packet it transmitted went, and the packet.
    sent: Vec<(To, Vec<u8>)>,
    /// Whether its driver holds the KEM requests, for the test to answer.
    hold: bool,
    /// The requests held, and how many it was asked in all.
    requests: VecDeque<KemRequest>,
    asked: usize,
}

impl Side {
    fn new(key: usize, source: [u8; 6], seed: u64) -> Self {
        let mut static_seed = [0u8; SEED_LEN];
        static_seed[0] = u8::try_from(key).unwrap() + 1;
        let kem = ToyKem::new(static_seed);
        let mut endpoint = Endpoint::new(identity(key), &[b"session", b"other"]).unwrap();
        endpoint.set_pq_key(Some(kem.key_hash()));
        let pq = BoundPq::EphemeralUnauthenticated;
        Self {
            endpoint,
            policy: Policy {
                decision: Decision::Accept { psk: None, pq },
                asked: 0,
                refuse: Vec::new(),
                pq,
            },
            entropy: TestEntropy(seed),
            kem,
            source,
            events: Vec::new(),
            sent: Vec::new(),
            hold: false,
            requests: VecDeque::new(),
            asked: 0,
        }
    }

    fn peer_id(&self) -> PeerId {
        self.endpoint.identity().unwrap().peer_id()
    }

    /// Authenticates the other side as `pq` says, dialling or answering.
    fn authenticates(&mut self, pq: BoundPq) {
        self.policy.pq = pq;
        self.policy.decision = Decision::Accept { psk: None, pq };
    }

    fn connected(&self) -> bool {
        self.events.iter().any(|ev| matches!(ev, Ev::Connected(_)))
    }

    fn datagrams(&self) -> Vec<Vec<u8>> {
        self.events
            .iter()
            .filter_map(|ev| match ev {
                Ev::Datagram(_, data, _) => Some(data.clone()),
                _ => None,
            })
            .collect()
    }

    /// The classical keys of its upgrade with `peer` in `session`, while
    /// it runs.
    fn classical(&mut self, peer: PeerId) -> Option<&mut KeyPair<<Mcu as Config>::ReplayWindow>> {
        match self.endpoint.upgrades.get_mut(&(peer, ctx())) {
            Some(Maybe::Some(upgrade)) => Some(&mut upgrade.classical),
            _ => None,
        }
    }

    /// `packet`, sent by this side to `peer`, opened under the classical keys:
    /// its inner type and data.
    fn open_sent(&mut self, peer: PeerId, packet: &[u8]) -> Option<(u8, Vec<u8>)> {
        let pair = self.classical(peer)?;
        let mut copy = packet.to_vec();
        let opened = transport::open(&pair.send, &mut copy).ok()?;
        Some((opened.inner_type, opened.data.to_vec()))
    }

    /// A packet sealed under the classical keys as if this side sent it.
    fn forge(&mut self, peer: PeerId, inner_type: u8, data: &[u8]) -> Vec<u8> {
        let pair = self.classical(peer).unwrap();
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
}

/// What the wire does with a packet towards B (`true`) or A: the packets it
/// delivers in its place.
type Wire<'w> = &'w mut dyn FnMut(&mut Pair, bool, Vec<u8>) -> Vec<Vec<u8>>;

/// A wire that delivers everything as sent.
fn clean(_: &mut Pair, _: bool, packet: Vec<u8>) -> Vec<Vec<u8>> {
    vec![packet]
}

/// Two sides, A the initiator, and the time.
struct Pair {
    a: Side,
    b: Side,
    now: u64,
}

impl Pair {
    fn new() -> Self {
        let mut pair = Self {
            a: Side::new(1, [10, 0, 0, 1, 0, 1], 100),
            b: Side::new(0, [10, 0, 0, 2, 0, 2], 200),
            now: 0,
        };
        let (a, b) = (pair.a.peer_id(), pair.b.peer_id());
        let (a_source, b_source) = (pair.a.source, pair.b.source);
        let now = pair.t();
        pair.a.endpoint.set_hints(b, &[&b_source], now).unwrap();
        pair.b.endpoint.set_hints(a, &[&a_source], now).unwrap();
        pair
    }

    fn t(&self) -> Instant {
        Instant::from_millis(self.now)
    }

    /// The two sides' ids: A's, then B's.
    fn ids(&self) -> (PeerId, PeerId) {
        (self.a.peer_id(), self.b.peer_id())
    }

    fn poll(&mut self, a: bool, queue: &mut VecDeque<(bool, Vec<u8>)>) -> bool {
        let now = self.t();
        let side = if a { &mut self.a } else { &mut self.b };
        let mut moved = false;
        loop {
            let mut out = [0u8; 2048];
            let polled = if side.hold {
                side.endpoint
                    .poll(now, &mut side.policy, &mut side.entropy, &mut out)
            } else {
                side.kem.poll(
                    &mut side.endpoint,
                    now,
                    &mut side.policy,
                    &mut side.entropy,
                    &mut out,
                )
            };
            match polled {
                Poll::Kem(request) => {
                    side.asked += 1;
                    side.requests.push_back(request);
                    moved = true;
                }
                Poll::Transmit { to, len } => {
                    side.sent.push((to, out[..len].to_vec()));
                    queue.push_back((a, out[..len].to_vec()));
                    moved = true;
                }
                Poll::Event(event) => {
                    side.events.push(own(event));
                    moved = true;
                }
                Poll::OpenRelayLink | Poll::CloseRelayLink => panic!("no relay here"),
                Poll::Wait(_) | Poll::Idle => return moved,
            }
        }
    }

    fn deliver(&mut self, to_b: bool, packet: &[u8]) -> Option<Vec<u8>> {
        let now = self.t();
        let (side, from) = if to_b {
            (&mut self.b, self.a.source)
        } else {
            (&mut self.a, self.b.source)
        };
        let mut buffer = packet.to_vec();
        let mut out = [0u8; 2048];
        match side.endpoint.handle_packet(
            &mut buffer,
            Source::Direct(&from),
            now,
            &mut side.policy,
            &mut side.entropy,
            &mut out,
        ) {
            Output::Transmit { to, len } => {
                side.sent.push((to, out[..len].to_vec()));
                Some(out[..len].to_vec())
            }
            Output::Event(event) => {
                side.events.push(own(event));
                None
            }
            Output::Nothing => None,
        }
    }

    /// Polls and carries packets through `wire` until nothing moves. Each
    /// side is polled after each packet it handles, as a driver does: the
    /// operation an object waits for runs before the next object arrives.
    fn run(&mut self, mut queue: VecDeque<(bool, Vec<u8>)>, wire: Wire) {
        for _ in 0..1000 {
            let mut moved = self.poll(true, &mut queue);
            moved |= self.poll(false, &mut queue);
            while let Some((from_a, packet)) = queue.pop_front() {
                moved = true;
                for packet in wire(self, from_a, packet) {
                    if let Some(answer) = self.deliver(from_a, &packet) {
                        queue.push_back((!from_a, answer));
                    }
                    self.poll(!from_a, &mut queue);
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the pair never settled");
    }

    /// A sends `data` to B by address in `context`, through `wire`.
    fn a_sends_in(&mut self, context: &[u8], data: &[u8], wire: Wire) {
        let now = self.t();
        let address = *self.b.endpoint.identity().unwrap().address();
        let mut out = [0u8; 2048];
        let output = self
            .a
            .endpoint
            .send(
                Target::Address(&address),
                context,
                data,
                PATH,
                now,
                &mut self.a.policy,
                &mut self.a.entropy,
                &mut out,
            )
            .unwrap();
        let mut queue = VecDeque::new();
        if let Output::Transmit { to, len } = output {
            self.a.sent.push((to, out[..len].to_vec()));
            queue.push_back((true, out[..len].to_vec()));
        }
        self.run(queue, wire);
    }

    fn a_sends(&mut self, data: &[u8], wire: Wire) {
        self.a_sends_in(b"session", data, wire);
    }

    /// Answers `request`, held by A or B, as its driver would between two
    /// calls, and lets the pair settle.
    fn answer(&mut self, a: bool, request: KemRequest) {
        let now = self.t();
        let side = if a { &mut self.a } else { &mut self.b };
        let before = side.kem.operations;
        let mut out = [0u8; 2048];
        let output = side.kem.run(
            &mut side.endpoint,
            &request,
            now,
            &mut side.policy,
            &mut side.entropy,
            &mut out,
        );
        assert_eq!(side.kem.operations, before + 1, "one operation, here");
        let mut queue = VecDeque::new();
        match output {
            Output::Transmit { to, len } => {
                side.sent.push((to, out[..len].to_vec()));
                queue.push_back((a, out[..len].to_vec()));
            }
            Output::Event(event) => side.events.push(own(event)),
            Output::Nothing => {}
        }
        self.run(queue, &mut clean);
    }

    /// Answers every request A or B holds, in order, those it asks meanwhile
    /// included.
    fn answer_all(&mut self, a: bool) {
        loop {
            let side = if a { &mut self.a } else { &mut self.b };
            let Some(request) = side.requests.pop_front() else {
                return;
            };
            self.answer(a, request);
        }
    }

    /// Moves to `millis` and lets the pair settle.
    fn at(&mut self, millis: u64, wire: Wire) {
        self.now = millis;
        self.run(VecDeque::new(), wire);
    }

    /// The binding A and B agree on in `context`, asserted equal.
    fn binding(&self, context: &[u8]) -> ChannelBinding {
        let (a, b) = self.ids();
        let at_a = self.a.endpoint.channel_binding(&b, context).unwrap();
        let at_b = self.b.endpoint.channel_binding(&a, context).unwrap();
        assert_eq!(at_a, at_b, "both ends hold one binding");
        at_a
    }
}

/// The sender and the receiver of a packet towards B (`to_b`) or A.
fn ends(pair: &mut Pair, to_b: bool) -> (&mut Side, PeerId) {
    let (a, b) = pair.ids();
    if to_b {
        (&mut pair.a, b)
    } else {
        (&mut pair.b, a)
    }
}

/// The upgrade object in `packet` under the classical keys: its kind and
/// bytes.
fn object(sender: &mut Side, receiver: PeerId, packet: &[u8]) -> Option<(u8, Vec<u8>)> {
    match sender.open_sent(receiver, packet)? {
        (inner::UPGRADE_OBJECT, data) => Some((data[0], data[1..].to_vec())),
        _ => None,
    }
}

/// Scenario: nothing but the upgrade travels under the classical keys. A
/// datagram sent before the upgrade completes waits, and leaves under the
/// session keys.
#[test]
fn nothing_but_the_upgrade_travels_under_the_classical_keys() {
    let mut pair = Pair::new();
    let mut seen = Vec::new();
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((inner_type, _)) = sender.open_sent(receiver, &packet) {
            seen.push((to_b, inner_type));
        }
        vec![packet]
    });
    assert!(seen.iter().any(|(to_b, _)| *to_b) && seen.iter().any(|(to_b, _)| !*to_b));
    assert!(
        seen.iter()
            .all(|(_, t)| matches!(*t, inner::UPGRADE_OBJECT | inner::UPGRADE_STATE)),
        "{seen:?}"
    );
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
}

/// Scenario: a packet of another type under the classical keys is dropped,
/// and the upgrade goes on.
#[test]
fn a_packet_of_another_type_under_the_classical_keys_is_dropped() {
    let mut pair = Pair::new();
    let mut forged = 0;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        // Alongside each side's state, a datagram and a keepalive.
        if let Some((inner::UPGRADE_STATE, _)) = sender.open_sent(receiver, &packet) {
            forged += 1;
            let datagram = sender.forge(receiver, inner::DATAGRAM, b"forged");
            let keepalive = sender.forge(receiver, inner::KEEPALIVE, &[]);
            return vec![datagram, keepalive, packet];
        }
        vec![packet]
    });
    assert_eq!(forged, 2);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.datagrams().is_empty());
    assert!(pair.a.connected() && pair.b.connected());
}

/// Scenario: forged candidates under the classical keys move no path. The
/// attacker's candidates and address, sealed under the classical keys,
/// leave no candidate, no probe to its host, and the address unchanged.
#[test]
fn forged_candidates_under_the_classical_keys_move_no_path() {
    let mut pair = Pair::new();
    let host = "192.0.2.9:9";
    let list = candidates(1, &[host]);
    let impostor = *identity(3).address();
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((inner::UPGRADE_STATE, _)) = sender.open_sent(receiver, &packet) {
            let candidates = sender.forge(receiver, inner::CANDIDATES, &list);
            let address = sender.forge(receiver, inner::ADDRESS, impostor.as_bytes());
            return vec![candidates, address, packet];
        }
        vec![packet]
    });
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    let (a, b) = pair.ids();
    assert!(!listed(&pair.b.endpoint, &a).contains(&addr(host)));
    assert!(!listed(&pair.a.endpoint, &b).contains(&addr(host)));
    let attacker = SourceKey::from_ip(addr(host));
    for side in [&pair.a, &pair.b] {
        assert!(
            side.sent
                .iter()
                .all(|(to, _)| !matches!(to, To::Direct(key) if *key == attacker)),
            "nothing goes to the attacker's host"
        );
    }
    let session = pair.b.endpoint.sessions.get(&(a, ctx())).unwrap();
    assert_eq!(
        session.address,
        Some(*pair.a.endpoint.identity().unwrap().address())
    );
}

/// Scenario: confirmation erases the classical keys. A close sealed under
/// each side's classical keys during the upgrade, delivered once the
/// session keys are in use, no longer opens.
#[test]
fn confirmation_erases_the_classical_keys() {
    let mut pair = Pair::new();
    let mut late = Vec::new();
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((inner::UPGRADE_STATE, _)) = sender.open_sent(receiver, &packet) {
            let close = sender.forge(receiver, inner::CLOSE, &0x0123u16.to_le_bytes());
            late.push((to_b, close));
        }
        vec![packet]
    });
    assert_eq!(late.len(), 2);
    assert!(pair.a.connected() && pair.b.connected());
    let (a, b) = pair.ids();
    assert!(pair.a.endpoint.upgrades.get(&(b, ctx())).is_none());
    assert!(pair.b.endpoint.upgrades.get(&(a, ctx())).is_none());
    for (to_b, close) in late {
        assert_eq!(pair.deliver(to_b, &close), None);
    }
    pair.at(1000, &mut clean);
    let now = pair.t();
    assert!(pair.a.endpoint.is_live(&b, b"session", now));
    assert!(pair.b.endpoint.is_live(&a, b"session", now));
    for side in [&pair.a, &pair.b] {
        assert!(!side.events.iter().any(|ev| matches!(ev, Ev::Closed(..))));
    }
}

/// Scenario: a retransmitted object is dropped, and the upgrade goes on.
#[test]
fn a_retransmitted_object_is_dropped() {
    let mut pair = Pair::new();
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((sent, bytes)) = object(sender, receiver, &packet) {
            let mut data = vec![sent];
            data.extend_from_slice(&bytes);
            let again = sender.forge(receiver, inner::UPGRADE_OBJECT, &data);
            return vec![packet, again];
        }
        vec![packet]
    });
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
}

/// Scenario: a second, different object closes the session. B closes at
/// once, A's dial fails with the close, and nothing is delivered.
#[test]
fn a_second_different_object_closes_the_session() {
    let mut pair = Pair::new();
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((kind::EPHEMERAL_KEY, mut bytes)) = object(sender, receiver, &packet) {
            bytes[0] ^= 1;
            let mut data = vec![kind::EPHEMERAL_KEY];
            data.extend_from_slice(&bytes);
            let other = sender.forge(receiver, inner::UPGRADE_OBJECT, &data);
            return vec![packet, other];
        }
        vec![packet]
    });
    assert!(pair.b.events.is_empty(), "{:?}", pair.b.events);
    assert_eq!(
        pair.a.events,
        [Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::Closed(CLOSE_UPGRADE_FAILED))
        )]
    );
}

/// Scenario: a wrong static key closes the session. A expects another key
/// than B's: it closes, sends no data, and its dial fails on the key.
#[test]
fn a_wrong_static_key_closes_the_session() {
    let mut pair = Pair::new();
    pair.a.authenticates(BoundPq::ExpectedHash([9; 32]));
    pair.a_sends(b"hello", &mut clean);
    assert_eq!(
        pair.a.events,
        [Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::KeyMismatch)
        )]
    );
    assert!(pair.b.events.is_empty(), "{:?}", pair.b.events);
    let b = pair.b.peer_id();
    assert!(
        pair.a
            .endpoint
            .sessions
            .get(&(b, ctx()))
            .is_none_or(|session| session.current.is_none())
    );
}

/// Scenario: a peer that withholds its static key is closed. A asks for
/// B's key; the attacker drops it and takes it out of B's state.
#[test]
fn a_peer_that_withholds_its_static_key_is_closed() {
    let mut pair = Pair::new();
    pair.a.authenticates(BoundPq::VerifyUpperLayer);
    pair.a.kem.cache = false;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        if to_b {
            return vec![packet];
        }
        let (sender, receiver) = ends(pair, to_b);
        match sender.open_sent(receiver, &packet) {
            Some((inner::UPGRADE_OBJECT, data)) if data[0] == kind::RESPONDER_STATIC_KEY => {
                vec![]
            }
            Some((inner::UPGRADE_STATE, data)) => {
                let mut state = State::decode(&data).unwrap();
                state.sent &= !0b010;
                vec![sender.forge(receiver, inner::UPGRADE_STATE, &state.encode())]
            }
            _ => vec![packet],
        }
    });
    assert_eq!(
        pair.a.events,
        [Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::KeyWithheld)
        )]
    );
    assert!(pair.b.datagrams().is_empty());
    assert!(!pair.b.connected());
}

/// Scenario: different policies still agree. A pins B's key, B leaves A's to
/// the application: one binding, and each exposes the key it checked.
#[test]
fn different_policies_still_agree() {
    let mut pair = Pair::new();
    let (a_hash, b_hash) = (pair.a.kem.key_hash(), pair.b.kem.key_hash());
    pair.a.authenticates(BoundPq::ExpectedHash(b_hash));
    pair.b.authenticates(BoundPq::VerifyUpperLayer);
    pair.a_sends(b"hello", &mut clean);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
    let _ = pair.binding(b"session");
    let (a, b) = pair.ids();
    assert_eq!(pair.a.endpoint.peer_pq_hash(&b, b"session"), Some(b_hash));
    assert_eq!(pair.b.endpoint.peer_pq_hash(&a, b"session"), Some(a_hash));
}

/// An opening in which both sides authenticate the other, with every static
/// key cached or none: its binding, and how many keys crossed.
fn opening(cached: bool) -> (ChannelBinding, usize) {
    let mut pair = Pair::new();
    pair.a.authenticates(BoundPq::VerifyUpperLayer);
    pair.b.authenticates(BoundPq::VerifyUpperLayer);
    if cached {
        let (a, b) = pair.ids();
        let (a_key, b_key) = (pair.a.kem.key(), pair.b.kem.key());
        pair.a.kem.hold_for(b, &b_key);
        pair.b.kem.hold_for(a, &a_key);
    } else {
        pair.a.kem.cache = false;
        pair.b.kem.cache = false;
    }
    let mut keys = 0;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((sent, bytes)) = object(sender, receiver, &packet)
            && matches!(
                sent,
                kind::INITIATOR_STATIC_KEY | kind::RESPONDER_STATIC_KEY
            )
        {
            assert_eq!(bytes.len(), EK_LEN);
            keys += 1;
        }
        vec![packet]
    });
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    (pair.binding(b"session"), keys)
}

/// Scenario: a cold cache derives the same keys. The same opening with the
/// static keys cached, and asked for and sent, gives one binding.
#[test]
fn a_cold_cache_derives_the_same_keys() {
    let (warm, warm_keys) = opening(true);
    let (cold, cold_keys) = opening(false);
    assert_eq!((warm_keys, cold_keys), (0, 2));
    assert_eq!(warm, cold);
}

/// The binding of an opening by A in `context`, from the same seeds.
fn binding_in(context: &[u8]) -> ChannelBinding {
    let mut pair = Pair::new();
    pair.a_sends_in(context, b"hello", &mut clean);
    assert!(pair.a.connected());
    pair.binding(context)
}

/// Scenario: another context gives other keys; the same one, the same.
#[test]
fn another_context_gives_other_keys() {
    assert_eq!(binding_in(b"session"), binding_in(b"session"));
    assert_ne!(binding_in(b"session"), binding_in(b"other"));
}

/// The upgrade's deadline has passed for both sides.
const PAST_THE_DEADLINE: u64 = 16_000;

/// After keys that do not agree: A's dial failed for want of a
/// confirmation, B never opened, and no data crossed.
fn assert_diverged(pair: &mut Pair) {
    assert!(!pair.a.connected() && !pair.b.connected());
    assert!(pair.b.datagrams().is_empty());
    pair.at(PAST_THE_DEADLINE, &mut clean);
    assert_eq!(
        pair.a.events,
        [Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::NoCompletion)
        )]
    );
    assert!(pair.b.events.is_empty(), "{:?}", pair.b.events);
    let (a, b) = pair.ids();
    assert!(pair.a.endpoint.upgrades.get(&(b, ctx())).is_none());
    assert!(pair.b.endpoint.upgrades.get(&(a, ctx())).is_none());
    assert!(
        pair.a
            .endpoint
            .sessions
            .get(&(b, ctx()))
            .is_none_or(|session| session.current.is_none())
    );
}

/// Scenario: a removed object makes the keys diverge. The attacker drops
/// A's ciphertext to B's static key and takes it out of A's state.
#[test]
fn a_removed_object_makes_the_keys_diverge() {
    let mut pair = Pair::new();
    let b_hash = pair.b.kem.key_hash();
    let b_key = pair.b.kem.key();
    pair.a.kem.hold(&b_key);
    pair.a.authenticates(BoundPq::ExpectedHash(b_hash));
    let mut removed = false;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        if !to_b {
            return vec![packet];
        }
        let (sender, receiver) = ends(pair, to_b);
        match sender.open_sent(receiver, &packet) {
            Some((inner::UPGRADE_OBJECT, data)) if data[0] == kind::TO_RESPONDER_STATIC => {
                removed = true;
                vec![]
            }
            Some((inner::UPGRADE_STATE, data)) => {
                let mut state = State::decode(&data).unwrap();
                state.sent &= !0b100;
                vec![sender.forge(receiver, inner::UPGRADE_STATE, &state.encode())]
            }
            _ => vec![packet],
        }
    });
    assert!(removed);
    assert_diverged(&mut pair);
}

/// Scenario: a replaced object makes the keys diverge. The attacker puts its
/// own ciphertext to A's ephemeral key in place of B's.
#[test]
fn a_replaced_object_makes_the_keys_diverge() {
    let mut pair = Pair::new();
    let mut ephemeral = None;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        match object(sender, receiver, &packet) {
            Some((kind::EPHEMERAL_KEY, bytes)) => {
                ephemeral = Some(<[u8; EK_LEN]>::try_from(&bytes[..]).unwrap());
                vec![packet]
            }
            Some((kind::TO_EPHEMERAL, _)) => {
                let (ct, _) = toy_encaps(&ephemeral.unwrap(), &[7; 32]);
                let mut data = vec![kind::TO_EPHEMERAL];
                data.extend_from_slice(&ct);
                vec![sender.forge(receiver, inner::UPGRADE_OBJECT, &data)]
            }
            _ => vec![packet],
        }
    });
    assert!(ephemeral.is_some());
    assert_diverged(&mut pair);
}

/// Scenario: a forged request for the static key does not split the keys.
/// The attacker asks B for its key in A's state, and drops the key B sends
/// towards A, which holds it cached.
#[test]
fn a_forged_request_for_the_static_key_does_not_split_the_keys() {
    let mut pair = Pair::new();
    let b = pair.b.peer_id();
    let (b_key, b_hash) = (pair.b.kem.key(), pair.b.kem.key_hash());
    pair.a.kem.hold_for(b, &b_key);
    pair.a.authenticates(BoundPq::ExpectedHash(b_hash));
    let (mut asked, mut dropped) = (false, false);
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        match sender.open_sent(receiver, &packet) {
            Some((inner::UPGRADE_STATE, data)) if to_b => {
                let mut state = State::decode(&data).unwrap();
                state.flags |= crate::upgrade::NEED_STATIC;
                asked = true;
                vec![sender.forge(receiver, inner::UPGRADE_STATE, &state.encode())]
            }
            Some((inner::UPGRADE_OBJECT, data)) if data[0] == kind::RESPONDER_STATIC_KEY => {
                dropped = true;
                vec![]
            }
            _ => vec![packet],
        }
    });
    assert!(asked && dropped);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
    let _ = pair.binding(b"session");
    assert_eq!(pair.a.endpoint.peer_pq_hash(&b, b"session"), Some(b_hash));
}

/// The binding of an opening whose KEM requests are all answered at once.
fn binding_answered_at_once() -> ChannelBinding {
    let mut pair = Pair::new();
    pair.a_sends(b"hello", &mut clean);
    pair.binding(b"session")
}

/// Scenario: a request answered late still completes. B's driver answers its
/// operation two seconds on: the upgrade completes with the keys it has
/// when answered at once.
#[test]
fn a_request_answered_late_still_completes() {
    let mut pair = Pair::new();
    pair.b.hold = true;
    pair.a_sends(b"hello", &mut clean);
    assert_eq!(pair.b.requests.len(), 1);
    assert!(!pair.a.connected());
    pair.at(2000, &mut clean);
    pair.b.hold = false;
    pair.answer_all(false);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
    assert_eq!(pair.binding(b"session"), binding_answered_at_once());
}

/// Scenario: requests answered out of order complete. Two upgrades wait on
/// B's driver, which answers the second first.
#[test]
fn requests_answered_out_of_order_complete() {
    let mut pair = Pair::new();
    pair.b.hold = true;
    pair.a_sends_in(b"session", b"one", &mut clean);
    pair.a_sends_in(b"other", b"two", &mut clean);
    assert_eq!(pair.b.requests.len(), 2);
    let first = pair.b.requests.pop_front().unwrap();
    let second = pair.b.requests.pop_front().unwrap();
    pair.b.hold = false;
    pair.answer(false, second);
    pair.answer(false, first);
    pair.answer_all(false);
    let mut got = pair.b.datagrams();
    got.sort();
    assert_eq!(got, [b"one".to_vec(), b"two".to_vec()]);
    let _ = pair.binding(b"session");
    let _ = pair.binding(b"other");
}

/// Scenario: a request never answered fails the upgrade at 5 s. B closes, A's
/// dial fails with the close, and an answer that comes after changes
/// nothing.
#[test]
fn a_request_never_answered_fails_at_5_s() {
    let mut pair = Pair::new();
    pair.b.hold = true;
    pair.a_sends(b"hello", &mut clean);
    let request = pair.b.requests.pop_front().unwrap();
    let due = u64::try_from(OPERATION_DEADLINE.as_millis()).unwrap();
    pair.at(due - 1, &mut clean);
    assert!(pair.a.events.is_empty());
    pair.at(due, &mut clean);
    assert_eq!(
        pair.a.events,
        [Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::Closed(CLOSE_UPGRADE_FAILED))
        )]
    );
    let a = pair.a.peer_id();
    assert!(pair.b.endpoint.upgrades.get(&(a, ctx())).is_none());
    pair.answer(false, request);
    assert!(pair.b.events.is_empty(), "{:?}", pair.b.events);
    assert!(pair.b.datagrams().is_empty());
}

/// Scenario: no call of the core runs the KEM. Both drivers hold every
/// request and run it between the core's calls: the operations run are
/// exactly the requests answered, and the session opens. (Ephemeral only:
/// with static keys, an object that arrives while the upgrade's slot waits
/// on a held operation is dropped, for the peer to send again.)
#[test]
fn no_call_of_the_core_runs_the_kem() {
    let mut pair = Pair::new();
    pair.a.hold = true;
    pair.b.hold = true;
    pair.a_sends(b"hello", &mut clean);
    while !(pair.a.requests.is_empty() && pair.b.requests.is_empty()) {
        pair.answer_all(true);
        pair.answer_all(false);
    }
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
    for side in [&pair.a, &pair.b] {
        assert!(side.asked > 0);
        assert_eq!(side.kem.operations, side.asked);
    }
}
