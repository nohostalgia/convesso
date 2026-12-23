//! The upgrade between two endpoints (`PROTOCOL.md §3`): what travels under
//! the classical keys, the confirmation that erases them, the ways it fails
//! closed, and what the session keys depend on. An attacker who broke X25519
//! is played by the wire, which opens and seals under the classical keys it
//! reads from the endpoints.

use super::*;

use crate::upgrade::toy::{ToyKem, toy_encaps};
use crate::upgrade::{
    CIPHERTEXT_PACKET_LEN, EK_LEN, KEY_PACKET_LEN, KemRequest, OPERATION_DEADLINE, SEED_LEN,
    STATE_LEN, State, UpgradeError, kind,
};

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
    /// When it next has something to do, as its last poll said.
    wake: Option<u64>,
    /// How long each KEM operation takes it, in [`Pair::run_for`]: while one
    /// runs, the side handles nothing else, as a board's runner.
    kem_delay: u64,
    /// The operation it runs, and when it ends.
    computing: Option<(u64, KemRequest)>,
    /// When it was told it is connected, in [`Pair::run_for`].
    connected_at: Option<u64>,
    /// Whether its application vouches for each session that waits for it,
    /// having verified its binding, as an application under
    /// `VerifyUpperLayer` does: at each poll.
    vouches: bool,
    /// How long a frame takes its relay's TCP link, when the test models
    /// the link; and until when the link is busy.
    link_frame: u64,
    link_busy_until: u64,
    /// When each upgrade packet it sent on the link left, and its length.
    on_link: Vec<(u64, usize)>,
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
            wake: None,
            kem_delay: 0,
            computing: None,
            connected_at: None,
            vouches: true,
            link_frame: 0,
            link_busy_until: 0,
            on_link: Vec::new(),
        }
    }

    fn peer_id(&self) -> PeerId {
        self.endpoint.identity().unwrap().peer_id()
    }

    /// Vouches, at `now`, for each session that waits for a vouch, with its
    /// binding, when its application does.
    fn vouch_all(&mut self, now: Instant) {
        if self.vouches {
            super::vouch_waiting(&mut self.endpoint, now);
        }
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

    /// A packet of `len` bytes to `to` at `now`, on a modelled link: an
    /// upgrade packet never leaves while the link is busy, and each frame
    /// makes it busy for [`Self::link_frame`], the driver telling the core.
    fn link(&mut self, to: To, len: usize, now: u64) {
        if self.link_frame == 0 || !matches!(to, To::Relay(RelayPath::Tcp | RelayPath::Both)) {
            return;
        }
        let upgrade = [KEY_PACKET_LEN, CIPHERTEXT_PACKET_LEN, OVERHEAD + STATE_LEN].contains(&len);
        if upgrade {
            assert!(
                now >= self.link_busy_until,
                "an upgrade packet on a busy link at {now}"
            );
            self.on_link.push((now, len));
        }
        self.link_busy_until = now + self.link_frame;
        self.endpoint.set_link_ready(false);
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
    /// The packets on the wire in [`Self::run_for`], kept from one call to
    /// the next: when each arrives, whether A sent it, and the packet.
    flying: Vec<(u64, bool, Vec<u8>)>,
}

impl Pair {
    fn new() -> Self {
        let mut pair = Self {
            a: Side::new(1, [10, 0, 0, 1, 0, 1], 100),
            b: Side::new(0, [10, 0, 0, 2, 0, 2], 200),
            now: 0,
            flying: Vec::new(),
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
        side.vouch_all(now);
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
                    side.link(to, len, now.as_millis());
                    side.sent.push((to, out[..len].to_vec()));
                    if to != To::RelayKeepAlive {
                        queue.push_back((a, out[..len].to_vec()));
                    }
                    moved = true;
                }
                Poll::Event(event) => {
                    side.events.push(own(event));
                    moved = true;
                }
                Poll::OpenRelayLink => {
                    side.endpoint.relay_link_opened(now);
                    moved = true;
                }
                Poll::CloseRelayLink => moved = true,
                Poll::Wait(deadline) => {
                    side.wake = Some(deadline.as_millis());
                    return moved;
                }
                Poll::Idle => {
                    side.wake = None;
                    return moved;
                }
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
        let queue = self.a_dials(context, data);
        self.run(queue, wire);
    }

    /// A sends `data` to B in virtual time, as [`Self::run_for`] runs it, up
    /// to `until`.
    fn a_sends_for(&mut self, data: &[u8], latency: u64, until: u64, wire: Wire) {
        let queue = self.a_dials(b"session", data);
        self.run_for(queue, latency, until, wire);
    }

    fn a_sends(&mut self, data: &[u8], wire: Wire) {
        self.a_sends_in(b"session", data, wire);
    }

    /// Answers `request`, held by A or B, as its driver would between two
    /// calls, and lets the pair settle.
    fn answer(&mut self, a: bool, request: KemRequest) {
        let mut queue = VecDeque::new();
        self.answer_into(a, &request, &mut queue);
        self.run(queue, &mut clean);
    }

    /// Answers `request`, held by A or B: what it sends goes into `queue`.
    fn answer_into(
        &mut self,
        a: bool,
        request: &KemRequest,
        queue: &mut VecDeque<(bool, Vec<u8>)>,
    ) {
        let now = self.t();
        let side = if a { &mut self.a } else { &mut self.b };
        let before = side.kem.operations;
        let mut out = [0u8; 2048];
        let output = side.kem.run(
            &mut side.endpoint,
            request,
            now,
            &mut side.policy,
            &mut side.entropy,
            &mut out,
        );
        assert_eq!(side.kem.operations, before + 1, "one operation, here");
        match output {
            Output::Transmit { to, len } => {
                side.sent.push((to, out[..len].to_vec()));
                queue.push_back((a, out[..len].to_vec()));
            }
            Output::Event(event) => side.events.push(own(event)),
            Output::Nothing => {}
        }
    }

    fn side(&mut self, a: bool) -> &mut Side {
        if a { &mut self.a } else { &mut self.b }
    }

    /// Polls a side that runs no operation, and starts the next one it
    /// holds, when its operations take time.
    fn poll_timed(&mut self, a: bool, queue: &mut VecDeque<(bool, Vec<u8>)>) {
        let now = self.now;
        if self.side(a).computing.is_some() {
            return;
        }
        self.poll(a, queue);
        let side = self.side(a);
        if side.connected_at.is_none() && side.connected() {
            side.connected_at = Some(now);
        }
        if let Some(request) = side.requests.pop_front() {
            side.computing = Some((now + side.kem_delay, request));
        }
    }

    /// Runs the pair in virtual time up to `until`: each packet takes
    /// `latency` on the wire, through `wire`, and each side with a
    /// [`Side::kem_delay`] runs its operations one at a time, handling
    /// nothing meanwhile. Time moves to the next arrival, the next end of an
    /// operation, or the next deadline of either side.
    fn run_for(
        &mut self,
        mut queue: VecDeque<(bool, Vec<u8>)>,
        latency: u64,
        until: u64,
        wire: Wire,
    ) {
        let mut flying = core::mem::take(&mut self.flying);
        loop {
            for a in [true, false] {
                let now = self.now;
                let side = self.side(a);
                if side.link_frame > 0 && side.link_busy_until <= now {
                    side.endpoint.set_link_ready(true);
                }
                if let Some((done, request)) = self.side(a).computing
                    && done <= self.now
                {
                    self.side(a).computing = None;
                    self.answer_into(a, &request, &mut queue);
                }
                self.poll_timed(a, &mut queue);
            }
            if let Some((from_a, packet)) = queue.pop_front() {
                for packet in wire(self, from_a, packet) {
                    flying.push((self.now + latency, from_a, packet));
                }
                continue;
            }
            // The first packet that has arrived, at a side free to take it.
            let now = self.now;
            let (a_busy, b_busy) = (self.a.computing.is_some(), self.b.computing.is_some());
            let arrived = flying
                .iter()
                .position(|(at, from_a, _)| *at <= now && !(if *from_a { b_busy } else { a_busy }));
            if let Some(at) = arrived {
                let (_, from_a, packet) = flying.remove(at);
                if let Some(answer) = self.deliver(from_a, &packet) {
                    queue.push_back((!from_a, answer));
                }
                self.poll_timed(!from_a, &mut queue);
                continue;
            }
            let next = flying
                .iter()
                .map(|(at, ..)| *at)
                .chain(self.a.computing.map(|(done, _)| done))
                .chain(self.b.computing.map(|(done, _)| done))
                .chain(self.a.wake)
                .chain(self.b.wake)
                .chain([self.a.link_busy_until, self.b.link_busy_until])
                .filter(|&at| at > now)
                .min();
            match next {
                Some(next) if next <= until => self.now = next,
                _ => {
                    self.now = until;
                    self.flying = flying;
                    return;
                }
            }
        }
    }

    /// The first packet of A's dial to B, to send `data` in `context`.
    fn a_dials(&mut self, context: &[u8], data: &[u8]) -> VecDeque<(bool, Vec<u8>)> {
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
        queue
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
    // The datagram that waited is gone with the dial: a later opening
    // carries only what is sent then.
    pair.a.authenticates(BoundPq::EphemeralUnauthenticated);
    pair.now = 1_000;
    pair.a_sends(b"later", &mut clean);
    assert_eq!(pair.b.datagrams(), [b"later".to_vec()]);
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

/// Scenario: an object handled asks for a poll. Each upgrade object a side
/// handles marks its upgrades changed, and the poll that follows, finding
/// nothing more to do, clears the mark: a driver handing it several packets
/// between polls knows when to poll first.
#[test]
fn an_object_handled_asks_for_a_poll() {
    let mut pair = Pair::new();
    let mut queue = pair.a_dials(b"session", b"hello");
    let mut objects = 0;
    for _ in 0..1000 {
        pair.poll(true, &mut queue);
        pair.poll(false, &mut queue);
        let Some((to_b, packet)) = queue.pop_front() else {
            break;
        };
        let (sender, receiver) = ends(&mut pair, to_b);
        let is_object = object(sender, receiver, &packet).is_some();
        if let Some(answer) = pair.deliver(to_b, &packet) {
            queue.push_back((!to_b, answer));
        }
        if is_object {
            objects += 1;
            assert!(pair.side(!to_b).endpoint.upgrades_changed());
        }
        pair.poll(!to_b, &mut queue);
        assert!(!pair.side(!to_b).endpoint.upgrades_changed());
    }
    assert!(objects > 0);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
}

/// Each upgrade object that went on the wire: towards B or A, its kind and
/// its bytes.
type Objects = Vec<(bool, u8, Vec<u8>)>;

/// The copies of `kind` among `objects`.
fn copies(objects: &Objects, sent: u8) -> Vec<Vec<u8>> {
    objects
        .iter()
        .filter(|(_, k, _)| *k == sent)
        .map(|(_, _, bytes)| bytes.clone())
        .collect()
}

/// How many copies of each kind crossed, in the order of the kinds.
fn counts(objects: &Objects) -> [usize; 4] {
    [
        kind::EPHEMERAL_KEY,
        kind::TO_RESPONDER_STATIC,
        kind::TO_EPHEMERAL,
        kind::TO_INITIATOR_STATIC,
    ]
    .map(|sent| copies(objects, sent).len())
}

/// A pair in which each side authenticates the other, every static key
/// cached: each burst has two objects and a state.
fn authenticated() -> Pair {
    let mut pair = Pair::new();
    pair.a.authenticates(BoundPq::VerifyUpperLayer);
    pair.b.authenticates(BoundPq::VerifyUpperLayer);
    let (a, b) = pair.ids();
    let (a_key, b_key) = (pair.a.kem.key(), pair.b.kem.key());
    pair.a.kem.hold_for(b, &b_key);
    pair.b.kem.hold_for(a, &a_key);
    pair
}

/// The one-way time on the wire in the virtual-time scenarios.
const LATENCY: u64 = 10;

/// An authenticated opening in virtual time whose wire loses the first copy
/// of `lost`: the objects that crossed, and the pair. It completes.
fn losing(lost: u8) -> (Pair, Objects) {
    let mut pair = authenticated();
    let mut objects = Vec::new();
    let mut dropped = false;
    pair.a_sends_for(b"hello", LATENCY, 5_000, &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((sent, bytes)) = object(sender, receiver, &packet) {
            objects.push((to_b, sent, bytes));
            if sent == lost && !dropped {
                dropped = true;
                return vec![];
            }
        }
        vec![packet]
    });
    assert!(dropped);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected() && pair.b.connected());
    (pair, objects)
}

/// Scenario: a lost object is sent again alone. One object of a burst is
/// lost: the receiver's state names it, the sender sends it again and none
/// of the others, and the upgrade completes. The responder's ephemeral
/// ciphertext is rebuilt only for the initiator's key sent again, so its
/// loss costs that key again too.
#[test]
fn a_lost_object_is_sent_again_alone() {
    assert_eq!(counts(&losing(kind::TO_RESPONDER_STATIC).1), [1, 2, 1, 1]);
    assert_eq!(counts(&losing(kind::TO_INITIATOR_STATIC).1), [1, 1, 1, 2]);
    assert_eq!(counts(&losing(kind::EPHEMERAL_KEY).1), [2, 1, 1, 1]);
    assert_eq!(counts(&losing(kind::TO_EPHEMERAL).1), [2, 1, 2, 1]);
}

/// Scenario: a responder that took the initiator's static key from the
/// initiator and holds it no longer asks for it again when its ciphertext
/// to it is lost, even once it derived its keys. A holds B's key, B asks
/// for A's; B's first ciphertext to A's key is lost. B cannot rebuild it
/// without the key: its state asks for the key, A sends it again, and B
/// sends the same ciphertext again. The upgrade completes well within the
/// dial's time.
#[test]
fn a_responder_without_the_key_asks_for_it_again_after_its_ciphertext_is_lost() {
    let mut pair = Pair::new();
    pair.a.authenticates(BoundPq::VerifyUpperLayer);
    pair.b.authenticates(BoundPq::VerifyUpperLayer);
    let (_, b) = pair.ids();
    let b_key = pair.b.kem.key();
    pair.a.kem.hold_for(b, &b_key);
    pair.b.kem.cache = false;
    let mut objects = Vec::new();
    let mut dropped = false;
    pair.a_sends_for(b"hello", LATENCY, 2_000, &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        if let Some((sent, bytes)) = object(sender, receiver, &packet) {
            objects.push((to_b, sent, bytes));
            if sent == kind::TO_INITIATOR_STATIC && !dropped {
                dropped = true;
                return vec![];
            }
        }
        vec![packet]
    });
    assert!(dropped);
    assert!(pair.a.connected() && pair.b.connected());
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert_eq!(copies(&objects, kind::INITIATOR_STATIC_KEY).len(), 2);
    let sent = copies(&objects, kind::TO_INITIATOR_STATIC);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
}

/// Scenario: a rebuilt object equals the one first sent, byte for byte,
/// for each kind, from the seed or the coins.
#[test]
fn a_rebuilt_object_equals_the_first() {
    for lost in [
        kind::EPHEMERAL_KEY,
        kind::TO_RESPONDER_STATIC,
        kind::TO_EPHEMERAL,
        kind::TO_INITIATOR_STATIC,
    ] {
        let (_, objects) = losing(lost);
        let sent = copies(&objects, lost);
        assert_eq!(sent.len(), 2, "{lost:#x}");
        assert_eq!(sent[0], sent[1], "{lost:#x}");
    }
}

/// When A is told it is connected, in an authenticated opening with the
/// static keys cached or not, in virtual time.
fn connected_at(cached: bool) -> u64 {
    let mut pair = if cached {
        authenticated()
    } else {
        let mut pair = Pair::new();
        pair.a.authenticates(BoundPq::VerifyUpperLayer);
        pair.b.authenticates(BoundPq::VerifyUpperLayer);
        pair.a.kem.cache = false;
        pair.b.kem.cache = false;
        pair
    };
    pair.a_sends_for(b"hello", LATENCY, 5_000, &mut clean);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    pair.a.connected_at.unwrap()
}

/// Scenario: a missing static key costs a round trip. Each side asks for
/// the other's key with its flag and receives it; A, the last to learn the
/// key it encapsulates to, connects one round trip later than with both
/// keys cached.
#[test]
fn a_cold_cache_costs_a_round_trip() {
    assert_eq!(connected_at(false), connected_at(true) + 2 * LATENCY);
}

/// Scenario: objects arriving in any order are handled. Each side's first
/// burst arrives reversed, its state first: each packet is handled as it
/// arrives, and the upgrade completes with nothing sent again.
#[test]
fn objects_in_reverse_order_are_handled() {
    let mut pair = authenticated();
    let mut objects = Vec::new();
    let mut bursts: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    let mut reversed = [false; 2];
    pair.a_sends_for(b"hello", LATENCY, 5_000, &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        let side = usize::from(to_b);
        let opened = sender.open_sent(receiver, &packet);
        if let Some((inner::UPGRADE_OBJECT, data)) = &opened {
            objects.push((to_b, data[0], data[1..].to_vec()));
        }
        if reversed[side] || opened.is_none() {
            return vec![packet];
        }
        let state = matches!(opened, Some((inner::UPGRADE_STATE, _)));
        bursts[side].push(packet);
        if !state {
            return vec![];
        }
        reversed[side] = true;
        bursts[side].drain(..).rev().collect()
    });
    assert_eq!(reversed, [true, true]);
    assert_eq!(counts(&objects), [1, 1, 1, 1]);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
}

/// Scenario: a replaced encapsulation key gets no ciphertext. A party on
/// the path who broke X25519 sends B, under the classical keys, an
/// ephemeral key of its own as if A sent its key again, and cuts the wire:
/// B runs no operation on it and closes.
#[test]
fn a_replaced_ephemeral_key_gets_no_ciphertext() {
    let mut pair = Pair::new();
    let mut forged_at = None;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        if forged_at.is_some() {
            return vec![];
        }
        let (sender, receiver) = ends(pair, to_b);
        if let Some((kind::TO_EPHEMERAL, _)) = object(sender, receiver, &packet) {
            // After B's ciphertext to A's key: the attacker's key.
            let mut data = vec![kind::EPHEMERAL_KEY];
            data.extend_from_slice(&ToyKem::new([7; SEED_LEN]).key());
            let b = pair.b.peer_id();
            let forged = pair.a.forge(b, inner::UPGRADE_OBJECT, &data);
            assert_eq!(pair.deliver(true, &forged), None);
            forged_at = Some((pair.b.kem.operations, pair.b.sent.len()));
            return vec![];
        }
        vec![packet]
    });
    let (operations, sent) = forged_at.unwrap();
    assert_eq!(pair.b.kem.operations, operations, "no operation on it");
    let after: Vec<usize> = pair.b.sent[sent..].iter().map(|(_, p)| p.len()).collect();
    assert_eq!(after, [OVERHEAD + 2], "its close, and nothing else");
    let (a, _) = pair.ids();
    assert!(pair.b.endpoint.upgrades.get(&(a, ctx())).is_none());
    assert!(pair.b.events.is_empty(), "{:?}", pair.b.events);
}

/// Scenario: a slow burst is not taken for a loss. Each side's operations
/// take 8 ms, during which it handles nothing, as a board's runner: the
/// objects of a burst leave 8 ms apart, and nothing is sent again.
#[test]
fn a_slow_burst_is_not_taken_for_a_loss() {
    let mut pair = authenticated();
    for side in [&mut pair.a, &mut pair.b] {
        side.hold = true;
        side.kem_delay = 8;
    }
    let mut objects = Vec::new();
    let mut states = 0;
    pair.a_sends_for(b"hello", LATENCY, 5_000, &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        match sender.open_sent(receiver, &packet) {
            Some((inner::UPGRADE_OBJECT, data)) => {
                objects.push((to_b, data[0], data[1..].to_vec()));
            }
            Some((inner::UPGRADE_STATE, _)) => states += 1,
            _ => {}
        }
        vec![packet]
    });
    assert_eq!(counts(&objects), [1, 1, 1, 1]);
    assert_eq!(states, 2, "one state a side");
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
}

/// Scenario: a burst handled with no poll between its objects. A's two
/// objects reach B with no poll between them: the second finds the
/// upgrade's slot taken and is dropped; B's state names it, A sends it
/// again, and the upgrade completes.
#[test]
fn an_object_dropped_while_the_slot_is_busy_is_sent_again() {
    let mut pair = authenticated();
    let mut objects = Vec::new();
    let mut held = None;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        let Some((sent, bytes)) = object(sender, receiver, &packet) else {
            return vec![packet];
        };
        objects.push((to_b, sent, bytes));
        if objects.len() > 2 {
            return vec![packet];
        }
        // A's first burst: its ephemeral key, handled with no poll, then
        // its ciphertext at once.
        match held.take() {
            None => {
                held = Some(packet);
                vec![]
            }
            Some(first) => {
                assert!(pair.deliver(true, &first).is_none());
                vec![packet]
            }
        }
    });
    assert_eq!(counts(&objects), [1, 2, 1, 1]);
    let again = copies(&objects, kind::TO_RESPONDER_STATIC);
    assert_eq!(again[0], again[1]);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    assert!(pair.a.connected());
}

/// Scenario: a lost confirmation. B's confirmation is lost: A's state
/// comes again, B sends its confirmation again, and A connects.
#[test]
fn a_lost_confirmation_is_sent_again() {
    let mut pair = Pair::new();
    let mut confirmations = 0;
    pair.a_sends_for(b"hello", LATENCY, 5_000, &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        // B's packet under the keys it derived, while its upgrade holds the
        // classical keys: its confirmation.
        if !to_b
            && sender.classical(receiver).is_some()
            && sender.open_sent(receiver, &packet).is_none()
        {
            confirmations += 1;
            if confirmations == 1 {
                return vec![];
            }
        }
        vec![packet]
    });
    assert_eq!(confirmations, 2);
    assert!(pair.a.connected());
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
}

/// Scenario: a burst leaves at the pace of the link. A reaches its relay,
/// B, over the TCP link alone, and each frame holds the link 5 ms: no
/// upgrade packet leaves while the link is busy, A's object and its state
/// leave one at a time, and the upgrade completes.
#[test]
fn a_burst_leaves_at_the_pace_of_the_link() {
    let mut pair = Pair::new();
    pair.b
        .endpoint
        .responder
        .serve(crate::relay::CONTEXT, Access::Policy)
        .unwrap();
    pair.a.link_frame = 5;
    let address = *pair.b.endpoint.identity().unwrap().address();
    let now = pair.t();
    pair.a
        .endpoint
        .pin_relay(address, crate::pq::BoundPq::EphemeralUnauthenticated, now)
        .unwrap();
    pair.a.endpoint.set_reachable(true, now);
    pair.run_for(VecDeque::new(), LATENCY, 5_000, &mut clean);
    // The relay session's upgrade completes: B, which is no relay, answers
    // none of what follows, and A dials it again and again.
    assert!(
        pair.a.events.contains(&Ev::RelayAvailable),
        "{:?}",
        pair.a.events
    );
    let first: Vec<(u64, usize)> = pair.a.on_link[..2].to_vec();
    assert_eq!(first[0].1, KEY_PACKET_LEN);
    assert_eq!(first[1].1, OVERHEAD + STATE_LEN);
    assert!(first[1].0 >= first[0].0 + 5, "{first:?}");
}

// --- renewals ---------------------------------------------------------------

/// The resumption secret the session in `session` holds, at A or at B.
fn resumption(pair: &Pair, a: bool) -> Option<[u8; 32]> {
    let (a_id, b_id) = pair.ids();
    let (side, peer) = if a { (&pair.a, b_id) } else { (&pair.b, a_id) };
    let session = side.endpoint.sessions.get(&(peer, ctx()))?;
    session.resumption.as_ref().map(|secret| *secret.secret())
}

/// Whether `packet` is a first contact, and of which type.
fn first_contact(packet: &[u8]) -> Option<u8> {
    (packet[0] == 0x02 && crate::handshake::messages::is_first_contact_type(packet[1]))
        .then_some(packet[1])
}

/// How many times a side was told it is connected.
fn connections(side: &Side) -> usize {
    side.events
        .iter()
        .filter(|ev| matches!(ev, Ev::Connected(_) | Ev::Datagram(_, _, true)))
        .count()
}

/// What crossed from `from` on: the types of A's first contacts, and the
/// upgrade objects.
#[derive(Default)]
struct Seen {
    contacts: Vec<u8>,
    objects: Objects,
}

/// A wire that records what crosses from `from` on, in `seen`.
fn recording(seen: &mut Seen, from: u64) -> impl FnMut(&mut Pair, bool, Vec<u8>) -> Vec<Vec<u8>> {
    move |pair, to_b, packet| {
        if pair.now >= from {
            if let Some(kind) = first_contact(&packet).filter(|_| to_b) {
                seen.contacts.push(kind);
            }
            let (sender, receiver) = ends(pair, to_b);
            if let Some((sent, bytes)) = object(sender, receiver, &packet) {
                seen.objects.push((to_b, sent, bytes));
            }
        }
        vec![packet]
    }
}

/// A sends a datagram every 10 s from `from` to `to`, through `wire`.
fn a_keeps_sending(pair: &mut Pair, from: u64, to: u64, wire: Wire) {
    for second in (from..=to).step_by(10) {
        pair.now = second * 1000;
        pair.a_sends(format!("t{second}").as_bytes(), wire);
    }
}

/// Scenario: a renewal keeps the session. Past 120 s, A renews with a
/// renewal: only the ephemeral key and its ciphertext cross, under a key
/// chained to the session's resumption secret, which both ends replace with
/// the same new one. Neither end is told anything, the binding stays, and
/// every datagram is delivered.
#[test]
fn a_renewal_keeps_the_session() {
    let mut pair = authenticated();
    a_keeps_sending(&mut pair, 0, 100, &mut clean);
    let binding = pair.binding(b"session");
    let resumed = resumption(&pair, true);
    assert!(resumed.is_some());
    assert_eq!(resumed, resumption(&pair, false));
    let connected = (connections(&pair.a), connections(&pair.b));
    let mut seen = Seen::default();
    a_keeps_sending(&mut pair, 110, 150, &mut recording(&mut seen, 0));
    assert_eq!(seen.contacts, [crate::handshake::messages::TYPE_RENEWAL]);
    assert_eq!(counts(&seen.objects), [1, 0, 1, 0]);
    assert_eq!(pair.binding(b"session"), binding);
    let renewed = resumption(&pair, true);
    assert!(renewed.is_some() && renewed != resumed);
    assert_eq!(renewed, resumption(&pair, false));
    assert_eq!((connections(&pair.a), connections(&pair.b)), connected);
    for side in [&pair.a, &pair.b] {
        assert!(!side.events.iter().any(|ev| matches!(ev, Ev::Idle(_))));
    }
    assert_eq!(pair.b.datagrams().len(), 16);
}

/// B's X25519 scalar, which an attacker who broke X25519 computes.
fn b_scalar() -> [u8; 32] {
    identity(0).secret().to_bytes()
}

/// Scenario: a renewal is not hijacked with X25519 alone. An attacker who
/// computes B's X25519 key keeps A's renewals from B and answers each with
/// `00 00 00` under the application's key: A takes none, keeps the session's
/// keys and its resumption secret, and its data still reaches B under them.
#[test]
fn x25519_alone_does_not_renew_a_session() {
    let mut pair = Pair::new();
    a_keeps_sending(&mut pair, 0, 100, &mut clean);
    let binding = pair.binding(b"session");
    let resumed = resumption(&pair, true);
    let mut forged = 0;
    a_keeps_sending(&mut pair, 110, 170, &mut |pair, to_b, packet| {
        if to_b && first_contact(&packet) == Some(crate::handshake::messages::TYPE_RENEWAL) {
            let response = crate::handshake::forged_response(
                &packet,
                &b_scalar(),
                &ctx(),
                &crate::handshake::NO_PSK,
                [0, 0, 0],
            );
            assert!(pair.deliver(false, &response).is_none());
            forged += 1;
            return vec![];
        }
        vec![packet]
    });
    assert!(forged > 0);
    assert_eq!(resumption(&pair, true), resumed);
    assert_eq!(pair.binding(b"session"), binding);
    assert_eq!(pair.b.datagrams().len(), 18, "all under the first keys");
    let (_, b) = pair.ids();
    let session = pair.a.endpoint.sessions.get(&(b, ctx())).unwrap();
    assert_eq!(
        session.current.as_ref().unwrap().created,
        Instant::from_millis(0)
    );
}

/// B, restarted: the same identity, its KEM seeded with `seed`, and no
/// session.
fn restart_b(pair: &mut Pair, seed: [u8; SEED_LEN]) {
    let mut b = Side::new(0, pair.b.source, 300);
    b.kem = ToyKem::new(seed);
    b.endpoint.set_pq_key(Some(b.kem.key_hash()));
    let (a, _) = pair.ids();
    let now = pair.t();
    b.endpoint.set_hints(a, &[&pair.a.source], now).unwrap();
    pair.b = b;
}

/// B's KEM seed in [`Side::new`].
fn b_seed() -> [u8; SEED_LEN] {
    let mut seed = [0u8; SEED_LEN];
    seed[0] = 1;
    seed
}

/// A pair whose A authenticates B, a session open since 0 s and used up to
/// 100 s; with A's static-key cache warm or cold.
fn verified(cached: bool) -> Pair {
    let mut pair = Pair::new();
    pair.a.authenticates(BoundPq::VerifyUpperLayer);
    pair.a.kem.cache = cached;
    a_keeps_sending(&mut pair, 0, 100, &mut clean);
    let (_, b) = pair.ids();
    let session = pair.a.endpoint.sessions.get(&(b, ctx())).unwrap();
    assert_eq!(session.peer_pq_hash, Some(pair.b.kem.key_hash()));
    pair
}

/// Scenario: `02 00 00` does not skip authentication. A party holding B's
/// X25519 key but not its ML-KEM key answers A's renewal as a peer without
/// keys would: A opens the session afresh, pinned to B's static key, and
/// encapsulates to it; the impostor never opens and reads nothing.
#[test]
fn a_renewal_refused_as_new_still_authenticates() {
    let mut pair = verified(true);
    restart_b(&mut pair, [9; SEED_LEN]);
    a_keeps_sending(&mut pair, 110, 130, &mut clean);
    pair.at(130_000 + PAST_THE_DEADLINE, &mut clean);
    assert_eq!(connections(&pair.b), 0, "{:?}", pair.b.events);
    assert!(pair.b.datagrams().is_empty());
    assert!(
        pair.a
            .events
            .iter()
            .any(|ev| matches!(ev, Ev::ReopenFailed(_, DialError::Upgrade(_)))),
        "{:?}",
        pair.a.events
    );
}

/// Scenario: a renewal answered as an opening keeps the peer's key. B
/// restarted and holds no keys: it answers A's renewal `02 00 00`, and the
/// same handshake opens the session afresh, pinned to the key A
/// authenticated, its cache warm. B is told it is connected, the binding is
/// new, and the key is the same.
#[test]
fn a_renewal_answered_as_an_opening_keeps_the_peers_key() {
    let mut pair = verified(true);
    let binding = pair.binding(b"session");
    restart_b(&mut pair, b_seed());
    let mut seen = Seen::default();
    a_keeps_sending(&mut pair, 110, 130, &mut recording(&mut seen, 0));
    assert_eq!(seen.contacts, [crate::handshake::messages::TYPE_RENEWAL]);
    assert_eq!(
        counts(&seen.objects),
        [1, 1, 1, 0],
        "A encapsulates to B's key"
    );
    assert!(connections(&pair.b) > 0);
    assert!(!pair.b.datagrams().is_empty());
    assert_ne!(pair.binding(b"session"), binding);
    let (_, b) = pair.ids();
    let session = pair.a.endpoint.sessions.get(&(b, ctx())).unwrap();
    assert_eq!(session.peer_pq_hash, Some(pair.b.kem.key_hash()));
}

/// Scenario: a new static key after `02 00 00` closes. A's cache is cold:
/// the party answering A's renewal as a peer without keys sends a static
/// key of its own, which is not the one A authenticated. A's dial fails with
/// the mismatch, the session's keys end, and nothing reaches the impostor.
/// A's next send is an opening the application checks, as any other.
#[test]
fn a_new_static_key_after_a_renewal_ends_the_session() {
    let mut pair = verified(false);
    restart_b(&mut pair, [9; SEED_LEN]);
    pair.now = 110_000;
    pair.a_sends(b"two", &mut clean);
    assert!(
        pair.a.events.contains(&Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::KeyMismatch)
        )),
        "{:?}",
        pair.a.events
    );
    let (_, b) = pair.ids();
    assert!(
        pair.a
            .endpoint
            .sessions
            .get(&(b, ctx()))
            .is_none_or(|session| session.current.is_none())
    );
    assert!(pair.b.datagrams().is_empty());
    assert_eq!(connections(&pair.b), 0);
}

/// Scenario: a dormant session reopens with the whole upgrade. Its keys
/// expired, the resumption secret went with them: A's next send opens the
/// session, and the static objects cross again.
#[test]
fn a_dormant_session_reopens_with_the_whole_upgrade() {
    let mut pair = authenticated();
    pair.a_sends(b"one", &mut clean);
    pair.at(181_000, &mut clean);
    assert_eq!(resumption(&pair, true), None);
    assert_eq!(resumption(&pair, false), None);
    let mut seen = Seen::default();
    pair.now = 200_000;
    pair.a_sends(b"two", &mut recording(&mut seen, 0));
    assert_eq!(seen.contacts, [crate::handshake::messages::TYPE_INITIATION]);
    assert_eq!(counts(&seen.objects), [1, 1, 1, 1]);
    assert_eq!(pair.b.datagrams(), [b"one".to_vec(), b"two".to_vec()]);
    assert!(resumption(&pair, true).is_some());
}

// --- vouching ----------------------------------------------------------------

/// When `side` vouched for its session with `peer`, if it did.
fn vouched_at(side: &Side, peer: PeerId) -> Option<u64> {
    let session = side.endpoint.sessions.get(&(peer, ctx()))?;
    session.vouched_at.map(Instant::as_millis)
}

/// Scenario: a vouch with an old binding is ignored. A's application does
/// not vouch by itself here. The session goes dormant and reopens with a new
/// binding: a vouch with the first is ignored, and with the new one taken.
/// A vouch with no session, or in another context, takes nothing either.
#[test]
fn a_vouch_with_an_old_binding_is_ignored() {
    let mut pair = authenticated();
    pair.a.vouches = false;
    let (_, b) = pair.ids();
    pair.a_sends(b"one", &mut clean);
    let old = pair.binding(b"session");
    let now = pair.t();
    assert!(pair.a.endpoint.vouch(&b, b"session", &old, now));
    pair.at(181_000, &mut clean);
    pair.now = 200_000;
    pair.a_sends(b"two", &mut clean);
    let new = pair.binding(b"session");
    assert_ne!(new, old);
    assert_eq!(
        vouched_at(&pair.a, b),
        None,
        "a new connection starts unvouched"
    );
    let now = pair.t();
    assert!(
        !pair.a.endpoint.vouch(&b, b"session", &old, now),
        "the old binding"
    );
    assert!(
        !pair.a.endpoint.vouch(&b, b"other", &new, now),
        "another context"
    );
    assert!(!pair.a.endpoint.is_vouched(&b, b"session"));
    assert!(pair.a.endpoint.vouch(&b, b"session", &new, now));
    assert_eq!(vouched_at(&pair.a, b), Some(200_000));
}

/// Scenario: a session under `ExpectedHash` is vouched for by itself. A
/// expects B's key by its hash and its application vouches for nothing:
/// once the upgrade is confirmed, the session is vouched for, from then, and
/// never closed for want of a vouch.
#[test]
fn an_expected_hash_vouches_by_itself() {
    let mut pair = Pair::new();
    let b_key = pair.b.kem.key_hash();
    pair.a.authenticates(BoundPq::ExpectedHash(b_key));
    pair.a.vouches = false;
    let (_, b) = pair.ids();
    pair.now = 1000;
    pair.a_sends(b"one", &mut clean);
    assert_eq!(vouched_at(&pair.a, b), Some(1000));
    pair.at(20_000, &mut clean);
    assert!(!pair.a.events.iter().any(|ev| matches!(ev, Ev::Closed(..))));
}

/// Scenario: a vouch survives the renewal at 120 s. Both sides vouch when
/// connected; the renewal past 120 s keeps the vouch and the instant it was
/// given, at both ends.
#[test]
fn a_vouch_survives_the_renewal() {
    let mut pair = authenticated();
    let (a, b) = pair.ids();
    a_keeps_sending(&mut pair, 0, 100, &mut clean);
    let at = (vouched_at(&pair.a, b), vouched_at(&pair.b, a));
    assert!(at.0.is_some() && at.1.is_some());
    let resumed = resumption(&pair, true);
    let mut seen = Seen::default();
    a_keeps_sending(&mut pair, 110, 150, &mut recording(&mut seen, 0));
    assert_eq!(seen.contacts, [crate::handshake::messages::TYPE_RENEWAL]);
    assert_ne!(resumption(&pair, true), resumed, "renewed");
    assert_eq!((vouched_at(&pair.a, b), vouched_at(&pair.b, a)), at);
}

/// Scenario: a renewal that becomes an opening keeps the vouch with the same
/// static key. B restarted: it answers A's renewal `02 00 00`, and proves the
/// key A authenticated. A's vouch stays, from when it was given, under the
/// new binding.
#[test]
fn a_renewal_become_an_opening_with_the_same_key_keeps_the_vouch() {
    let mut pair = verified(true);
    let (_, b) = pair.ids();
    let at = vouched_at(&pair.a, b);
    assert!(at.is_some());
    let binding = pair.binding(b"session");
    restart_b(&mut pair, b_seed());
    a_keeps_sending(&mut pair, 110, 130, &mut clean);
    assert_ne!(pair.binding(b"session"), binding, "opened afresh");
    assert_eq!(vouched_at(&pair.a, b), at);
}

/// Scenario: a renewal that becomes an opening with another static key clears
/// the vouch. B is replaced by a party with another ML-KEM key, which answers
/// A's renewal `02 00 00`: A's session is no longer vouched for.
#[test]
fn a_renewal_become_an_opening_with_another_key_clears_the_vouch() {
    let mut pair = verified(false);
    let (_, b) = pair.ids();
    assert!(pair.a.endpoint.is_vouched(&b, b"session"));
    restart_b(&mut pair, [9; SEED_LEN]);
    pair.now = 110_000;
    pair.a_sends(b"two", &mut clean);
    assert!(!pair.a.endpoint.is_vouched(&b, b"session"));
}

/// Scenario: a renewal answered `02 00 00` with the same static key keeps
/// the vouch as it was. A's application vouched once and vouches no more;
/// B restarted, and proves the key A authenticated. A is told of a
/// connection under a new binding; its vouch keeps its first instant, the
/// session outlives the 5 s given to one not vouched for, and a vouch under
/// the new binding is taken without moving that instant.
#[test]
fn a_renewal_answered_as_an_opening_with_the_same_key_keeps_the_vouch_as_it_was() {
    let mut pair = verified(true);
    let (_, b) = pair.ids();
    let at = vouched_at(&pair.a, b);
    assert!(at.is_some());
    pair.a.vouches = false;
    let binding = pair.binding(b"session");
    let connected = connections(&pair.a);
    restart_b(&mut pair, b_seed());
    a_keeps_sending(&mut pair, 110, 130, &mut clean);
    let renewed = pair.binding(b"session");
    assert_ne!(renewed, binding, "opened afresh");
    assert!(connections(&pair.a) > connected, "told of a connection");
    assert_eq!(vouched_at(&pair.a, b), at);
    a_keeps_sending(&mut pair, 140, 160, &mut clean);
    assert!(
        !pair.a.events.iter().any(|ev| matches!(ev, Ev::Closed(..))),
        "{:?}",
        pair.a.events
    );
    assert!(pair.b.datagrams().contains(&b"t160".to_vec()));
    assert!(pair.a.endpoint.is_vouched(&b, b"session"));
    let now = pair.t();
    assert!(pair.a.endpoint.vouch(&b, b"session", &renewed, now));
    assert_eq!(vouched_at(&pair.a, b), at, "a second vouch moves nothing");
    assert!(
        !pair.a.endpoint.vouch(&b, b"session", &binding, now),
        "the old binding"
    );
}

/// Scenario: an opening of the peer's against live keys starts without a
/// vouch, whatever its key. A verifies B in the upper layer and vouched;
/// B restarts with the same ML-KEM key and opens the session afresh while
/// A's keys are live. A is told of a connection under a new binding, the
/// session is not vouched for, and the application must vouch again.
#[test]
fn an_opening_against_live_keys_starts_without_a_vouch() {
    let mut pair = verified(true);
    let (_, b) = pair.ids();
    assert!(vouched_at(&pair.a, b).is_some());
    pair.a.vouches = false;
    let binding = pair.binding(b"session");
    restart_b(&mut pair, b_seed());
    pair.now = 110_000;
    let address = *pair.a.endpoint.identity().unwrap().address();
    let mut out = [0u8; 2048];
    let now = pair.t();
    let output = pair
        .b
        .endpoint
        .send(
            Target::Address(&address),
            b"session",
            b"from b",
            PATH,
            now,
            &mut pair.b.policy,
            &mut pair.b.entropy,
            &mut out,
        )
        .unwrap();
    let Output::Transmit { len, .. } = output else {
        panic!("B dials");
    };
    let first = out[..len].to_vec();
    assert_eq!(
        first_contact(&first),
        Some(crate::handshake::messages::TYPE_INITIATION)
    );
    pair.run(VecDeque::from([(false, first)]), &mut clean);
    assert_ne!(pair.binding(b"session"), binding, "a new session");
    assert!(pair.a.datagrams().contains(&b"from b".to_vec()));
    let session = pair.a.endpoint.sessions.get(&(b, ctx())).unwrap();
    assert_eq!(
        session.peer_pq_hash,
        Some(pair.b.kem.key_hash()),
        "the same key"
    );
    assert_eq!(vouched_at(&pair.a, b), None);
    assert!(pair.a.endpoint.awaits_vouch(&b, b"session"));
}

/// Scenario: a renewal answered `02 00 00` with another static key closes
/// the session and its queue. A verifies B in the upper layer, its cache
/// cold; B is replaced by a party holding B's X25519 key and another ML-KEM
/// key. A's renewal is answered as an opening, and while its upgrade waits
/// for A's KEM the keys expire, so that A's next datagram waits in the
/// queue. The party's key fails the upgrade: A's session ends at once, with
/// the reason, no key is derived and nothing reaches the party. The
/// datagram queued is gone, and A's next opening carries only what is sent
/// after it.
#[test]
fn a_renewal_answered_with_another_key_closes_the_session_and_its_queue() {
    let mut pair = verified(false);
    let (_, b) = pair.ids();
    let key = (b, ctx());
    restart_b(&mut pair, [9; SEED_LEN]);
    pair.a.hold = true;
    pair.now = 178_000;
    pair.a_sends(b"live", &mut clean);
    assert!(
        matches!(pair.a.endpoint.upgrades.get(&key), Some(Maybe::Some(upgrade)) if upgrade.keeps()),
        "the renewal, answered as an opening, upgrades pinned to B's key"
    );
    pair.now = 181_000;
    pair.a_sends(b"queued", &mut clean);
    assert!(!pair.a.endpoint.queues.is_empty(&key));
    pair.a.hold = false;
    pair.answer_all(true);
    pair.at(181_000, &mut clean);
    assert!(
        pair.a.events.contains(&Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::KeyMismatch)
        )),
        "{:?}",
        pair.a.events
    );
    assert!(pair.a.endpoint.queues.is_empty(&key));
    assert!(
        pair.a
            .endpoint
            .sessions
            .get(&key)
            .is_none_or(|session| session.dormant() && session.binding.is_none())
    );
    assert!(pair.b.datagrams().is_empty());
    assert_eq!(connections(&pair.b), 0);
    pair.now = 190_000;
    pair.a_sends(b"after", &mut clean);
    assert_eq!(pair.b.datagrams(), [b"after".to_vec()]);
}

/// Scenario: the responder keeps the static key too. B verifies A in the
/// upper layer, its cache cold. A renewal from a party holding A's X25519
/// key and another ML-KEM key reaches B as B's keys stop being usable
/// (their counter spent here), before B's next poll would tell the session
/// idle. B answers `02 00 00`, which holds the session back from idling,
/// pins the key it authenticated, and the party's key fails the upgrade:
/// B's session ends at once, B's application is told why, and no
/// connection follows.
#[test]
fn a_responder_closes_a_renewal_answered_as_an_opening_with_another_key() {
    let mut pair = Pair::new();
    pair.b.authenticates(BoundPq::VerifyUpperLayer);
    pair.b.kem.cache = false;
    a_keeps_sending(&mut pair, 0, 100, &mut clean);
    let (a, _) = pair.ids();
    let key = (a, ctx());
    assert!(
        pair.b
            .endpoint
            .sessions
            .get(&key)
            .unwrap()
            .peer_pq_hash
            .is_some()
    );
    let connected = connections(&pair.b);
    pair.a.kem = ToyKem::new([9; SEED_LEN]);
    let hash = pair.a.kem.key_hash();
    pair.a.endpoint.set_pq_key(Some(hash));
    let mut spent = false;
    a_keeps_sending(&mut pair, 130, 130, &mut |pair, to_b, packet| {
        if to_b
            && !spent
            && first_contact(&packet) == Some(crate::handshake::messages::TYPE_RENEWAL)
        {
            spent = true;
            let session = pair.b.endpoint.sessions.get_mut(&key).unwrap();
            session.current.as_mut().unwrap().next_counter = crate::transport::MAX_COUNTER;
        }
        vec![packet]
    });
    assert!(spent);
    assert!(
        pair.b.events.contains(&Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(UpgradeError::KeyMismatch)
        )),
        "{:?}",
        pair.b.events
    );
    assert!(
        pair.b
            .endpoint
            .sessions
            .get(&key)
            .is_none_or(|session| session.dormant() && session.binding.is_none())
    );
    assert_eq!(connections(&pair.b), connected);
}

// --- the rate of upgrades ---------------------------------------------------

/// Scenario: a peer's retransmissions draw on its bucket. A's ephemeral key
/// reaches B twenty more times at once, as a peer asking again and again
/// for the same ciphertext: B rebuilds it only while A's bucket holds
/// tokens, 8 operations in all, and drops the other copies with no answer.
#[test]
fn a_peers_retransmissions_draw_on_its_bucket() {
    let mut pair = authenticated();
    let mut copied = false;
    let mut ciphertexts = 0;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (sender, receiver) = ends(pair, to_b);
        match object(sender, receiver, &packet) {
            Some((kind::EPHEMERAL_KEY, bytes)) if !copied => {
                copied = true;
                // Each copy sealed anew, as A sends one again.
                let mut data = vec![kind::EPHEMERAL_KEY];
                data.extend_from_slice(&bytes);
                let mut copies = vec![packet];
                for _ in 0..20 {
                    copies.push(sender.forge(receiver, inner::UPGRADE_OBJECT, &data));
                }
                return copies;
            }
            Some((kind::TO_EPHEMERAL, _)) => ciphertexts += 1,
            _ => {}
        }
        vec![packet]
    });
    assert!(copied);
    assert_eq!(pair.b.kem.operations, 8, "A's burst on B");
    assert_eq!(ciphertexts, 8, "one for each token, none for the rest");
    assert!(pair.b.endpoint.kem_rates.refused > 0);
}

crate::profile! {
    /// A board with room for eight peers at once.
    Board: Mcu { sessions: 8, dials: 8, upgrades: 8, hints: 8, queues: 8 }
}

crate::profile! {
    /// A board with room for eight sessions and one upgrade at a time.
    Narrow: Mcu { sessions: 8, dials: 8, upgrades: 1, hints: 8, queues: 8 }
}

/// The peer that `to`, a direct address, names among `peers`.
fn route(peers: &[super::Peer<Mcu>], to: To) -> usize {
    match to {
        To::Direct(key) => peers
            .iter()
            .position(|peer| key.as_direct() == Some(&peer.source[..]))
            .unwrap(),
        other => panic!("{other:?}"),
    }
}

/// Carries packets between `board` and `peers` at `now`, from `queue` on,
/// until nothing moves: each packet with whether the board sent it, and
/// which peer sent or receives it. Returns the renewals the board sent.
fn settle_star<C: Config>(
    board: &mut super::Peer<C>,
    peers: &mut [super::Peer<Mcu>],
    mut queue: VecDeque<(bool, usize, Vec<u8>)>,
    now: Instant,
) -> usize {
    let mut renewals = 0;
    for _ in 0..100_000 {
        super::vouch_waiting(&mut board.endpoint, now);
        loop {
            let mut out = [0u8; 2048];
            match poll_kem(
                &mut board.endpoint,
                now,
                &mut board.policy,
                &mut board.entropy,
                &mut out,
            ) {
                Poll::Transmit { to, len } => {
                    queue.push_back((true, route(peers, to), out[..len].to_vec()));
                }
                Poll::Event(event) => board.events.push(own(event)),
                _ => break,
            }
        }
        for (i, peer) in peers.iter_mut().enumerate() {
            queue.extend(peer.drain(now).into_iter().map(|p| (false, i, p)));
        }
        let Some((from_board, i, packet)) = queue.pop_front() else {
            return renewals;
        };
        if from_board {
            if first_contact(&packet) == Some(crate::handshake::messages::TYPE_RENEWAL) {
                renewals += 1;
            }
            if let Some(answer) = peers[i].take(&packet, board.source, now) {
                queue.push_back((false, i, answer));
            }
        } else if let Some(answer) = board.take(&packet, peers[i].source, now) {
            queue.push_back((true, i, answer));
        }
    }
    panic!("the star never settled");
}

/// Scenario: ordinary upgrades are never limited. A board of the `Mcu`
/// rates, with room for eight sessions, opens sessions with 8 peers at once,
/// each side authenticating the other with the full static exchange (four
/// operations each), and sends to each every 10 seconds for 10 minutes,
/// renewing every 120 seconds: no operation ever waits for a token, and
/// every datagram is delivered.
#[cfg(feature = "ed25519-seed")]
#[test]
fn ordinary_upgrades_are_never_limited() {
    let key = ToyKem::new([0; SEED_LEN]).key_hash();
    let authenticating = |policy: &mut Policy| {
        policy.pq = BoundPq::VerifyUpperLayer;
        policy.decision = Decision::Accept {
            psk: None,
            pq: BoundPq::VerifyUpperLayer,
        };
    };
    let board_source = [10, 0, 0, 1, 0, 1];
    let mut board: super::Peer<Board> = super::Peer::new(seeded(1000), board_source, 100);
    board.endpoint.set_pq_key(Some(key));
    authenticating(&mut board.policy);
    let board_id = board.endpoint.identity().unwrap().peer_id();
    let mut peers: Vec<super::Peer<Mcu>> = (0..8u8)
        .map(|i| {
            let mut peer = super::Peer::new(
                seeded(u32::from(i)),
                [10, 0, 1, i, 0, 1],
                200 + u64::from(i),
            );
            peer.endpoint.set_pq_key(Some(key));
            authenticating(&mut peer.policy);
            peer.endpoint
                .set_hints(board_id, &[&board_source], Instant::from_millis(0))
                .unwrap();
            peer
        })
        .collect();
    for peer in &peers {
        let id = peer.endpoint.identity().unwrap().peer_id();
        board
            .endpoint
            .set_hints(id, &[&peer.source], Instant::from_millis(0))
            .unwrap();
    }
    let mut renewals = 0;
    for second in (0..=600u64).step_by(10) {
        let now = Instant::from_millis(second * 1000);
        let mut queue = VecDeque::new();
        for i in 0..peers.len() {
            let address = peers[i].address();
            let mut out = [0u8; 2048];
            let output = board
                .endpoint
                .send(
                    Target::Address(&address),
                    b"session",
                    format!("t{second}").as_bytes(),
                    PATH,
                    now,
                    &mut board.policy,
                    &mut board.entropy,
                    &mut out,
                )
                .unwrap();
            if let Output::Transmit { to, len } = output {
                queue.push_back((true, route(&peers, to), out[..len].to_vec()));
            }
        }
        renewals += settle_star(&mut board, &mut peers, queue, now);
    }
    assert_eq!(board.endpoint.kem_rates.refused, 0);
    for peer in &peers {
        assert_eq!(peer.endpoint.kem_rates.refused, 0);
        let datagrams = peer
            .events
            .iter()
            .filter(|ev| matches!(ev, Ev::Datagram(..)))
            .count();
        assert_eq!(datagrams, 61);
    }
    assert!(renewals >= 8 * 4, "{renewals} renewals");
    assert!(
        !board
            .events
            .iter()
            .any(|ev| matches!(ev, Ev::ReopenFailed(..))),
        "{:?}",
        board.events
    );
}

/// Scenario: a handshake with no room for its upgrade waits for one. A
/// board with room for one upgrade at a time is dialled by three peers at
/// once: the first upgrade packets over the bound are dropped, their
/// handshakes kept pending, and each gets in on its initiator's
/// retransmission. Every datagram arrives, and no dial fails.
#[cfg(feature = "ed25519-seed")]
#[test]
fn a_handshake_with_no_room_for_its_upgrade_waits_for_one() {
    let board_source = [10, 0, 0, 1, 0, 1];
    let mut board: super::Peer<Narrow> = super::Peer::new(seeded(1000), board_source, 100);
    let board_address = board.address();
    let board_id = board.endpoint.identity().unwrap().peer_id();
    let mut peers: Vec<super::Peer<Mcu>> = (0..3u8)
        .map(|i| {
            super::Peer::new(
                seeded(u32::from(i)),
                [10, 0, 1, i, 0, 1],
                200 + u64::from(i),
            )
        })
        .collect();
    let mut queue = VecDeque::new();
    for (i, peer) in peers.iter_mut().enumerate() {
        peer.endpoint
            .set_hints(board_id, &[&board_source], Instant::from_millis(0))
            .unwrap();
        let mut out = [0u8; 2048];
        let output = peer
            .endpoint
            .send(
                Target::Address(&board_address),
                b"session",
                b"hello",
                PATH,
                Instant::from_millis(0),
                &mut peer.policy,
                &mut peer.entropy,
                &mut out,
            )
            .unwrap();
        if let Output::Transmit { len, .. } = output {
            queue.push_back((false, i, out[..len].to_vec()));
        }
    }
    let datagrams = |board: &super::Peer<Narrow>| {
        board
            .events
            .iter()
            .filter(|ev| matches!(ev, Ev::Datagram(..)))
            .count()
    };
    let mut all_at = None;
    for ms in (0..5000u64).step_by(10) {
        settle_star(&mut board, &mut peers, queue, Instant::from_millis(ms));
        queue = VecDeque::new();
        if all_at.is_none() && datagrams(&board) == 3 {
            all_at = Some(ms);
        }
    }
    let all_at = all_at.expect("every datagram arrives");
    assert!(all_at >= 250, "a retransmission was needed: {all_at} ms");
    for peer in &peers {
        assert!(
            !peer
                .events
                .iter()
                .any(|ev| matches!(ev, Ev::ReopenFailed(..))),
            "{:?}",
            peer.events
        );
    }
}

// --- the session's transport around the upgrade ------------------------------

/// B's upgrade with A, while it runs.
fn b_upgrade(pair: &Pair) -> &crate::upgrade::Upgrade<<Mcu as Config>::ReplayWindow> {
    let (a, _) = pair.ids();
    match pair.b.endpoint.upgrades.get(&(a, ctx())) {
        Some(Maybe::Some(upgrade)) => upgrade,
        _ => panic!("B runs no upgrade"),
    }
}

/// Scenarios: an address and a datagram under the classical keys are not
/// taken, and are refused as replays: each counts for anti-replay.
#[test]
fn packets_of_other_types_under_the_classical_keys_are_not_replayable() {
    use crate::transport::ReplayWindow as _;
    let mut pair = Pair::new();
    let impostor = *identity(3).address();
    let mut checked = false;
    pair.a_sends(b"hello", &mut |pair, to_b, packet| {
        let (_, b) = pair.ids();
        if !checked
            && to_b
            && matches!(
                pair.a.open_sent(b, &packet),
                Some((inner::UPGRADE_STATE, _))
            )
        {
            checked = true;
            for (inner_type, data) in [
                (inner::ADDRESS, impostor.as_bytes().as_slice()),
                (inner::DATAGRAM, b"forged".as_slice()),
            ] {
                let counter = pair.a.classical(b).unwrap().next_counter;
                let forged = pair.a.forge(b, inner_type, data);
                assert!(pair.deliver(true, &forged).is_none());
                assert!(pair.deliver(true, &forged).is_none());
                let window = &b_upgrade(pair).classical.window;
                assert!(!window.may_accept(counter), "{inner_type:#x} accepted");
            }
        }
        vec![packet]
    });
    assert!(checked);
    assert_eq!(pair.b.datagrams(), [b"hello".to_vec()]);
    let (a, _) = pair.ids();
    let session = pair.b.endpoint.sessions.get(&(a, ctx())).unwrap();
    assert_eq!(
        session.address,
        Some(*pair.a.endpoint.identity().unwrap().address())
    );
}

/// Scenario: the queue is sent when the keys arrive. Three datagrams sent
/// while the upgrade waits for A's operations are held, and delivered in
/// order under the session keys once it completes.
#[test]
fn datagrams_sent_during_the_upgrade_wait_for_its_keys() {
    let mut pair = Pair::new();
    pair.a.hold = true;
    let queue = pair.a_dials(b"session", b"one");
    pair.run(queue, &mut clean);
    assert!(!pair.a.requests.is_empty(), "the upgrade waits for A");
    for data in [b"two", b"six"] {
        assert!(pair.a_dials(b"session", data).is_empty(), "queued, no dial");
    }
    assert!(pair.b.datagrams().is_empty());
    pair.answer_all(true);
    assert_eq!(
        pair.b.datagrams(),
        [b"one".to_vec(), b"two".to_vec(), b"six".to_vec()]
    );
}

/// Scenario: a packet under the classical keys confirms nothing. Every
/// packet A sends under its session keys is lost: B, which receives only
/// upgrade messages, never promotes the handshake, and its upgrade expires
/// without an event.
#[test]
fn packets_under_the_classical_keys_confirm_nothing() {
    let mut pair = Pair::new();
    let mut upgrade_messages = 0;
    let mut lost = 0;
    let mut wire = |pair: &mut Pair, to_b: bool, packet: Vec<u8>| {
        if !to_b {
            return vec![packet];
        }
        let (_, b) = pair.ids();
        if pair.a.open_sent(b, &packet).is_some() {
            upgrade_messages += 1;
            vec![packet]
        } else if packet[1] == crate::transport::TYPE_TRANSPORT {
            lost += 1;
            vec![]
        } else {
            vec![packet]
        }
    };
    pair.a_sends(b"hello", &mut wire);
    pair.at(PAST_THE_DEADLINE, &mut wire);
    assert!(upgrade_messages > 0 && lost > 0);
    assert!(pair.b.events.is_empty(), "{:?}", pair.b.events);
    let (a, _) = pair.ids();
    assert!(pair.b.endpoint.upgrades.get(&(a, ctx())).is_none());
    assert!(
        pair.b
            .endpoint
            .sessions
            .get(&(a, ctx()))
            .is_none_or(|session| session.current.is_none())
    );
}

/// Scenario: traffic keeps flowing during a renewal's upgrade. A sends a
/// datagram every 10 ms from 120 s, past its renewal, its operations taking
/// 9 ms each and the wire 10 ms: each leaves at once under the keys it has,
/// none waits for the renewal nor is lost to it, and the renewal completes.
#[test]
fn traffic_keeps_flowing_during_a_renewal() {
    let mut pair = authenticated();
    pair.a_sends(b"first", &mut clean);
    let resumed = resumption(&pair, true);
    pair.a.kem_delay = 9;
    pair.b.kem_delay = 9;
    let mut sent = 0;
    for at in (120_000..121_000).step_by(10) {
        pair.now = at;
        let queue = pair.a_dials(b"session", format!("{at}").as_bytes());
        assert_eq!(queue.len(), 1, "sent at once at {at}");
        sent += 1;
        pair.run_for(queue, LATENCY, at + 10, &mut clean);
    }
    pair.run_for(VecDeque::new(), LATENCY, 122_000, &mut clean);
    let renewals = pair
        .a
        .sent
        .iter()
        .filter(|(_, p)| first_contact(p) == Some(crate::handshake::messages::TYPE_RENEWAL))
        .count();
    assert_eq!(renewals, 1, "one renewal, not one per send");
    assert_eq!(pair.b.datagrams().len(), 1 + sent);
    let renewed = resumption(&pair, true);
    assert!(renewed.is_some() && renewed != resumed, "renewed");
    assert_eq!(renewed, resumption(&pair, false));
}
