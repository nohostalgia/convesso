//! Room on bounded tables (`PROTOCOL.md §5`, `§6`): indices that never outlive
//! their owner, queues lent while reopening, idle sessions closed to make
//! room, vouched sessions kept for their minimum stay, newcomers told BUSY,
//! and the pinned relay's reserved room.

use super::*;
use crate::storage::Server;

crate::profile! {
    /// Two sessions and two dials: a board full after two peers.
    Tiny: Mcu { sessions: 2, dials: 2 }
}

crate::profile! {
    /// Four sessions and four dials, but two queues: the queues run out first.
    Lending: Mcu { sessions: 4, dials: 4, queues: 2 }
}

/// Endpoints of profile `C` that reach each other directly, each at its own
/// source: client `i` at `10.0.0.(i+1)`.
struct Mesh<C: Config> {
    nodes: Vec<MeshNode<C>>,
    now: u64,
    /// Packets towards these nodes are dropped.
    dropped: Vec<usize>,
    /// Packets towards these nodes are held, for [`Self::release`].
    holding: Vec<usize>,
    held: VecDeque<(usize, To, Vec<u8>)>,
}

struct MeshNode<C: Config> {
    endpoint: Endpoint<C>,
    policy: Policy,
    entropy: TestEntropy,
    source: [u8; 6],
    events: Vec<Ev>,
    /// The node whose packet it handled last: where `To::Source` goes.
    last_from: usize,
}

impl<C: Config> Mesh<C> {
    /// `n` endpoints, of the test identities 0 to `n - 1`, each knowing where
    /// every other is.
    fn new(n: usize) -> Self {
        let mut nodes: Vec<MeshNode<C>> = (0..n)
            .map(|i| {
                let host = u8::try_from(i + 1).unwrap();
                MeshNode {
                    endpoint: Endpoint::new(identity(i), &[b"session", b"other", b"third"])
                        .unwrap(),
                    policy: Policy {
                        decision: Decision::Accept {
                            psk: None,
                            pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                        },
                        asked: 0,
                        refuse: Vec::new(),
                        pq: crate::pq::BoundPq::EphemeralUnauthenticated,
                    },
                    entropy: TestEntropy(1000 + i as u64),
                    source: [10, 0, 0, host, 0, host],
                    events: Vec::new(),
                    last_from: i,
                }
            })
            .collect();
        let sources: Vec<_> = nodes.iter().map(|node| node.source).collect();
        let peers: Vec<_> = nodes
            .iter()
            .map(|node| node.endpoint.identity().unwrap().peer_id())
            .collect();
        for (i, node) in nodes.iter_mut().enumerate() {
            for (j, peer) in peers.iter().enumerate() {
                if i != j {
                    node.endpoint
                        .set_hints(*peer, &[&sources[j]], Instant::from_millis(0))
                        .unwrap();
                }
            }
        }
        Self {
            nodes,
            now: 0,
            dropped: Vec::new(),
            holding: Vec::new(),
            held: VecDeque::new(),
        }
    }

    fn t(&self) -> Instant {
        Instant::from_millis(self.now)
    }

    /// Where a packet from `from` towards `to` goes.
    fn dest(&self, from: usize, to: To) -> Option<usize> {
        match to {
            To::Source => Some(self.nodes[from].last_from),
            To::Direct(key) => {
                let bytes = key.as_direct()?;
                self.nodes.iter().position(|node| node.source == bytes)
            }
            To::Relay(_) | To::RelayKeepAlive => None,
        }
    }

    /// Delivers and polls until nothing moves at the current instant.
    fn settle(&mut self, mut queue: VecDeque<(usize, To, Vec<u8>)>) {
        for _ in 0..1000 {
            let mut moved = false;
            let now = self.t();
            for i in 0..self.nodes.len() {
                let node = &mut self.nodes[i];
                loop {
                    let mut out = [0u8; 2048];
                    match poll_kem(
                        &mut node.endpoint,
                        now,
                        &mut node.policy,
                        &mut node.entropy,
                        &mut out,
                    ) {
                        Poll::Transmit { to, len } => {
                            queue.push_back((i, to, out[..len].to_vec()));
                            moved = true;
                        }
                        Poll::Event(event) => {
                            node.events.push(own(event));
                            moved = true;
                        }
                        Poll::OpenRelayLink | Poll::CloseRelayLink => {}
                        Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => break,
                    }
                }
            }
            while let Some((from, to, packet)) = queue.pop_front() {
                moved = true;
                let Some(dest) = self.dest(from, to) else {
                    continue;
                };
                if self.dropped.contains(&dest) {
                    continue;
                }
                if self.holding.contains(&dest) {
                    self.held.push_back((from, to, packet));
                    continue;
                }
                let source = self.nodes[from].source;
                let node = &mut self.nodes[dest];
                node.last_from = from;
                let mut buffer = packet;
                let mut out = [0u8; 2048];
                match node.endpoint.handle_packet(
                    &mut buffer,
                    Source::Direct(&source),
                    now,
                    &mut node.policy,
                    &mut node.entropy,
                    &mut out,
                ) {
                    // An answer goes back to this packet's sender, whatever
                    // the node handles next.
                    Output::Transmit { to, len } => {
                        let to = match to {
                            To::Source => To::Direct(Source::Direct(&source).key().unwrap()),
                            to => to,
                        };
                        queue.push_back((dest, to, out[..len].to_vec()));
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

    /// Node `i` sends `data` to node `j` in `context`, by address.
    fn send_in(
        &mut self,
        i: usize,
        j: usize,
        context: &[u8],
        data: &[u8],
    ) -> Result<(), SendError> {
        let now = self.t();
        let address = *self.nodes[j].endpoint.identity().unwrap().address();
        let node = &mut self.nodes[i];
        let mut out = [0u8; 2048];
        let output = node.endpoint.send(
            Target::Address(&address),
            context,
            data,
            PATH,
            now,
            &mut node.policy,
            &mut node.entropy,
            &mut out,
        )?;
        let mut queue = VecDeque::new();
        if let Output::Transmit { to, len } = output {
            queue.push_back((i, to, out[..len].to_vec()));
        }
        self.settle(queue);
        Ok(())
    }

    fn send(&mut self, i: usize, j: usize, data: &[u8]) -> Result<(), SendError> {
        self.send_in(i, j, b"session", data)
    }

    /// Delivers what was held, in order, and holds nothing more.
    /// Lets the packets held for node `j` go, and no longer holds its own.
    fn release_to(&mut self, j: usize) {
        self.holding.retain(|&held| held != j);
        let held = core::mem::take(&mut self.held);
        let (go, stay): (VecDeque<_>, VecDeque<_>) = held
            .into_iter()
            .partition(|(from, to, _)| self.dest(*from, *to) == Some(j));
        self.held = stay;
        self.settle(go);
    }

    /// Node `i`'s application holds its session with node `j`.
    fn hold(&mut self, i: usize, j: usize) {
        let peer = self.nodes[j].endpoint.identity().unwrap().peer_id();
        self.nodes[i].endpoint.hold(peer, b"session", true).unwrap();
    }

    fn release(&mut self) {
        self.holding.clear();
        let held = core::mem::take(&mut self.held);
        self.settle(held);
    }

    fn at(&mut self, millis: u64) {
        self.now = millis;
        self.settle(VecDeque::new());
    }

    /// Whether node `i` received `data`.
    fn got(&self, i: usize, data: &[u8]) -> bool {
        self.nodes[i]
            .events
            .iter()
            .any(|ev| matches!(ev, Ev::Datagram(_, d, _) if d == data))
    }

    fn closes(&self, i: usize, code: u16, by_peer: bool) -> usize {
        self.nodes[i]
            .events
            .iter()
            .filter(|ev| matches!(ev, Ev::Closed(_, c, b) if *c == code && *b == by_peer))
            .count()
    }
}

// --- indices ------------------------------------------------------------------------------

/// The first contacts' initiator indices among `packets`.
fn first_contact_indices(packets: &[Vec<u8>]) -> Vec<u64> {
    packets
        .iter()
        .filter(|p| p[0] == 0x02 && crate::handshake::messages::is_first_contact_type(p[1]))
        .map(|p| u64::from_le_bytes(p[2..10].try_into().unwrap()))
        .collect()
}

/// Scenario: completed, refused and unanswered dials leave no index. On the
/// growable profile, which keeps a table of indices, only the open session's
/// remain.
#[test]
fn completed_refused_and_unanswered_dials_leave_no_index() {
    let mut mesh: Mesh<Server> = Mesh::new(3);
    // Completed: one session, with its one index.
    mesh.send(0, 1, b"completed").unwrap();
    assert!(mesh.got(1, b"completed"));
    // Refused.
    mesh.nodes[2].policy.decision = Decision::Refuse {
        code: RefusalCode::application(0x0101).unwrap(),
        psk: None,
    };
    mesh.send(0, 2, b"refused").unwrap();
    // Unanswered: every attempt dropped, then given up.
    mesh.nodes[2].policy.decision = Decision::Accept {
        psk: None,
        pq: crate::pq::BoundPq::EphemeralUnauthenticated,
    };
    mesh.dropped.push(2);
    mesh.send_in(0, 2, b"other", b"unanswered").unwrap();
    for second in 1..=16 {
        mesh.at(second * 1000);
    }
    let held = mesh.nodes[0].endpoint.indices.len();
    assert_eq!(held, 1, "only the open session's index");
}

/// Scenario: a late response to an ended dial is ignored.
#[test]
fn a_late_response_to_an_ended_dial_is_ignored() {
    let mut net = Net::new();
    net.drop_to_a = true;
    net.a_sends(b"lost").unwrap();
    let response = net.b.sent[0].clone();
    for second in 1..=16 {
        net.at(second);
    }
    assert!(matches!(
        net.a.events.last(),
        Some(Ev::ReopenFailed(_, DialError::NoResponse))
    ));
    net.drop_to_a = false;
    assert_eq!(net.deliver(false, &response), None);
    assert_eq!(net.a.endpoint.session_count(), 0, "no session opens");
    assert!(!net.a.events.iter().any(|ev| matches!(ev, Ev::Connected(_))));
}

/// Scenario: an index never outlives its owner. On the microcontroller
/// profile, which keeps no table of indices, a hundred dials of every ending
/// leave nothing that a packet can find, and the two sessions open at the end
/// deliver.
#[test]
fn an_index_never_outlives_its_owner() {
    let mut net = Net::new();
    let code = RefusalCode::application(0x0101).unwrap();
    for round in 0..34u64 {
        let base = round * 200;
        net.at(base);
        // Refused.
        net.b.policy.decision = Decision::Refuse { code, psk: None };
        net.a_sends(b"refused").unwrap();
        // Unanswered.
        net.b.policy.decision = Decision::Accept {
            psk: None,
            pq: crate::pq::BoundPq::EphemeralUnauthenticated,
        };
        net.drop_to_b = true;
        net.a_sends(b"unanswered").unwrap();
        for second in 1..=16 {
            net.at(base + second);
        }
        net.drop_to_b = false;
        // Completed, then let go idle and forgotten.
        net.a_sends(b"completed").unwrap();
        net.at(base + 199);
    }
    let ended = first_contact_indices(&net.a.sent);
    assert!(ended.len() >= 100);
    // Two sessions now, in two contexts.
    net.a_sends(b"first").unwrap();
    net.connect_in(true, b"other");
    for index in ended {
        let owner = net.a.endpoint.owner(index);
        let live = [b"session".as_slice(), b"other"]
            .into_iter()
            .any(|context| {
                let key = (net.b.peer_id(), Context::new(context).unwrap());
                net.a.endpoint.sessions.get(&key).is_some_and(|session| {
                    session
                        .current
                        .as_ref()
                        .is_some_and(|pair| pair.local_index == index)
                })
            });
        assert!(
            owner.is_none() || live,
            "index {index} found no owner, or a live one"
        );
    }
    assert!(net.b_datagrams().contains(&b"first".to_vec()));
}

// --- queues --------------------------------------------------------------------------------

/// Scenario: queues are lent while reopening. With two queues, a third
/// session reopening with a datagram is refused as full, until a queue is
/// given back.
#[test]
fn queues_are_lent_while_reopening() {
    let mut mesh: Mesh<Lending> = Mesh::new(4);
    mesh.dropped.extend([1, 2, 3]);
    mesh.send(0, 1, b"one").unwrap();
    mesh.send(0, 2, b"two").unwrap();
    assert_eq!(mesh.nodes[0].endpoint.queues.lent(), 2);
    assert!(matches!(
        mesh.send(0, 3, b"three"),
        Err(SendError::QueueFull(_))
    ));
    // The first two give up, and give their queues back.
    for second in 1..=16 {
        mesh.at(second * 1000);
    }
    assert_eq!(mesh.nodes[0].endpoint.queues.lent(), 0);
    mesh.dropped.clear();
    mesh.send(0, 3, b"three").unwrap();
    assert!(mesh.got(3, b"three"));
}

// --- eviction and refusal ------------------------------------------------------------------

/// Scenarios: a board serves more peers than its slots; an evicted peer comes
/// back on its next send. Two peers fill a two-session board; a third, 40
/// seconds later, takes the place of the least recently active, which is
/// sent a close with code `0x0002` (`02 00`) and comes back on its next send.
#[test]
fn an_idle_session_makes_room_and_its_peer_is_told() {
    assert_eq!(CLOSE_TO_MAKE_ROOM.to_le_bytes(), [0x02, 0x00]);
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.at(1000);
    mesh.send(2, 0, b"from 2").unwrap();
    mesh.at(41_000);
    mesh.send(3, 0, b"from 3").unwrap();
    assert!(mesh.got(0, b"from 3"), "the newcomer is served");
    assert_eq!(
        mesh.closes(0, CLOSE_TO_MAKE_ROOM, false),
        1,
        "the board is told"
    );
    assert_eq!(
        mesh.closes(1, CLOSE_TO_MAKE_ROOM, true),
        1,
        "the least recently active peer is told why"
    );
    assert_eq!(mesh.closes(2, CLOSE_TO_MAKE_ROOM, true), 0);
    // The evicted peer comes back, in the place of the next idle one.
    mesh.at(82_000);
    mesh.send(1, 0, b"from 1 again").unwrap();
    assert!(mesh.got(0, b"from 1 again"));
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 2);
}

/// Runs `mesh` from now to `until` (ms), 100 ms at a time.
fn run_to<C: Config>(mesh: &mut Mesh<C>, until: u64) {
    let mut ms = mesh.now;
    while ms < until {
        ms = (ms + 100).min(until);
        mesh.at(ms);
    }
}

/// The `ReopenFailed` events `node` was told for `session`.
fn reopen_failures<C: Config>(mesh: &Mesh<C>, node: usize) -> Vec<DialError> {
    mesh.nodes[node]
        .events
        .iter()
        .filter_map(|ev| match ev {
            Ev::ReopenFailed(context, error) if context == b"session" => Some(*error),
            _ => None,
        })
        .collect()
}

/// Scenarios: held sessions are never evicted; a full board tells a new peer
/// BUSY, which tries again and gives up at the dial's end; a send with no
/// room is refused by name.
#[test]
fn a_held_board_tells_a_newcomer_busy() {
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.send(2, 0, b"from 2").unwrap();
    mesh.hold(0, 1);
    mesh.hold(0, 2);
    mesh.at(10_000);
    mesh.send(3, 0, b"from 3").unwrap();
    assert!(!mesh.got(0, b"from 3"));
    assert!(reopen_failures(&mesh, 3).is_empty(), "BUSY ends nothing");
    run_to(&mut mesh, 10_000 + 16_000);
    assert!(!mesh.got(0, b"from 3"));
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 0);
    assert_eq!(
        reopen_failures(&mesh, 3),
        [DialError::Refused(RefusalCode::BUSY)],
        "told at the dial's end"
    );
    // The board itself cannot open a third.
    assert!(matches!(mesh.send(0, 3, b"to 3"), Err(SendError::Capacity)));
}

/// Scenario: a known peer is never refused for room. Two peers keep a full
/// board busy past their keys' renewal, and both keep being delivered.
#[test]
fn a_known_peer_renews_on_a_full_board() {
    let mut mesh: Mesh<Tiny> = Mesh::new(3);
    for second in (0..200).step_by(10) {
        mesh.at(second * 1000);
        let (one, two) = (second.to_le_bytes(), (second + 1).to_le_bytes());
        mesh.send(1, 0, &one).unwrap();
        mesh.send(2, 0, &two).unwrap();
        assert!(mesh.got(0, &one) && mesh.got(0, &two), "at {second} s");
    }
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 0);
}

// --- vouching ------------------------------------------------------------------------------

/// Every node holds the toy KEM key, and node 0, the board, authenticates its
/// peers for its application to verify (`VerifyUpperLayer`).
fn verifying<C: Config>(mesh: &mut Mesh<C>) {
    let key = ToyKem::new([0; SEED_LEN]).key_hash();
    for node in &mut mesh.nodes {
        node.endpoint.set_pq_key(Some(key));
    }
    let pq = crate::pq::BoundPq::VerifyUpperLayer;
    mesh.nodes[0].policy.pq = pq;
    mesh.nodes[0].policy.decision = Decision::Accept { psk: None, pq };
}

/// Node `i`'s application vouches for its session with node `j`, with the
/// session's binding; returns whether it took.
fn vouch<C: Config>(mesh: &mut Mesh<C>, i: usize, j: usize) -> bool {
    let peer = mesh.nodes[j].endpoint.identity().unwrap().peer_id();
    let now = mesh.t();
    let endpoint = &mut mesh.nodes[i].endpoint;
    let binding = endpoint.channel_binding(&peer, b"session").unwrap();
    endpoint.vouch(&peer, b"session", &binding, now)
}

/// Scenario: a stranger the application never vouches for is closed at the
/// expiry. The board vouches for peer 1; peer 3 takes the free slot and is
/// never vouched for: 5 s after its session is confirmed, the board closes
/// it with `0x0004` and is told, and peer 1 keeps its slot.
#[test]
fn a_stranger_never_vouched_for_is_closed_at_the_expiry() {
    assert_eq!(CLOSE_NOT_VOUCHED.to_le_bytes(), [0x04, 0x00]);
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    verifying(&mut mesh);
    mesh.send(1, 0, b"from 1").unwrap();
    assert!(vouch(&mut mesh, 0, 1));
    mesh.at(1000);
    mesh.send(3, 0, b"from 3").unwrap();
    assert!(mesh.got(0, b"from 3"));
    run_to(&mut mesh, 1000 + 4900);
    assert_eq!(mesh.closes(0, CLOSE_NOT_VOUCHED, false), 0, "not before");
    run_to(&mut mesh, 1000 + 5100);
    assert_eq!(
        mesh.closes(0, CLOSE_NOT_VOUCHED, false),
        1,
        "the board is told"
    );
    assert_eq!(
        mesh.closes(3, CLOSE_NOT_VOUCHED, true),
        1,
        "and the stranger"
    );
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 0);
    let one = mesh.nodes[1].endpoint.identity().unwrap().peer_id();
    assert!(mesh.nodes[0].endpoint.is_vouched(&one, b"session"));
    assert_eq!(mesh.nodes[0].endpoint.session_count(), 1);
}

/// Scenario: a server closes a session never vouched for, as a board does:
/// its closes wait in a table without bound. Its poll then waits for later,
/// not for the expiry gone by.
#[test]
fn a_server_closes_a_session_never_vouched_for() {
    let mut mesh: Mesh<Server> = Mesh::new(2);
    verifying(&mut mesh);
    mesh.send(1, 0, b"from 1").unwrap();
    assert!(mesh.got(0, b"from 1"));
    run_to(&mut mesh, 5100);
    assert_eq!(
        mesh.closes(0, CLOSE_NOT_VOUCHED, false),
        1,
        "the server is told"
    );
    assert_eq!(mesh.closes(1, CLOSE_NOT_VOUCHED, true), 1, "and the peer");
    assert_eq!(mesh.nodes[0].endpoint.session_count(), 0);
    let now = mesh.t();
    let node = &mut mesh.nodes[0];
    let mut out = [0u8; 2048];
    match node
        .endpoint
        .poll(now, &mut node.policy, &mut node.entropy, &mut out)
    {
        Poll::Wait(at) => assert!(at > now, "a wait for {at:?} at {now:?}"),
        Poll::Idle => {}
        other => panic!("{other:?}"),
    }
}

/// Scenario: a stranger evicts no vouched session. Peer 1 is vouched for;
/// the stranger, peer 3, takes the free slot and is not. When peer 2 comes,
/// the stranger goes, not peer 1. Peer 2 vouched for too, the stranger's
/// next opening finds both within their stay: it is told BUSY, and nobody
/// goes.
#[test]
fn a_stranger_evicts_no_vouched_session() {
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    verifying(&mut mesh);
    mesh.send(1, 0, b"from 1").unwrap();
    assert!(vouch(&mut mesh, 0, 1));
    mesh.at(1000);
    mesh.send(3, 0, b"from 3").unwrap();
    mesh.at(2000);
    mesh.send(2, 0, b"from 2").unwrap();
    assert!(mesh.got(0, b"from 2"));
    assert!(vouch(&mut mesh, 0, 2));
    assert_eq!(
        mesh.closes(3, CLOSE_TO_MAKE_ROOM, true),
        1,
        "the stranger goes"
    );
    assert_eq!(mesh.closes(1, CLOSE_TO_MAKE_ROOM, true), 0);
    mesh.at(3000);
    mesh.send(3, 0, b"from 3 again").unwrap();
    run_to(&mut mesh, 4900);
    assert!(!mesh.got(0, b"from 3 again"), "BUSY within the stays");
    assert_eq!(mesh.closes(1, CLOSE_TO_MAKE_ROOM, true), 0);
    assert_eq!(mesh.closes(2, CLOSE_TO_MAKE_ROOM, true), 0);
    assert!(reopen_failures(&mesh, 3).is_empty(), "the stranger waits");
}

// --- the relay's reserved room -------------------------------------------------------------

/// Pins, on node `i`, a relay that is never reached.
fn pin_unreachable_relay<C: Config>(mesh: &mut Mesh<C>, i: usize) {
    let relay = *identity(4).address();
    let now = mesh.t();
    mesh.nodes[i]
        .endpoint
        .pin_relay(relay, crate::pq::BoundPq::EphemeralUnauthenticated, now)
        .unwrap();
}

/// Scenario: peers cannot crowd out the relay. On a two-session board whose
/// relay session is not held, one peer takes the free slot; the next takes
/// its place, never the relay's slot; and with the first held, the next is
/// refused.
#[test]
fn the_last_session_slot_is_the_relays() {
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    pin_unreachable_relay(&mut mesh, 0);
    mesh.send(1, 0, b"from 1").unwrap();
    assert!(mesh.got(0, b"from 1"));
    mesh.send(2, 0, b"from 2").unwrap();
    assert!(mesh.got(0, b"from 2"), "in the first peer's place");
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 1);
    assert_eq!(
        mesh.nodes[0].endpoint.session_count(),
        1,
        "the relay's slot is not given"
    );
    mesh.hold(0, 2);
    mesh.send(3, 0, b"from 3").unwrap();
    assert!(!mesh.got(0, b"from 3"));
    let start = mesh.now;
    run_to(&mut mesh, start + 16_000);
    assert!(!mesh.got(0, b"from 3"));
    assert_eq!(
        reopen_failures(&mesh, 3),
        [DialError::Refused(RefusalCode::BUSY)]
    );
}

/// Scenario: a peer's dial cannot take the relay's. With two dials and its
/// relay session not being dialled, a board dials one new peer, and a second
/// send to another new peer is refused by name.
#[test]
fn the_last_dial_is_the_relays() {
    let mut mesh: Mesh<Mcu> = Mesh::new(3);
    pin_unreachable_relay(&mut mesh, 0);
    mesh.dropped.extend([1, 2]);
    mesh.send(0, 1, b"to 1").unwrap();
    assert!(matches!(mesh.send(0, 2, b"to 2"), Err(SendError::Capacity)));
}

/// Scenario: two newcomers are not accepted for one slot. Two first
/// contacts reach a board with one free slot: the first is accepted, and its
/// pending handshake claims the slot, so the second is told BUSY rather than
/// accepted to be closed at its confirmation. The application holds both
/// sessions it has: the second newcomer waits, then gives up saying BUSY.
#[test]
fn two_newcomers_are_not_accepted_for_one_slot() {
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.hold(0, 1);
    mesh.holding.extend([2, 3]);
    mesh.send(2, 0, b"from 2").unwrap();
    mesh.send(3, 0, b"from 3").unwrap();
    mesh.release_to(2);
    mesh.hold(0, 2);
    mesh.release_to(3);
    assert!(mesh.got(0, b"from 2"));
    assert!(!mesh.got(0, b"from 3"));
    assert!(
        reopen_failures(&mesh, 3).is_empty(),
        "told BUSY, not closed"
    );
    let start = mesh.now;
    run_to(&mut mesh, start + 16_000);
    assert!(!mesh.got(0, b"from 3"));
    assert_eq!(
        reopen_failures(&mesh, 3),
        [DialError::Refused(RefusalCode::BUSY)]
    );
}

/// Scenario: an upgrade that begins when the session can no longer be kept
/// is answered with a close `0x0002`, and leaves the initiator holding no
/// keys. A first contact reaches a board with one free slot and is
/// accepted; before its upgrade begins, the board's own dial takes the slot,
/// and the application holds both sessions: the upgrade is closed, and its
/// dial fails with the code.
#[test]
fn a_confirmation_without_room_is_closed() {
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.hold(0, 1);
    mesh.holding.push(3);
    mesh.send(3, 0, b"from 3").unwrap();
    mesh.send(0, 2, b"to 2").unwrap();
    assert!(mesh.got(2, b"to 2"));
    mesh.hold(0, 2);
    mesh.release_to(3);
    assert!(!mesh.got(0, b"from 3"));
    assert!(
        mesh.nodes[3].events.contains(&Ev::ReopenFailed(
            b"session".to_vec(),
            DialError::Upgrade(crate::upgrade::UpgradeError::Closed(CLOSE_TO_MAKE_ROOM))
        )),
        "the initiator is told"
    );
    let board = (
        mesh.nodes[0].endpoint.identity().unwrap().peer_id(),
        Context::new(b"session").unwrap(),
    );
    assert!(
        mesh.nodes[3]
            .endpoint
            .sessions
            .get(&board)
            .is_none_or(|session| session.current.is_none()),
        "no keys left on the initiator"
    );
}

// --- eviction at any age, holds, several evictions between polls ---------------------------

/// Scenario: a full board serves more peers than its slots, evicting the
/// least recently active whatever its age: two peers that each exchanged a
/// datagram within the last second, then a third and a fourth.
#[test]
fn a_board_evicts_the_least_recently_active_at_any_age() {
    let mut mesh: Mesh<Tiny> = Mesh::new(5);
    mesh.at(1000);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.at(1300);
    mesh.send(2, 0, b"from 2").unwrap();
    mesh.at(1600);
    mesh.send(3, 0, b"from 3").unwrap();
    assert!(mesh.got(0, b"from 3"));
    assert_eq!(mesh.closes(1, CLOSE_TO_MAKE_ROOM, true), 1, "the oldest");
    assert_eq!(mesh.closes(2, CLOSE_TO_MAKE_ROOM, true), 0);
    mesh.at(1900);
    mesh.send(4, 0, b"from 4").unwrap();
    assert!(mesh.got(0, b"from 4"));
    assert_eq!(mesh.closes(2, CLOSE_TO_MAKE_ROOM, true), 1, "the next");
    assert_eq!(mesh.closes(3, CLOSE_TO_MAKE_ROOM, true), 0);
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 2);
}

/// Scenarios: a held session outlasts a silent peer; a released one can be
/// evicted again; a hold needs a session.
#[test]
fn a_held_session_is_never_evicted_until_released() {
    let mut mesh: Mesh<Tiny> = Mesh::new(5);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.hold(0, 1);
    mesh.at(1000);
    mesh.send(2, 0, b"from 2").unwrap();
    // Two minutes on, 1 silent all along, its keys still live.
    mesh.at(120_000);
    mesh.send(3, 0, b"from 3").unwrap();
    assert!(mesh.got(0, b"from 3"));
    assert_eq!(mesh.closes(1, CLOSE_TO_MAKE_ROOM, true), 0, "held");
    assert_eq!(mesh.closes(2, CLOSE_TO_MAKE_ROOM, true), 1);
    // Released, 1 goes before 3, which was active since.
    let one = mesh.nodes[1].endpoint.identity().unwrap().peer_id();
    mesh.nodes[0].endpoint.hold(one, b"session", false).unwrap();
    mesh.at(121_000);
    mesh.send(4, 0, b"from 4").unwrap();
    assert!(mesh.got(0, b"from 4"));
    assert_eq!(mesh.closes(1, CLOSE_TO_MAKE_ROOM, true), 1, "released");
    // A peer with no session cannot be held, nor its next session.
    let two = mesh.nodes[2].endpoint.identity().unwrap().peer_id();
    assert_eq!(
        mesh.nodes[0].endpoint.hold(two, b"session", true),
        Err(NoSession)
    );
}

/// Scenario: two newcomers between two polls are both served: the board
/// handles both first contacts and both confirmations before it polls, each
/// confirmation evicting a session; the two closes and their events follow.
#[test]
fn two_newcomers_between_two_polls_are_both_served() {
    let mut mesh: Mesh<Tiny> = Mesh::new(5);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.at(1000);
    mesh.send(2, 0, b"from 2").unwrap();
    mesh.at(2000);
    mesh.holding.push(0);
    mesh.send(3, 0, b"from 3").unwrap();
    mesh.send(4, 0, b"from 4").unwrap();
    mesh.release();
    assert!(mesh.got(0, b"from 3") && mesh.got(0, b"from 4"));
    assert_eq!(mesh.closes(1, CLOSE_TO_MAKE_ROOM, true), 1);
    assert_eq!(mesh.closes(2, CLOSE_TO_MAKE_ROOM, true), 1);
    assert_eq!(mesh.closes(0, CLOSE_TO_MAKE_ROOM, false), 2, "both told");
}

/// With every eviction's close waiting for a poll, a full table finds no room.
#[test]
fn a_full_farewell_queue_leaves_no_room() {
    let mut mesh: Mesh<Tiny> = Mesh::new(4);
    mesh.send(1, 0, b"from 1").unwrap();
    mesh.send(2, 0, b"from 2").unwrap();
    let endpoint = &mesh.nodes[0].endpoint;
    let newcomer = (
        mesh.nodes[3].endpoint.identity().unwrap().peer_id(),
        Context::new(b"session").unwrap(),
    );
    let room_with = |farewell_free| {
        super::super::room::<Tiny>(
            &endpoint.sessions,
            &endpoint.dials,
            &endpoint.upgrades,
            &endpoint.queues,
            None,
            farewell_free,
            &newcomer,
            mesh.t(),
            || 0,
        )
    };
    assert!(matches!(room_with(true), Room::Evict(_)));
    // The next poll sends the closes waiting: the newcomer tries again soon.
    assert_eq!(
        room_with(false),
        Room::Full(Some(mesh.t().saturating_add(crate::handshake::BUSY_FLOOR)))
    );
}

// --- the upgrades a responder answers -------------------------------------------------------

crate::profile! {
    /// A server whose overall KEM bucket covers three upgrades answered at
    /// once, three operations each.
    Thrifty: Server { kem_burst: 9, kem_rate_per_second: 3 }
}

crate::profile! {
    /// A server whose overall KEM bucket covers sixteen upgrades answered at
    /// once: two from one source.
    Shared: Server { kem_burst: 48, kem_rate_per_second: 48 }
}

/// Nodes `from` each open a session with node 0 at the same instant: their
/// first contacts are held, then reach node 0 together.
fn at_once<C: Config>(mesh: &mut Mesh<C>, from: &[usize]) {
    mesh.holding.push(0);
    for &i in from {
        let data = [u8::try_from(i).unwrap()];
        mesh.send(i, 0, &data).unwrap();
    }
    mesh.release_to(0);
}

/// Scenario: beyond what its KEM budget covers, a responder answers a new
/// opening BUSY. Four peers open at once with a server whose overall bucket
/// covers three upgrades: three are delivered at once, the fourth is told
/// BUSY, ends nothing, and is delivered once the bucket refilled. No object
/// of an upgrade admitted ever found the bucket empty.
#[test]
fn beyond_its_kem_budget_a_responder_answers_busy() {
    let mut mesh: Mesh<Thrifty> = Mesh::new(5);
    at_once(&mut mesh, &[1, 2, 3, 4]);
    for i in 1..=3u8 {
        assert!(mesh.got(0, &[i]), "{i} delivered at once");
    }
    assert!(!mesh.got(0, &[4]), "the fourth told BUSY");
    assert!(reopen_failures(&mesh, 4).is_empty(), "BUSY ends nothing");
    let start = mesh.now;
    run_to(&mut mesh, start + 10_000);
    assert!(mesh.got(0, &[4]), "delivered once the bucket refilled");
    assert_eq!(mesh.nodes[0].endpoint.kem_rates.refused, 0);
}

/// Scenario: one source has no more than its share of the upgrades a
/// responder answers. Three peers behind one address open at once, and one
/// from another address: the first two from the shared address and the one
/// from the other are delivered at once, the third from the shared address
/// is told BUSY, and is delivered once one of the others has upgraded.
#[test]
fn one_source_has_no_more_than_its_share_of_the_upgrades_answered() {
    let mut mesh: Mesh<Shared> = Mesh::new(5);
    for (i, port) in [(1, 1u8), (2, 2), (3, 3)] {
        mesh.nodes[i].source = [192, 0, 2, 7, 0, port];
    }
    at_once(&mut mesh, &[1, 2, 3, 4]);
    assert!(
        mesh.got(0, &[1]) && mesh.got(0, &[2]),
        "two from one source"
    );
    assert!(mesh.got(0, &[4]), "another source is served");
    assert!(!mesh.got(0, &[3]), "the third from the source told BUSY");
    assert!(reopen_failures(&mesh, 3).is_empty(), "BUSY ends nothing");
    let start = mesh.now;
    run_to(&mut mesh, start + 2_000);
    assert!(mesh.got(0, &[3]));
}
