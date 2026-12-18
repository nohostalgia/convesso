//! The tokio driver on real sockets, over the loopback, against a relay in
//! the same process (`DESIGN.md §5`): the node, and a handle per context.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::time::Duration;

use convesso_core::endpoint::{HintError, SendError};
use convesso_core::handshake::{
    Admission, Decision, DialError, Entropy, RefusalCode, ResponderError,
};
use convesso_core::identity::{Identity, PeerId};
use convesso_core::relay::Link;
use convesso_core::upgrade::UpgradeError;
use convesso_relay::{Config as RelayConfig, Open, Relay};
use convesso_tokio::entropy::{EntropyError, OsEntropy, SystemEntropy};
use convesso_tokio::relay_server::{Notice, RelayKeys};
use convesso_tokio::{
    Access, BoundPq, Config, Context, ContextEvent, ContextEvents, ContextOptions, Events, Node,
    NodeError, NodeEvent, PqKey, RelayLocation, StartError,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

fn identity(seed: u8) -> Identity {
    Identity::from_ed25519_seed(&[seed; 32]).unwrap()
}

fn pq_key(seed: u8) -> convesso_tokio::PqKey {
    PqKey::from_seed(&[seed; 64]).unwrap()
}

/// A relay on the loopback, UDP and TCP on one port; returns where it is.
async fn relay() -> RelayLocation {
    relay_with(100).await
}

/// A relay with the key of `seed`.
async fn relay_with(seed: u8) -> RelayLocation {
    relay_keeping(seed, RelayKeys::new(PqKey::from_seed(&[0xee; 64]).unwrap())).await
}

/// A relay with the key of `seed` and `keys`.
async fn relay_keeping(seed: u8, keys: RelayKeys) -> RelayLocation {
    let identity = identity(seed);
    let address = *identity.address();
    // UDP and TCP on one port: a port the system gives for UDP may be one it
    // reserves for TCP (Windows), so try until both bind.
    let (udp, listener, port) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            break (udp, listener, port);
        }
    };
    let relay_pq_hash = keys.pq.pq_key_hash();
    let relay = Relay::new(
        identity,
        relay_pq_hash,
        Open,
        OsEntropy,
        RelayConfig::default(),
        convesso_core::time::Instant::from_millis(0),
    )
    .unwrap();
    tokio::spawn(convesso_tokio::relay_server::serve(
        relay, keys, udp, listener,
    ));
    RelayLocation {
        address,
        pq: BoundPq::ExpectedHash(relay_pq_hash),
        host: format!("127.0.0.1:{port}"),
        tls: false,
    }
}

async fn start(seed: u8, relay: Option<&RelayLocation>) -> (Node, Events) {
    convesso_tokio::start(
        identity(seed),
        pq_key(seed),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            relay: relay.cloned(),
            ..Config::default()
        },
    )
    .await
    .unwrap()
}

/// Opens `name` on `node`, everyone admitted, `events` waiting at most.
async fn open(node: &Node, name: &[u8], events: usize) -> (Context, ContextEvents) {
    open_with(
        node,
        name,
        Access::Everyone {
            pq: BoundPq::EphemeralUnauthenticated,
        },
        events,
    )
    .await
}

async fn open_with(
    node: &Node,
    name: &[u8],
    access: Access,
    events: usize,
) -> (Context, ContextEvents) {
    node.context(
        name,
        ContextOptions {
            access,
            events,
            ..ContextOptions::new(Access::Everyone {
                pq: BoundPq::EphemeralUnauthenticated,
            })
        },
    )
    .await
    .unwrap()
}

/// A node with one context, `app`.
async fn node(
    seed: u8,
    relay: Option<&RelayLocation>,
    events: usize,
) -> (Node, Events, Context, ContextEvents) {
    let (node, node_events) = start(seed, relay).await;
    let (app, app_events) = open(&node, b"app", events).await;
    (node, node_events, app, app_events)
}

/// The next event that `pick` takes, skipping others, within two seconds.
async fn next<T>(events: &mut ContextEvents, mut pick: impl FnMut(ContextEvent) -> Option<T>) -> T {
    timeout(Duration::from_secs(2), async {
        loop {
            match events.next().await {
                Some(event) => {
                    if let Some(found) = pick(event) {
                        return found;
                    }
                }
                None => panic!("the context closed"),
            }
        }
    })
    .await
    .expect("an event within two seconds")
}

/// The next datagram event, skipping others, within two seconds.
async fn datagram(events: &mut ContextEvents) -> (Vec<u8>, bool) {
    next(events, |event| match event {
        ContextEvent::Datagram { data, relayed, .. } => Some((data, relayed)),
        _ => None,
    })
    .await
}

/// The next close, skipping others, within two seconds.
async fn closed(events: &mut ContextEvents) -> (PeerId, u16, bool) {
    next(events, |event| match event {
        ContextEvent::Closed {
            peer,
            code,
            by_peer,
        } => Some((peer, code, by_peer)),
        _ => None,
    })
    .await
}

/// Every event already waiting, without waiting for more.
async fn waiting(events: &mut ContextEvents) -> Vec<ContextEvent> {
    let mut got = Vec::new();
    while let Ok(Some(event)) = timeout(Duration::from_millis(50), events.next()).await {
        got.push(event);
    }
    got
}

/// Waits until `node` has an established link: it answered keep-alives.
async fn reachable(node: &Node) {
    node.set_reachable(true).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while node.stats().await.unwrap().keepalives_received == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a link within two seconds");
}

/// Gives each of two nodes the other's address.
async fn hints(a: &Node, b: &Node) {
    a.set_hint(b.address().peer_id(), b.local_addr())
        .await
        .unwrap();
    b.set_hint(a.address().peer_id(), a.local_addr())
        .await
        .unwrap();
}

/// Waits `ms` milliseconds of real time: what a packet over the loopback
/// takes, with room.
async fn settle(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

// --- the start ------------------------------------------------------------------------

struct Failing;

impl Entropy for Failing {
    fn fill(&mut self, _dest: &mut [u8]) {
        unreachable!("never used: the check fails first")
    }
}

impl SystemEntropy for Failing {
    fn check(&mut self) -> Result<(), EntropyError> {
        Err(EntropyError("injected".into()))
    }
}

/// Scenario: a generator failure stops the start, before any socket exists.
#[tokio::test]
async fn a_generator_failure_stops_the_start() {
    let result =
        convesso_tokio::start_with(identity(1), pq_key(1), Config::default(), Failing).await;
    match result {
        Err(StartError::Entropy(error)) => assert!(error.to_string().contains("generator")),
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("a node started without entropy"),
    }
}

// --- datagrams through a relay, and the paths -----------------------------------------

/// Scenario: two applications exchange datagrams through a relay, knowing
/// only each other's key and the relay's; and every packet their sockets sent
/// is one the core output, on the path it named.
#[tokio::test]
async fn two_nodes_exchange_datagrams_through_a_relay() {
    let relay = relay().await;
    let (a, _a_node, a_app, mut a_events) = node(1, Some(&relay), 64).await;
    let (b, _b_node, b_app, mut b_events) = node(2, Some(&relay), 64).await;
    reachable(&b).await;
    a_app
        .send(b.address(), b"hello from a".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_events).await,
        (b"hello from a".to_vec(), true)
    );
    b_app
        .send(a.address(), b"hello from b".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut a_events).await,
        (b"hello from b".to_vec(), true)
    );
    for node in [&a, &b] {
        let stats = node.stats().await.unwrap();
        assert_eq!(stats.udp_sent, stats.core_udp_outputs, "{stats:?}");
        assert_eq!(
            stats.frames_sent + stats.keepalives_sent,
            stats.core_link_outputs,
            "{stats:?}"
        );
    }
}

/// Scenarios: with a hint, two applications talk directly, marked direct, and
/// B never needs the relay; A, which has a relay pinned, handles B's datagrams
/// as direct packets, not relay packets; the relay and the peer see the same
/// local port.
#[tokio::test]
async fn a_hint_gives_a_direct_path_on_the_same_socket() {
    let relay = relay().await;
    let (a, mut a_node, a_app, mut a_events) = node(3, Some(&relay), 64).await;
    let (b, _b_node, b_app, mut b_events) = node(4, Some(&relay), 64).await;
    let (c, _c_node, _c_app, mut c_events) = node(10, Some(&relay), 64).await;
    // A sends to C through the relay first: its UDP to the relay is proven,
    // and the relay reports the address it sees. At rest it would not be.
    reachable(&c).await;
    a_app
        .send(c.address(), b"through the relay".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut c_events).await,
        (b"through the relay".to_vec(), true)
    );
    let observed = timeout(Duration::from_secs(2), async {
        loop {
            match a_node.next().await {
                Some(NodeEvent::ObservedAddress {
                    link: Link::Udp,
                    address,
                }) => return address,
                Some(_) => {}
                None => panic!("the node stopped"),
            }
        }
    })
    .await
    .expect("the relay reports the UDP address it sees");
    a.set_hint(b.address().peer_id(), b.local_addr())
        .await
        .unwrap();
    a_app
        .send(b.address(), b"over the loopback".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_events).await,
        (b"over the loopback".to_vec(), false)
    );
    b_app.send(a.address(), b"and back".to_vec()).await.unwrap();
    assert_eq!(datagram(&mut a_events).await, (b"and back".to_vec(), false));
    // One socket: the port the relay saw is the one B's datagrams came from.
    assert_eq!(observed.port(), a.local_addr().port());
    let stats = b.stats().await.unwrap();
    assert_eq!(stats.links_opened, 0, "B never needed the relay");
}

/// Scenario: a send's error reaches the application, and nothing is sent.
#[tokio::test]
async fn a_send_error_reaches_the_application() {
    let relay = relay().await;
    let (a, _a_node, a_app, _a_events) = node(5, Some(&relay), 64).await;
    let (b, _b_node, _b_app, _b_events) = node(6, Some(&relay), 64).await;
    let before = a.stats().await.unwrap();
    assert!(matches!(
        a_app.send(b.address(), vec![0; 2000]).await,
        Err(NodeError::Send(SendError::TooLarge { .. }))
    ));
    let (_c, _c_node, c_app, _c_events) = node(7, None, 64).await;
    assert_eq!(
        c_app.send(b.address(), b"no relay, no hint".to_vec()).await,
        Err(NodeError::Send(SendError::NoPath))
    );
    assert_eq!(a.stats().await.unwrap().udp_sent, before.udp_sent);
}

// --- contexts ---------------------------------------------------------------------------

/// Scenario: two libraries on one node see only their own: each handle's
/// stream carries its context's connection and datagrams alone, and closing
/// the session in one leaves the other's.
#[tokio::test]
async fn two_libraries_on_one_node_see_only_their_own() {
    let (a, _a_node) = start(11, None).await;
    let (b, _b_node) = start(12, None).await;
    hints(&a, &b).await;
    let (a_chat, _a_chat_events) = open(&a, b"example.org/chat/1", 64).await;
    let (a_files, _a_files_events) = open(&a, b"example.org/files/1", 64).await;
    let (_b_chat, mut b_chat_events) = open(&b, b"example.org/chat/1", 64).await;
    let (_b_files, mut b_files_events) = open(&b, b"example.org/files/1", 64).await;

    a_chat.send(b.address(), b"chat".to_vec()).await.unwrap();
    a_files.send(b.address(), b"files".to_vec()).await.unwrap();
    assert_eq!(datagram(&mut b_chat_events).await.0, b"chat".to_vec());
    assert_eq!(datagram(&mut b_files_events).await.0, b"files".to_vec());
    settle(100).await;
    assert!(waiting(&mut b_chat_events).await.is_empty());
    assert!(waiting(&mut b_files_events).await.is_empty());

    a_chat.close(b.address().peer_id(), 0x0100).await.unwrap();
    let a_peer = a.address().peer_id();
    assert_eq!(closed(&mut b_chat_events).await, (a_peer, 0x0100, true));
    a_files
        .send(b.address(), b"still here".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_files_events).await.0,
        b"still here".to_vec()
    );
    assert!(waiting(&mut b_files_events).await.is_empty());
}

/// Scenario: a dropped handle closes its context: both peers' sessions in it
/// are closed with an authenticated close, the context is no longer served,
/// and the node's other contexts go on.
#[tokio::test]
async fn a_dropped_handle_closes_its_context() {
    let (a, _a_node, a_app, _a_events) = node(13, None, 64).await;
    let (b, _b_node, b_app, mut b_events) = node(14, None, 64).await;
    let (c, _c_node, c_app, mut c_events) = node(15, None, 64).await;
    let (a_other, _a_other_events) = open(&a, b"other", 64).await;
    let (_b_other, mut b_other_events) = open(&b, b"other", 64).await;
    hints(&a, &b).await;
    hints(&a, &c).await;
    b_app.send(a.address(), b"b".to_vec()).await.unwrap();
    c_app.send(a.address(), b"c".to_vec()).await.unwrap();
    a_other.send(b.address(), b"other".to_vec()).await.unwrap();
    assert_eq!(datagram(&mut b_other_events).await.0, b"other".to_vec());
    settle(200).await;

    drop(a_app);
    let a_peer = a.address().peer_id();
    assert_eq!(
        closed(&mut b_events).await,
        (a_peer, convesso_tokio::DROPPED, true)
    );
    assert_eq!(
        closed(&mut c_events).await,
        (a_peer, convesso_tokio::DROPPED, true)
    );
    // No longer served: B's datagram in it starts a handshake that meets
    // silence.
    let sent = a.stats().await.unwrap().udp_sent;
    b_app.send(a.address(), b"again".to_vec()).await.unwrap();
    settle(300).await;
    assert_eq!(a.stats().await.unwrap().udp_sent, sent, "A answers nothing");
    // The other context goes on.
    a_other
        .send(b.address(), b"other again".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_other_events).await.0,
        b"other again".to_vec()
    );
}

/// Scenario: a dial-only context is reached by no one: the session it dials
/// carries datagrams both ways, and another peer's first contact meets
/// silence.
#[tokio::test]
async fn a_dial_only_context_is_reached_by_no_one() {
    let (a, _a_node) = start(16, None).await;
    let (a_app, mut a_events) = open_with(
        &a,
        b"app",
        Access::DialOnly {
            pq: BoundPq::EphemeralUnauthenticated,
        },
        64,
    )
    .await;
    let (b, _b_node, b_app, mut b_events) = node(17, None, 64).await;
    let (c, _c_node, c_app, _c_events) = node(18, None, 64).await;
    hints(&a, &b).await;
    hints(&a, &c).await;

    a_app.send(b.address(), b"out".to_vec()).await.unwrap();
    assert_eq!(datagram(&mut b_events).await.0, b"out".to_vec());
    b_app.send(a.address(), b"back".to_vec()).await.unwrap();
    assert_eq!(datagram(&mut a_events).await.0, b"back".to_vec());

    let sent = a.stats().await.unwrap().udp_sent;
    c_app.send(a.address(), b"knock".to_vec()).await.unwrap();
    settle(300).await;
    assert_eq!(a.stats().await.unwrap().udp_sent, sent, "silence towards C");
    assert!(waiting(&mut a_events).await.is_empty());
}

/// Scenario: a context opened twice is refused, and so is the relay context;
/// the open context is unchanged.
#[tokio::test]
async fn a_context_opened_twice_is_refused() {
    let (a, _a_node, a_app, _a_events) = node(19, None, 64).await;
    let (b, _b_node, _b_app, mut b_events) = node(20, None, 64).await;
    hints(&a, &b).await;
    for access in [
        Access::Everyone {
            pq: BoundPq::EphemeralUnauthenticated,
        },
        Access::DialOnly {
            pq: BoundPq::EphemeralUnauthenticated,
        },
    ] {
        let refused = a
            .context(
                b"app",
                ContextOptions {
                    access,
                    ..ContextOptions::new(Access::Everyone {
                        pq: BoundPq::EphemeralUnauthenticated,
                    })
                },
            )
            .await;
        assert!(matches!(
            refused,
            Err(NodeError::Context(ResponderError::AlreadyServed))
        ));
    }
    assert!(matches!(
        a.context(
            convesso_core::relay::CONTEXT,
            ContextOptions::new(Access::Everyone {
                pq: BoundPq::EphemeralUnauthenticated
            })
        )
        .await,
        Err(NodeError::Context(ResponderError::RelayContext))
    ));
    a_app
        .send(b.address(), b"unchanged".to_vec())
        .await
        .unwrap();
    assert_eq!(datagram(&mut b_events).await.0, b"unchanged".to_vec());
}

/// Admits the peers named, refusing every other with `0x0123`.
struct Only(Vec<PeerId>);

impl Admission for Only {
    fn admit(&mut self, peer: &PeerId, _context: &[u8]) -> Decision {
        if self.0.contains(peer) {
            Decision::Accept {
                psk: None,
                pq: BoundPq::EphemeralUnauthenticated,
            }
        } else {
            Decision::Refuse {
                code: RefusalCode::application(0x0123).unwrap(),
                psk: None,
            }
        }
    }

    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        BoundPq::EphemeralUnauthenticated
    }
}

/// Scenario: a narrowed access closes the sessions no longer admitted: from a
/// policy admitting A and B to one bound to A.
#[tokio::test]
async fn a_narrowed_access_closes_the_sessions_no_longer_admitted() {
    let (a, _a_node, a_app, mut a_events) = node(21, None, 64).await;
    let (b, _b_node, b_app, mut b_events) = node(22, None, 64).await;
    let (s, _s_node) = start(23, None).await;
    let policy = Only(vec![a.address().peer_id(), b.address().peer_id()]);
    let (s_app, mut s_events) = open_with(&s, b"app", Access::Admit(Box::new(policy)), 64).await;
    hints(&s, &a).await;
    hints(&s, &b).await;
    a_app.send(s.address(), b"a".to_vec()).await.unwrap();
    b_app.send(s.address(), b"b".to_vec()).await.unwrap();
    datagram(&mut s_events).await;
    datagram(&mut s_events).await;

    s_app
        .set_access(
            Access::Bound {
                peer: a.address().peer_id(),
                pq: BoundPq::ExpectedHash(pq_key(21).pq_key_hash()),
            },
            0x0200,
        )
        .await
        .unwrap();
    let s_peer = s.address().peer_id();
    assert_eq!(closed(&mut b_events).await, (s_peer, 0x0200, true));
    s_app
        .send(a.address(), b"still admitted".to_vec())
        .await
        .unwrap();
    assert_eq!(datagram(&mut a_events).await.0, b"still admitted".to_vec());
    assert!(
        !waiting(&mut a_events)
            .await
            .iter()
            .any(|e| matches!(e, ContextEvent::Closed { .. }))
    );
}

// --- the application's pace -------------------------------------------------------------

/// Scenario: a slow reader of one context holds back no other: the unread
/// context's datagrams beyond its stream's room are dropped and counted, the
/// other's keep arriving, and the node answers its commands.
#[tokio::test]
async fn a_slow_reader_of_one_context_holds_back_no_other() {
    let (a, _a_node, a_app, _a_events) = node(24, None, 64).await;
    let (a_fast, _a_fast_events) = open(&a, b"fast", 64).await;
    let (b, _b_node, _b_app, mut b_slow) = node(25, None, 4).await;
    let (_b_fast, mut b_fast) = open(&b, b"fast", 64).await;
    hints(&a, &b).await;
    a_app.send(b.address(), b"open".to_vec()).await.unwrap();
    a_fast.send(b.address(), b"open".to_vec()).await.unwrap();
    settle(200).await;
    // B reads nothing of `app` now.
    for i in 0u8..20 {
        a_app.send(b.address(), vec![i; 8]).await.unwrap();
        a_fast.send(b.address(), vec![i; 8]).await.unwrap();
    }
    settle(300).await;
    let stats = timeout(Duration::from_millis(200), b.stats())
        .await
        .expect("B answers while a stream is full")
        .unwrap();
    assert!(stats.udp_received >= 40, "B kept reading: {stats:?}");
    assert!(
        stats.datagrams_dropped >= 16,
        "beyond the room, dropped: {stats:?}"
    );
    let fast: Vec<Vec<u8>> = waiting(&mut b_fast)
        .await
        .into_iter()
        .filter_map(|e| match e {
            ContextEvent::Datagram { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(fast.len(), 21, "every datagram of the other context");
    let slow = waiting(&mut b_slow).await;
    assert_eq!(slow.len(), 4, "the slow context's stream holds its room");
}

/// Scenario: a full event stream loses no event without data: once the
/// application reads again, it finds each peer's latest connection or close.
#[tokio::test]
async fn a_full_event_stream_loses_no_event_without_data() {
    let (s, _s_node, s_app, mut s_events) = node(26, None, 1).await;
    let mut peers = Vec::new();
    for seed in 27..30 {
        let (p, p_node, p_app, p_events) = node(seed, None, 64).await;
        hints(&s, &p).await;
        peers.push((p, p_node, p_app, p_events));
    }
    // One event fills S's stream; the rest wait aside.
    for (p, ..) in &peers {
        s_app.send(p.address(), b"hi".to_vec()).await.unwrap();
    }
    settle(300).await;
    for (p, ..) in &peers[..2] {
        s_app.close(p.address().peer_id(), 0x0300).await.unwrap();
    }
    // The third peer closes its side.
    peers[2]
        .2
        .close(s.address().peer_id(), 0x0301)
        .await
        .unwrap();
    settle(300).await;
    let got = waiting(&mut s_events).await;
    for (i, (p, ..)) in peers.iter().enumerate() {
        let peer = p.address().peer_id();
        let latest = got
            .iter()
            .rev()
            .find(|e| match e {
                ContextEvent::Connected { peer: p } | ContextEvent::Closed { peer: p, .. } => {
                    *p == peer
                }
                _ => false,
            })
            .unwrap_or_else(|| panic!("peer {i}: no event in {got:?}"));
        if i == 2 {
            assert_eq!(
                *latest,
                ContextEvent::Closed {
                    peer,
                    code: 0x0301,
                    by_peer: true
                }
            );
        } else {
            assert!(
                matches!(latest, ContextEvent::Connected { .. }),
                "a close made here raises no event: {latest:?}"
            );
        }
    }
}

// --- the relay and the hints changed while running ------------------------------------

/// The next node event `pick` takes, skipping others, within two seconds;
/// with every event skipped on the way.
async fn node_event<T>(
    events: &mut Events,
    mut pick: impl FnMut(&NodeEvent) -> Option<T>,
) -> (T, Vec<NodeEvent>) {
    let mut skipped = Vec::new();
    timeout(Duration::from_secs(2), async {
        loop {
            let event = events.next().await.expect("the node stopped");
            if let Some(found) = pick(&event) {
                return (found, skipped);
            }
            skipped.push(event);
        }
    })
    .await
    .expect("a node event within two seconds")
}

/// Scenario: a node moves to another relay without restarting: its socket
/// and contexts stay, its registration on the old relay ends, it registers on
/// the new one, and the session carries datagrams through it.
#[tokio::test]
async fn a_node_moves_to_another_relay_without_restarting() {
    let r1 = relay_with(100).await;
    let r2 = relay_with(101).await;
    let (a, _a_node, a_app, _a_events) = node(40, Some(&r1), 64).await;
    let (b, mut b_node, _b_app, mut b_events) = node(41, Some(&r1), 64).await;
    reachable(&b).await;
    a_app
        .send(b.address(), b"through r1".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_events).await,
        (b"through r1".to_vec(), true)
    );
    let b_local = b.local_addr();
    // R1's events, read.
    while let Ok(Some(_)) = timeout(Duration::from_millis(50), b_node.next()).await {}

    b.set_relay(Some(r2.clone())).await.unwrap();
    let ((), skipped) = node_event(&mut b_node, |event| {
        matches!(event, NodeEvent::RelayAvailable).then_some(())
    })
    .await;
    assert!(
        !skipped
            .iter()
            .any(|event| matches!(event, NodeEvent::RelayUnavailable { .. })),
        "a move is not unavailability: {skipped:?}"
    );
    assert_eq!(b.local_addr(), b_local, "the same socket");
    assert_eq!(b.stats().await.unwrap().links_opened, 2);

    // A, still on R1, no longer reaches B there.
    a_app.send(b.address(), b"lost".to_vec()).await.unwrap();
    settle(300).await;
    assert!(
        !waiting(&mut b_events)
            .await
            .iter()
            .any(|event| matches!(event, ContextEvent::Datagram { .. })),
        "B left R1"
    );

    a.set_relay(Some(r2)).await.unwrap();
    a_app
        .send(b.address(), b"through r2".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_events).await,
        (b"through r2".to_vec(), true)
    );
}

/// Scenario: several hints reach a peer on a network with no relay: of three
/// addresses only the last reaches it, and the datagram arrives without
/// waiting for the first two to fail (the next attempt is a second away).
#[tokio::test]
async fn several_hints_reach_a_peer_on_a_network_with_no_relay() {
    let (a, _a_node, a_app, _a_events) = node(42, None, 64).await;
    let (b, _b_node, _b_app, mut b_events) = node(43, None, 64).await;
    // Two sockets that never answer.
    let silent = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    a.set_hints(
        b.address().peer_id(),
        vec![
            silent[0].local_addr().unwrap(),
            silent[1].local_addr().unwrap(),
            b.local_addr(),
        ],
    )
    .await
    .unwrap();
    a_app
        .send(b.address(), b"one of three".to_vec())
        .await
        .unwrap();
    let got = timeout(Duration::from_millis(500), datagram(&mut b_events))
        .await
        .expect("before the second attempt");
    assert_eq!(got, (b"one of three".to_vec(), false));
}

/// Scenario: hints refused leave the old ones: nine are refused, naming the
/// limit, and the one given before still reaches the peer.
#[tokio::test]
async fn hints_refused_leave_the_old_ones() {
    let (a, _a_node, a_app, _a_events) = node(44, None, 64).await;
    let (b, _b_node, _b_app, mut b_events) = node(45, None, 64).await;
    a.set_hint(b.address().peer_id(), b.local_addr())
        .await
        .unwrap();
    let nine = (0..9u16)
        .map(|i| SocketAddr::from(([127, 0, 0, 1], 9000 + i)))
        .collect();
    assert_eq!(
        a.set_hints(b.address().peer_id(), nine).await,
        Err(NodeError::Hint(HintError::TooMany { hints: 9, max: 8 }))
    );
    a_app
        .send(b.address(), b"still hinted".to_vec())
        .await
        .unwrap();
    assert_eq!(
        datagram(&mut b_events).await,
        (b"still hinted".to_vec(), false)
    );
}

/// Without the feature `tls`, a relay asking for TLS is refused at start and
/// at a move, naming the feature, and the old relay stays.
#[cfg(not(feature = "tls"))]
#[tokio::test]
async fn tls_without_the_feature_is_refused() {
    let plain = relay().await;
    let wrapped = RelayLocation {
        tls: true,
        ..plain.clone()
    };
    let started = convesso_tokio::start(
        identity(46),
        pq_key(46),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            relay: Some(wrapped.clone()),
            ..Config::default()
        },
    )
    .await;
    assert!(matches!(started, Err(StartError::NoTls)));
    let (a, mut a_node, _a_app, _a_events) = node(46, Some(&plain), 64).await;
    assert_eq!(a.set_relay(Some(wrapped)).await, Err(NodeError::NoTls));
    a.set_reachable(true).await.unwrap();
    node_event(&mut a_node, |event| {
        matches!(event, NodeEvent::RelayAvailable).then_some(())
    })
    .await;
}

/// Options open to every peer, which the application would authenticate.
fn everyone() -> ContextOptions {
    ContextOptions::new(Access::Everyone {
        pq: BoundPq::EphemeralUnauthenticated,
    })
}

// --- the core's session controls -------------------------------------------------------

/// Two nodes with no relay, each with `app` opened with `options`, each
/// knowing where the other is.
async fn pair_with(options: impl Fn() -> ContextOptions) -> [(Node, Context, ContextEvents); 2] {
    let (a, _a_events) = start(31, None).await;
    let (b, _b_events) = start(32, None).await;
    a.set_hint(b.address().peer_id(), b.local_addr())
        .await
        .unwrap();
    b.set_hint(a.address().peer_id(), a.local_addr())
        .await
        .unwrap();
    let (a_app, a_app_events) = a.context(b"app", options()).await.unwrap();
    let (b_app, b_app_events) = b.context(b"app", options()).await.unwrap();
    [(a, a_app, a_app_events), (b, b_app, b_app_events)]
}

/// Scenario: a session opened without data: the handle reports the
/// connection, and the session has keys.
#[tokio::test]
async fn a_session_opened_without_data() {
    let [(_a, a_app, mut a_events), (b, _b_app, _b_events)] = pair_with(everyone).await;
    let peer = b.address().peer_id();
    assert!(!a_app.is_live(peer).await.unwrap());
    a_app.connect(b.address()).await.unwrap();
    next(&mut a_events, |e| match e {
        ContextEvent::Connected { peer: p } if p == peer => Some(()),
        _ => None,
    })
    .await;
    assert!(a_app.is_live(peer).await.unwrap());
    // The peer announced its candidates in the session, or none: either way
    // the call answers.
    let _ = a_app.peer_candidates(peer).await.unwrap();
}

/// Scenario: a keep-alive interval below a minute is refused; the pinned
/// relay is the one given.
#[tokio::test]
async fn a_keepalive_interval_below_a_minute_is_refused() {
    let relay = relay().await;
    let (node, _events) = start(33, Some(&relay)).await;
    assert!(matches!(
        node.set_relay_keepalive(Duration::from_secs(30)).await,
        Err(NodeError::KeepAlive(_))
    ));
    node.set_relay_keepalive(Duration::from_secs(120))
        .await
        .unwrap();
    assert_eq!(node.relay().await.unwrap(), Some(relay));
}

/// Scenario: the passive keepalive of a peer with no session is refused.
#[tokio::test]
async fn the_passive_keepalive_of_a_peer_with_no_session() {
    let (_node, _events, app, _app_events) = node(34, None, 16).await;
    assert_eq!(
        app.set_passive_keepalive(identity(35).peer_id(), true)
            .await,
        Err(NodeError::NoSession)
    );
}

/// Scenario: options left out change nothing: a first datagram arrives as a
/// datagram, after the connection.
#[tokio::test]
async fn options_left_out_change_nothing() {
    let [(a, a_app, _a_events), (b, _b_app, mut b_events)] = pair_with(everyone).await;
    a_app.send(b.address(), b"plain".to_vec()).await.unwrap();
    let peer = a.address().peer_id();
    let connected = next(&mut b_events, |e| match e {
        ContextEvent::Connected { peer: p } if p == peer => Some(Ok(())),
        ContextEvent::Datagram { data, .. } => Some(Err(data)),
        _ => None,
    })
    .await;
    assert_eq!(connected, Ok(()), "the connection first");
    let first = next(&mut b_events, |e| match e {
        ContextEvent::Datagram { data, .. } => Some(data),
        _ => None,
    })
    .await;
    assert_eq!(first, b"plain".to_vec());
}

/// Scenario: holding a peer with no session is refused with the core's error.
#[tokio::test]
async fn holding_a_peer_with_no_session_is_refused() {
    let (_node, _events, app, _app_events) = node(36, None, 16).await;
    assert_eq!(
        app.hold(identity(37).peer_id(), true).await,
        Err(NodeError::NoSession)
    );
}

// --- freshness across starts ------------------------------------------------------------

/// Node 33, with `epoch` or the clock's, and node 34, each with `app` open
/// and knowing where the other is; returns them, B's events last.
async fn started_pair(
    epoch: Option<u64>,
    b: Option<(Node, Context, ContextEvents)>,
) -> (Node, Context, (Node, Context, ContextEvents)) {
    let (a, _) = convesso_tokio::start(
        identity(33),
        pq_key(33),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            boot_epoch: epoch,
            ..Config::default()
        },
    )
    .await
    .unwrap();
    let b = match b {
        Some(b) => b,
        None => {
            let (node, _) = start(34, None).await;
            let (app, events) = node
                .context(
                    b"app",
                    ContextOptions::new(Access::Everyone {
                        pq: BoundPq::EphemeralUnauthenticated,
                    }),
                )
                .await
                .unwrap();
            (node, app, events)
        }
    };
    a.set_hint(b.0.address().peer_id(), b.0.local_addr())
        .await
        .unwrap();
    b.0.set_hint(a.address().peer_id(), a.local_addr())
        .await
        .unwrap();
    let (a_app, _) = a
        .context(
            b"app",
            ContextOptions::new(Access::Everyone {
                pq: BoundPq::EphemeralUnauthenticated,
            }),
        )
        .await
        .unwrap();
    (a, a_app, b)
}

/// The next datagram B's application gets.
async fn next_datagram(events: &mut ContextEvents) -> Vec<u8> {
    next(events, |e| match e {
        ContextEvent::Datagram { data, .. } => Some(data),
        _ => None,
    })
    .await
}

/// Scenario: two starts of a tokio node are ordered. A starts, sends B a
/// datagram, stops, starts again a moment later and sends again: both
/// sessions open and both datagrams arrive.
#[tokio::test]
async fn two_starts_of_a_tokio_node_are_ordered() {
    let (a, a_app, mut b) = started_pair(None, None).await;
    a_app.send(b.0.address(), b"first".to_vec()).await.unwrap();
    assert_eq!(next_datagram(&mut b.2).await, b"first".to_vec());
    drop(a_app);
    drop(a);
    tokio::time::sleep(Duration::from_millis(20)).await;
    b.0.close_peer(identity(33).peer_id(), 0x0100)
        .await
        .unwrap();
    let (_a, a_app, mut b) = started_pair(None, Some(b)).await;
    a_app.send(b.0.address(), b"second".to_vec()).await.unwrap();
    assert_eq!(next_datagram(&mut b.2).await, b"second".to_vec());
}

/// Scenario: a clock set back delays, never refuses. A starts with an epoch,
/// then again with a lower one, as a clock set back would give: the session
/// opens, and the datagram arrives once, under its keys.
#[tokio::test]
async fn a_clock_set_back_delays_never_refuses() {
    let (a, a_app, mut b) = started_pair(Some(2_000), None).await;
    a_app.send(b.0.address(), b"first".to_vec()).await.unwrap();
    assert_eq!(next_datagram(&mut b.2).await, b"first".to_vec());
    drop(a_app);
    drop(a);
    tokio::time::sleep(Duration::from_millis(20)).await;
    b.0.close_peer(identity(33).peer_id(), 0x0100)
        .await
        .unwrap();
    let (_a, a_app, mut b) = started_pair(Some(1_000), Some(b)).await;
    a_app.send(b.0.address(), b"second".to_vec()).await.unwrap();
    assert_eq!(next_datagram(&mut b.2).await, b"second".to_vec());
    settle(300).await;
    assert!(
        !waiting(&mut b.2)
            .await
            .iter()
            .any(|e| matches!(e, ContextEvent::Datagram { .. })),
        "delivered once"
    );
}

// --- the upgrade ------------------------------------------------------------------------

/// Nodes `seeds`, each with `pq` open: A bound to B, authenticating it by
/// `a_pq`; B open to every peer, verifying each in the upper layer. They
/// reach each other through `relay` when given, else directly.
async fn pq_pair(
    seeds: [u8; 2],
    a_pq: BoundPq,
    relay: Option<&RelayLocation>,
) -> [(Node, Context, ContextEvents); 2] {
    let (a, _) = start(seeds[0], relay).await;
    let (b, _) = start(seeds[1], relay).await;
    let peer = b.address().peer_id();
    let (a_app, a_events) = open_with(&a, b"pq", Access::Bound { peer, pq: a_pq }, 64).await;
    let (b_app, b_events) = open_with(
        &b,
        b"pq",
        Access::Everyone {
            pq: BoundPq::VerifyUpperLayer,
        },
        64,
    )
    .await;
    if relay.is_some() {
        reachable(&b).await;
    } else {
        hints(&a, &b).await;
    }
    [(a, a_app, a_events), (b, b_app, b_events)]
}

/// A sends B a datagram in `pq` and B answers: each proved its static KEM
/// key, the hashes are those each publishes, and B's application vouches
/// for A. Whether the datagrams were relayed, and the UDP packets each sent.
async fn upgrade_between(
    [(a, a_app, mut a_events), (b, b_app, mut b_events)]: [(Node, Context, ContextEvents); 2],
) -> (bool, [u64; 2]) {
    a_app.send(b.address(), b"hello".to_vec()).await.unwrap();
    let (data, relayed) = datagram(&mut b_events).await;
    assert_eq!(data, b"hello");
    let (a_id, b_id) = (a.address().peer_id(), b.address().peer_id());
    assert_eq!(
        a_app.peer_pq_hash(b_id).await.unwrap(),
        Some(b.pq_key_hash())
    );
    assert_eq!(
        b_app.peer_pq_hash(a_id).await.unwrap(),
        Some(a.pq_key_hash())
    );
    let binding = b_app.channel_binding(a_id).await.unwrap().unwrap();
    assert_eq!(a_app.channel_binding(b_id).await.unwrap(), Some(binding));
    assert!(b_app.vouch(a_id, binding).await.unwrap());
    b_app.send(a.address(), b"back".to_vec()).await.unwrap();
    assert_eq!(datagram(&mut a_events).await, (b"back".to_vec(), relayed));
    let mut sent = [0; 2];
    for (node, sent) in [&a, &b].into_iter().zip(&mut sent) {
        let stats = node.stats().await.unwrap();
        assert!(stats.kem_operations > 0, "{stats:?}");
        *sent = stats.udp_sent;
    }
    (relayed, sent)
}

/// Scenario: two tokio nodes upgrade through the relay and directly. A
/// expects B's KEM key by its hash, B verifies A's in the upper layer: both
/// sessions upgrade, each side reports the key the other proved, and the
/// application's vouch holds.
///
/// Scenario: the tokio node answers each KEM operation before its next
/// packet. Directly, each side sends seven packets, the opening's on a wire
/// that loses nothing: an object dropped because the upgrade's slot was
/// still taken would be sent again, and counted.
#[tokio::test]
async fn two_nodes_upgrade_through_the_relay_and_directly() {
    let relay = relay().await;
    let expected = BoundPq::ExpectedHash(pq_key(71).pq_key_hash());
    let (relayed, _) = upgrade_between(pq_pair([70, 71], expected, Some(&relay)).await).await;
    assert!(relayed);
    let expected = BoundPq::ExpectedHash(pq_key(73).pq_key_hash());
    let (relayed, sent) = upgrade_between(pq_pair([72, 73], expected, None).await).await;
    assert!(!relayed);
    assert_eq!(sent, [7, 7], "nothing sent again");
}

/// Scenario: an open context names how it authenticates. A context bound to
/// a peer under another KEM key's hash than the one it proves: the dial
/// fails on the key, and nothing reaches the peer's application. (That
/// options naming no access do not build is [`ContextOptions`]'s own check.)
#[tokio::test]
async fn a_peer_under_another_key_hash_is_refused() {
    let wrong = BoundPq::ExpectedHash(pq_key(76).pq_key_hash());
    let [(_a, a_app, mut a_events), (b, _b_app, mut b_events)] =
        pq_pair([74, 75], wrong, None).await;
    a_app.send(b.address(), b"hello".to_vec()).await.unwrap();
    let (peer, error) = next(&mut a_events, |e| match e {
        ContextEvent::ReopenFailed { peer, error } => Some((peer, error)),
        _ => None,
    })
    .await;
    assert_eq!(peer, b.address().peer_id());
    assert_eq!(error, DialError::Upgrade(UpgradeError::KeyMismatch));
    assert!(
        !waiting(&mut b_events)
            .await
            .iter()
            .any(|e| matches!(e, ContextEvent::Datagram { .. })),
        "nothing reached B"
    );
}

/// Node `seed` pinned to `relay`, keeping the relay's key in `file`, until
/// it is registered; the KEM operations it ran.
async fn kept_relay_key(seed: u8, relay: &RelayLocation, file: &std::path::Path) -> u64 {
    let (node, mut events) = convesso_tokio::start(
        identity(seed),
        pq_key(seed),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            relay: Some(relay.clone()),
            relay_key_file: Some(file.to_owned()),
            ..Config::default()
        },
    )
    .await
    .unwrap();
    node.set_reachable(true).await.unwrap();
    node_event(&mut events, |event| {
        matches!(event, NodeEvent::RelayAvailable).then_some(())
    })
    .await;
    // The key is written off the node's task.
    settle(100).await;
    node.stats().await.unwrap().kem_operations
}

/// Scenario: the relay's key is kept once fetched. A node pinned to a relay
/// writes the relay's static key once its first relay session fetched it;
/// after a restart it loads it, encapsulates to it at once, and writes
/// nothing; a file holding another key is ignored, the key fetched again
/// and the file written again with it. Each start meets a relay just
/// started, with the same keys, so that only the node's side differs.
#[tokio::test]
async fn the_relay_key_is_kept_once_fetched() {
    let file = std::env::temp_dir().join(format!("convesso-relay-key-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let relay_key = PqKey::from_seed(&[0xee; 64]).unwrap();
    let fetched = kept_relay_key(80, &relay().await, &file).await;
    assert_eq!(std::fs::read(&file).unwrap(), relay_key.encapsulation_key());
    let written = std::fs::metadata(&file).unwrap().modified().unwrap();
    let loaded = kept_relay_key(80, &relay().await, &file).await;
    assert_eq!(
        std::fs::metadata(&file).unwrap().modified().unwrap(),
        written
    );
    // Held, the key spares the operation on the key that comes.
    assert_eq!(loaded + 1, fetched);
    std::fs::write(&file, pq_key(81).encapsulation_key()).unwrap();
    let again = kept_relay_key(80, &relay().await, &file).await;
    assert_eq!(again, fetched);
    assert_eq!(std::fs::read(&file).unwrap(), relay_key.encapsulation_key());
    std::fs::remove_file(&file).unwrap();
}

/// Hex digits of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Scenario: a stable entry survives the relay's restart. A relay starts
/// from a TOFU file holding a stable entry for A's key. A under another key
/// is closed, and the conflict reported with the hash kept; A under its key
/// is then served; and the file, written again at start, still holds the
/// entry alone.
#[tokio::test]
async fn a_stable_entry_survives_the_relay_restart() {
    let file = std::env::temp_dir().join(format!("convesso-relay-tofu-{}", std::process::id()));
    let a = identity(82).peer_id();
    let kept = pq_key(82).pq_key_hash();
    let written = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let entry = format!("R {} {} {written}\n", hex(a.as_bytes()), hex(&kept));
    std::fs::write(&file, &entry).unwrap();
    let (notices, mut noticed) = tokio::sync::mpsc::unbounded_channel();
    let relay = relay_keeping(
        101,
        RelayKeys {
            tofu_file: Some(file.clone()),
            notices: Some(notices),
            ..RelayKeys::new(PqKey::from_seed(&[0xee; 64]).unwrap())
        },
    )
    .await;
    let (other, other_events) = convesso_tokio::start(
        identity(82),
        pq_key(83),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            relay: Some(relay.clone()),
            ..Config::default()
        },
    )
    .await
    .unwrap();
    other.set_reachable(true).await.unwrap();
    let notice = timeout(Duration::from_secs(2), noticed.recv())
        .await
        .expect("a notice within two seconds")
        .unwrap();
    assert!(
        matches!(notice, Notice::Conflict { peer, kept: hash } if peer == a && hash == kept),
        "{notice:?}"
    );
    drop((other, other_events));
    let (node, mut events) = start(82, Some(&relay)).await;
    node.set_reachable(true).await.unwrap();
    node_event(&mut events, |event| {
        matches!(event, NodeEvent::RelayAvailable).then_some(())
    })
    .await;
    assert_eq!(std::fs::read_to_string(&file).unwrap(), entry);
    std::fs::remove_file(&file).unwrap();
}
