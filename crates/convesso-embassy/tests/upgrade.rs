//! The upgrade on the embedded driver (`PROTOCOL.md §3`): the runner's KEM,
//! a burst at the transport's pace, the node's static key, and the keys of
//! others it keeps.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use convesso_core::handshake::DialError;
use convesso_core::identity::{Address, PeerId};
use convesso_core::pq::BoundPq;
use convesso_core::storage::Mcu;
use convesso_core::upgrade::UpgradeError;
use convesso_embassy::kem::EK_LEN;
use convesso_embassy::rng::{RngFailed, SecureRng};
use convesso_embassy::{
    Access, Config, Context, ContextEvent, ContextEvents, ContextOptions, ContextSlot, Events,
    KeyStore, KnownKeys, Node, NodeEvent, PeerKey, PqKey, RelayLocation, Slot, StartError,
};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use support::{MemDatagrams, MemInterfaces, Net, RelayHost};
use tokio::time::timeout;

type TestNode = Node<'static, NoopRawMutex, Mcu, MemDatagrams>;
type TestContext = Context<'static, NoopRawMutex, Mcu, MemDatagrams>;
type TestEvents = ContextEvents<'static, NoopRawMutex, Mcu, MemDatagrams>;
type TestNodeEvents = Events<'static, NoopRawMutex, Mcu, MemDatagrams>;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn leak<T>(value: T) -> &'static mut T {
    Box::leak(Box::new(value))
}

/// A generator for tests: a counter, never failing.
struct TestRng(u64);

impl SecureRng for TestRng {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngFailed> {
        for byte in dest {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

/// The relay's key kept in memory, as flash would keep it, counting the
/// writes.
#[derive(Clone, Default)]
struct MemStore {
    key: Rc<RefCell<Option<[u8; EK_LEN]>>>,
    stores: Rc<Cell<u32>>,
}

impl KeyStore for MemStore {
    async fn load(&mut self, ek: &mut [u8; EK_LEN]) -> bool {
        match *self.key.borrow() {
            Some(key) => {
                *ek = key;
                true
            }
            None => false,
        }
    }

    async fn store(&mut self, ek: &[u8; EK_LEN]) {
        *self.key.borrow_mut() = Some(*ek);
        self.stores.set(self.stores.get() + 1);
    }
}

/// A started node, its one context `app`, and their events.
struct Board {
    node: TestNode,
    app: TestContext,
    events: TestEvents,
    node_events: TestNodeEvents,
    runner: tokio::task::JoinHandle<()>,
}

impl Board {
    fn address(&self) -> Address {
        self.node.address()
    }
}

/// What a board starts with.
struct Setup<S> {
    key: usize,
    ips: Vec<IpAddr>,
    port: u16,
    relay: Option<RelayLocation>,
    access: Access<'static>,
    store: S,
    peer_slots: usize,
}

impl Setup<()> {
    fn new(key: usize, at: &str, relay: Option<&RelayHost>, access: Access<'static>) -> Self {
        Self {
            key,
            ips: vec![ip(at)],
            port: 7500,
            relay: relay.map(location),
            access,
            store: (),
            peer_slots: 2,
        }
    }
}

impl<S> Setup<S> {
    fn store<T>(self, store: T) -> Setup<T> {
        Setup {
            key: self.key,
            ips: self.ips,
            port: self.port,
            relay: self.relay,
            access: self.access,
            store,
            peer_slots: self.peer_slots,
        }
    }
}

/// Where `relay` is, pinned by its keys.
fn location(relay: &RelayHost) -> RelayLocation {
    RelayLocation {
        address: relay.address,
        pq: BoundPq::ExpectedHash(relay.pq_hash),
        primary: relay.udp[0],
        other: relay.udp.get(1).copied(),
    }
}

/// Starts a board as `setup` says, its runner spawned on the `LocalSet`.
async fn board<S: KeyStore + 'static>(net: &Net, setup: Setup<S>) -> Board {
    let Setup {
        key,
        ips,
        port,
        relay,
        access,
        store,
        peer_slots,
    } = setup;
    let peers: &'static mut [PeerKey] = Box::leak(
        (0..peer_slots)
            .map(|_| PeerKey::EMPTY)
            .collect::<Box<[_]>>(),
    );
    let (node, runner, node_events) = convesso_embassy::start(
        support::identity(key),
        support::pq_key(key),
        Config {
            relay,
            ..Default::default()
        },
        leak(net.bind(&ips, port)),
        net.stream(ips[0]),
        MemInterfaces::new(&ips),
        KnownKeys {
            peers,
            relay: store,
        },
        leak(TestRng(key as u64 * 1000 + u64::from(port))),
        leak(vec![0u8; 256]).as_mut_slice(),
        leak(Slot::new()),
    )
    .unwrap_or_else(|_| panic!("node {key} starts"));
    let runner = tokio::task::spawn_local(async move {
        let _: () = runner.run().await;
    });
    let (app, events) = node
        .context(
            b"app",
            ContextOptions {
                access,
                events: leak(vec![0u8; 8192]).as_mut_slice(),
                slot: leak(ContextSlot::new()),
                #[cfg(feature = "stream")]
                credit: false,
                #[cfg(feature = "stream")]
                max_message: None,
                passive_keepalive: false,
            },
        )
        .await
        .unwrap();
    Board {
        node,
        app,
        events,
        node_events,
        runner,
    }
}

/// Bound to node `peer`, authenticated by its key.
fn bound(peer: usize) -> Access<'static> {
    Access::Bound {
        peer: support::identity(peer).peer_id(),
        pq: BoundPq::ExpectedHash(support::pq_hash(peer)),
    }
}

/// The next datagram, skipping other events, within 5 seconds.
async fn datagram(events: &mut TestEvents) -> Vec<u8> {
    timeout(Duration::from_secs(5), async {
        let mut buf = [0u8; 1500];
        loop {
            if let Some(ContextEvent::Datagram { data, .. }) = events.next(&mut buf).await {
                return data.to_vec();
            }
        }
    })
    .await
    .expect("a datagram in time")
}

/// Whether a datagram arrives within `ms` milliseconds.
async fn any_datagram(events: &mut TestEvents, ms: u64) -> bool {
    timeout(Duration::from_millis(ms), datagram(events))
        .await
        .is_ok()
}

async fn local<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::LocalSet::new().run_until(f).await
}

fn world() -> (Net, RelayHost) {
    let net = Net::new();
    let relay = support::spawn_relay(&net, &[ip("192.0.2.1")], 7400);
    (net, relay)
}

/// Scenario: the embedded runner runs the KEM outside the core. Two boards
/// that each name the other's key hash open a session through the relay:
/// each runner answers the operations, each side sees the key the other
/// proved, and both have the same channel binding.
#[tokio::test(flavor = "current_thread")]
async fn two_boards_authenticate_each_other() {
    local(async {
        let (net, relay) = world();
        net.no_direct(true);
        let mut a = board(&net, Setup::new(1, "10.0.0.1", Some(&relay), bound(2))).await;
        let mut b = board(&net, Setup::new(2, "10.0.1.1", Some(&relay), bound(1))).await;
        b.node.set_reachable(true).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        a.app.send(&b.address(), b"hello").await.unwrap();
        assert_eq!(datagram(&mut b.events).await, b"hello");
        b.app.send(&a.address(), b"back").await.unwrap();
        assert_eq!(datagram(&mut a.events).await, b"back");
        let (a_id, b_id) = (a.address().peer_id(), b.address().peer_id());
        assert_eq!(a.app.peer_pq_hash(b_id).await, Some(support::pq_hash(2)));
        assert_eq!(b.app.peer_pq_hash(a_id).await, Some(support::pq_hash(1)));
        let binding = a.app.channel_binding(b_id).await.unwrap();
        assert_eq!(b.app.channel_binding(a_id).await, Some(binding));
        assert!(a.node.stats().await.kem_operations > 0);
        assert!(b.node.stats().await.kem_operations > 0);
        assert_eq!(a.node.pq_key_hash(), support::pq_hash(1));
    })
    .await;
}

/// A board that verifies its peers in the upper layer sees the key each one
/// proved, and vouches for the session it checked.
#[tokio::test(flavor = "current_thread")]
async fn a_board_vouches_for_the_peer_it_checked() {
    local(async {
        let (net, relay) = world();
        net.no_direct(true);
        let upper = Access::Everyone {
            pq: BoundPq::VerifyUpperLayer,
        };
        let a = board(&net, Setup::new(1, "10.0.0.1", Some(&relay), bound(2))).await;
        let mut b = board(&net, Setup::new(2, "10.0.1.1", Some(&relay), upper)).await;
        b.node.set_reachable(true).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        a.app.send(&b.address(), b"hello").await.unwrap();
        assert_eq!(datagram(&mut b.events).await, b"hello");
        let a_id = a.address().peer_id();
        assert_eq!(b.app.peer_pq_hash(a_id).await, Some(support::pq_hash(1)));
        let binding = b.app.channel_binding(a_id).await.unwrap();
        assert!(!b.app.vouch(a_id, [0; 32]).await, "another binding");
        assert!(b.app.vouch(a_id, binding).await);
    })
    .await;
}

/// Scenario: a peer under another key hash is refused. The dial fails with
/// the upgrade's key mismatch, and nothing reaches the peer.
#[tokio::test(flavor = "current_thread")]
async fn a_peer_under_another_key_hash_is_refused() {
    local(async {
        let (net, relay) = world();
        net.no_direct(true);
        let wrong = Access::Bound {
            peer: support::identity(2).peer_id(),
            pq: BoundPq::ExpectedHash(support::pq_hash(3)),
        };
        let mut a = board(&net, Setup::new(1, "10.0.0.1", Some(&relay), wrong)).await;
        let mut b = board(&net, Setup::new(2, "10.0.1.1", Some(&relay), bound(1))).await;
        b.node.set_reachable(true).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        a.app.send(&b.address(), b"hello").await.unwrap();
        let b_id = b.address().peer_id();
        let error = timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 1500];
            loop {
                if let Some(ContextEvent::ReopenFailed { peer, error }) =
                    a.events.next(&mut buf).await
                {
                    assert_eq!(peer, b_id);
                    return error;
                }
            }
        })
        .await
        .expect("the dial fails");
        assert_eq!(error, DialError::Upgrade(UpgradeError::KeyMismatch));
        assert!(!any_datagram(&mut b.events, 300).await);
    })
    .await;
}

/// What a board carried over its relay link until a datagram crossed both
/// ways, its UDP failing: every packet of the relay's sessions went over
/// the link, one frame at a time.
async fn over_the_link() -> (u32, u32) {
    let (net, relay) = world();
    net.no_direct(true);
    net.fail_sends_from(ip("10.0.0.1"), true);
    let mut a = board(&net, Setup::new(1, "10.0.0.1", Some(&relay), bound(2))).await;
    let mut b = board(&net, Setup::new(2, "10.0.1.1", Some(&relay), bound(1))).await;
    a.node.set_reachable(true).await;
    b.node.set_reachable(true).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    a.app.send(&b.address(), b"hello").await.unwrap();
    assert_eq!(datagram(&mut b.events).await, b"hello");
    b.app.send(&a.address(), b"back").await.unwrap();
    assert_eq!(datagram(&mut a.events).await, b"back");
    let stats = a.node.stats().await;
    (stats.link_frames_sent, stats.link_frames_dropped)
}

/// Scenario: a burst over a board's TCP link loses nothing. A board whose
/// relay is reached over its link alone opens its relay session and a
/// peer's, each with bursts of upgrade objects: the runner asks for each
/// object only once the link took the one before, so the driver drops none,
/// and nothing is sent again.
#[tokio::test(flavor = "current_thread")]
async fn a_burst_over_the_link_loses_nothing() {
    local(async {
        let (sent, dropped) = over_the_link().await;
        assert_eq!(dropped, 0, "no frame dropped by the driver");
        // The relay session (cold: both static keys asked for), its
        // register, the peer's session and both datagrams. A runner that
        // asked for an object while the link held one dropped it, and the
        // retransmission that recovered it made 18.
        assert_eq!(sent, 15, "nothing sent again");
    })
    .await;
}

/// The datagrams each of two boards sent to the other until a datagram
/// crossed both ways on their direct path, each datagram of the first
/// taking `ms` milliseconds to leave.
async fn direct(ms: u64) -> (usize, usize) {
    let net = Net::new();
    let (a_at, b_at) = (ip("10.0.0.1"), ip("10.0.1.1"));
    net.slow_sends_from(a_at, ms);
    let mut a = board(&net, Setup::new(1, "10.0.0.1", None, bound(2))).await;
    let mut b = board(&net, Setup::new(2, "10.0.1.1", None, bound(1))).await;
    let b_port = SocketAddr::new(b_at, 7500);
    a.node
        .set_hint(b.address().peer_id(), b_port)
        .await
        .unwrap();
    a.app.send(&b.address(), b"hello").await.unwrap();
    assert_eq!(datagram(&mut b.events).await, b"hello");
    b.app.send(&a.address(), b"back").await.unwrap();
    assert_eq!(datagram(&mut a.events).await, b"back");
    (
        net.sent(|from, _| from.ip() == a_at),
        net.sent(|from, _| from.ip() == b_at),
    )
}

/// Scenario: a slow burst is not taken for a loss. A board whose objects
/// leave about 8 ms apart, at the pace of its KEM operations on a C3, opens
/// a session in which both sides authenticate the other: neither side sends
/// anything more than when they leave at once.
#[tokio::test(flavor = "current_thread")]
async fn a_slow_burst_is_not_taken_for_a_loss() {
    local(async {
        let fast = direct(0).await;
        let slow = direct(8).await;
        assert_eq!(slow, fast, "nothing sent again");
    })
    .await;
}

/// Scenario: an embedded node without its KEM seed does not start. A record
/// whose seed was never written, zero bytes or erased flash, is refused,
/// and no packet leaves.
#[tokio::test(flavor = "current_thread")]
async fn a_board_without_its_kem_seed_does_not_start() {
    local(async {
        let net = Net::new();
        let ek = support::pq_key(1).encapsulation_key();
        for blank in [0u8, 0xff] {
            let seed: &'static [u8; 64] = leak([blank; 64]);
            let result = convesso_embassy::start(
                support::identity(1),
                PqKey::new(seed, ek),
                Config::default(),
                leak(net.bind(&[ip("10.0.0.1")], 7500)),
                net.stream(ip("10.0.0.1")),
                MemInterfaces::new(&[ip("10.0.0.1")]),
                support::known(),
                leak(TestRng(1)),
                leak(vec![0u8; 64]).as_mut_slice(),
                leak(Slot::<NoopRawMutex, Mcu>::new()),
            );
            assert!(matches!(result, Err(StartError::NoPqKey)));
        }
        assert_eq!(net.sent(|_, _| true), 0, "no packet left");
    })
    .await;
}

/// The KEM operations of a board's relay session, its relay's key kept in
/// `store`, against a relay started afresh with the same keys: its session
/// opened, registered, and settled.
async fn relay_session(store: MemStore, at: &str) -> u32 {
    let net = Net::new();
    let relay = support::spawn_relay(&net, &[ip(at)], 7400);
    let setup = Setup::new(
        1,
        "10.0.0.1",
        Some(&relay),
        Access::Everyone {
            pq: BoundPq::EphemeralUnauthenticated,
        },
    )
    .store(store);
    let mut a = board(&net, setup).await;
    a.node.set_reachable(true).await;
    timeout(Duration::from_secs(5), async {
        while a.node_events.next().await != NodeEvent::RelayAvailable {}
    })
    .await
    .expect("the relay available");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let operations = a.node.stats().await.kem_operations;
    a.runner.abort();
    operations
}

/// Scenario: the relay's key is kept once fetched. The first relay session
/// asks the relay for its key, which is stored once; after a reset, the key
/// loaded saves an operation and a round trip, and is not written again. A
/// store holding another key is not believed: the key is asked for, and
/// stored in its place.
#[tokio::test(flavor = "current_thread")]
async fn the_relay_key_is_kept_once_fetched() {
    local(async {
        let store = MemStore::default();
        let relay_key = *support::pq_pair(1000).0;
        let fetched = relay_session(store.clone(), "192.0.2.1").await;
        assert_eq!(store.stores.get(), 1);
        assert_eq!(*store.key.borrow(), Some(relay_key));
        let loaded = relay_session(store.clone(), "192.0.2.2").await;
        assert_eq!(store.stores.get(), 1, "the key is not written again");
        assert_eq!(loaded + 1, fetched, "an operation fewer");
        *store.key.borrow_mut() = Some(*support::pq_pair(5).0);
        let again = relay_session(store.clone(), "192.0.2.3").await;
        assert_eq!(again, fetched, "another key is not believed");
        assert_eq!(store.stores.get(), 2);
        assert_eq!(*store.key.borrow(), Some(relay_key));
    })
    .await;
}

/// The KEM operations of `a`'s two openings with node 2, its session closed
/// in between, each board with `slots` slots for peers' keys.
async fn two_openings(slots: usize) -> (u32, u32) {
    let net = Net::new();
    let b_at = SocketAddr::new(ip("10.0.1.1"), 7500);
    let mut setup = Setup::new(1, "10.0.0.1", None, bound(2));
    setup.peer_slots = slots;
    let a = board(&net, setup).await;
    let mut setup = Setup::new(2, "10.0.1.1", None, bound(1));
    setup.peer_slots = slots;
    let mut b = board(&net, setup).await;
    let b_id: PeerId = b.address().peer_id();
    a.node.set_hint(b_id, b_at).await.unwrap();
    let mut openings = [0; 2];
    for opening in &mut openings {
        let before = a.node.stats().await.kem_operations;
        a.app.send(&b.address(), b"hello").await.unwrap();
        assert_eq!(datagram(&mut b.events).await, b"hello");
        tokio::time::sleep(Duration::from_millis(100)).await;
        *opening = a.node.stats().await.kem_operations - before;
        a.app.close(b_id, 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (openings[0], openings[1])
}

/// A peer's key, held in a slot the integrator gave, saves the next
/// opening's request for it; without a slot, each opening asks for it.
#[tokio::test(flavor = "current_thread")]
async fn a_peers_key_is_kept_for_the_next_opening() {
    local(async {
        let (first, second) = two_openings(2).await;
        assert!(second < first, "the key held: {first} then {second}");
        let (first, second) = two_openings(0).await;
        assert_eq!(second, first, "no slot: asked again");
    })
    .await;
}
