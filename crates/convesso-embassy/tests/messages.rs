//! Reliable messages on the embedded driver, feature `stream`, over the
//! in-memory sockets (`DESIGN.md §5`).

#![cfg(feature = "stream")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use convesso_core::pq::BoundPq;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use convesso_core::identity::{Address, PeerId};
use convesso_core::storage::Mcu;
use convesso_embassy::rng::{RngFailed, SecureRng};
use convesso_embassy::{
    Access, Config, Context, ContextEvent, ContextEvents, ContextOptions, ContextSlot, Node,
    NodeError, RelayLocation, Slot,
};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use support::{MemDatagrams, MemInterfaces, Net, RelayHost};
use tokio::time::timeout;

type TestNode = Node<'static, NoopRawMutex, Mcu, MemDatagrams>;
type TestContext = Context<'static, NoopRawMutex, Mcu, MemDatagrams>;
type TestEvents = ContextEvents<'static, NoopRawMutex, Mcu, MemDatagrams>;

/// A node and its one context, `app`, kept for the test's life.
struct Peer {
    node: TestNode,
    app: TestContext,
}

impl Peer {
    async fn address(&self) -> Address {
        self.node.address()
    }

    async fn set_hint(&self, peer: PeerId, at: SocketAddr) -> Result<(), NodeError> {
        self.node.set_hint(peer, at).await
    }

    async fn set_reachable(&self, on: bool) {
        self.node.set_reachable(on).await;
    }

    async fn close_peer(&self, peer: PeerId, code: u16) {
        self.node.close_peer(peer, code).await;
    }

    async fn close(&self, peer: PeerId, code: u16) {
        self.app.close(peer, code).await;
    }

    async fn send_message(&self, to: &Address, data: &[u8]) -> Result<(), NodeError> {
        self.app.send_message(to, data).await
    }

    async fn send_message_to_peer(&self, peer: PeerId, data: &[u8]) -> Result<(), NodeError> {
        self.app.send_message_to_peer(peer, data).await
    }

    async fn grant(&self, peer: PeerId, bytes: usize) -> Result<(), NodeError> {
        self.app.grant(peer, bytes).await
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

struct TestRng(u64);

impl SecureRng for TestRng {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngFailed> {
        for byte in dest {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

fn leak<T>(value: T) -> &'static mut T {
    Box::leak(Box::new(value))
}

async fn node(
    net: &Net,
    key: usize,
    ip_text: &str,
    relay: &RelayHost,
    events: usize,
) -> (&'static Peer, TestEvents) {
    node_with(net, key, ip_text, relay, events, false).await
}

async fn node_with(
    net: &Net,
    key: usize,
    ip_text: &str,
    relay: &RelayHost,
    events: usize,
    credit: bool,
) -> (&'static Peer, TestEvents) {
    let ips = [ip(ip_text)];
    let datagrams: &'static MemDatagrams = leak(net.bind(&ips, 7500));
    let slot: &'static Slot<'static, NoopRawMutex, Mcu> = leak(Slot::new());
    let (node, runner, _node_events) = convesso_embassy::start(
        support::identity(key),
        support::pq_key(key),
        Config {
            relay: Some(RelayLocation {
                address: relay.address,
                pq: BoundPq::ExpectedHash(relay.pq_hash),
                primary: relay.udp[0],
                other: relay.udp.get(1).copied(),
            }),
            ..Default::default()
        },
        datagrams,
        net.stream(ips[0]),
        MemInterfaces::new(&ips),
        support::known(),
        leak(TestRng(key as u64 * 977)),
        leak(vec![0u8; 64]).as_mut_slice(),
        slot,
    )
    .unwrap_or_else(|_| panic!("node {key} starts"));
    tokio::task::spawn_local(async move {
        let _: () = runner.run().await;
    });
    let (app, events) = node
        .context(
            b"app",
            ContextOptions {
                access: Access::Everyone {
                    pq: BoundPq::EphemeralUnauthenticated,
                },
                events: leak(vec![0u8; events]).as_mut_slice(),
                slot: leak(ContextSlot::new()),
                credit,
                max_message: None,
                passive_keepalive: false,
            },
        )
        .await
        .unwrap();
    (&*leak(Peer { node, app }), events)
}

async fn local<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::LocalSet::new().run_until(f).await
}

fn world() -> (Net, RelayHost) {
    let net = Net::new();
    let relay = support::spawn_relay(&net, &[ip("192.0.2.1"), ip("2001:db8::1")], 7400);
    (net, relay)
}

/// The next `count` messages, skipping other events, within `secs`.
async fn messages(events: &mut TestEvents, count: usize, secs: u64) -> Vec<Vec<u8>> {
    timeout(Duration::from_secs(secs), async {
        let mut buf = [0u8; 2048];
        let mut got = Vec::new();
        while got.len() < count {
            match events.next(&mut buf).await {
                Some(ContextEvent::Message { data, .. }) => got.push(data.to_vec()),
                Some(ContextEvent::ChannelReset { reason, .. }) => panic!("a reset: {reason:?}"),
                _ => {}
            }
        }
        got
    })
    .await
    .expect("the messages in time")
}

fn message(i: usize) -> Vec<u8> {
    (0..(i * 131) % 2048 + 1).map(|j| (i + j) as u8).collect()
}

/// Two embedded nodes exchange messages of up to 2,048 bytes through a relay,
/// each knowing only the other's key and the relay's address.
#[tokio::test(flavor = "current_thread")]
async fn two_embedded_nodes_exchange_messages_through_a_relay() {
    local(async {
        let (net, relay) = world();
        net.no_direct(true);
        let (a, mut a_events) = node(&net, 1, "10.0.0.1", &relay, 8192).await;
        let (b, mut b_events) = node(&net, 2, "10.0.1.1", &relay, 8192).await;
        b.set_reachable(true).await;
        a.set_reachable(true).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let sent: Vec<_> = (0..30).map(message).collect();
        let (b_address, a_address) = (b.address().await, a.address().await);
        let to_b = sent.clone();
        tokio::task::spawn_local(async move {
            for m in &to_b {
                a.send_message(&b_address, m).await.unwrap();
            }
        });
        assert_eq!(messages(&mut b_events, 30, 20).await, sent);
        let to_a = sent.clone();
        tokio::task::spawn_local(async move {
            for m in &to_a {
                b.send_message_to_peer(a_address.peer_id(), m)
                    .await
                    .unwrap();
            }
        });
        assert_eq!(messages(&mut a_events, 30, 20).await, sent);
    })
    .await;
}

/// The session closed by this side, by `close` or, with `revoke`, by
/// `close_peer`: the channel is reset on both sides, once, and the next
/// message opens a new channel and arrives.
async fn a_message_after_closing_arrives(revoke: bool) {
    local(async {
        let (net, relay) = world();
        let (a, mut a_events) = node(&net, 1, "10.0.0.1", &relay, 8192).await;
        let (b, mut b_events) = node(&net, 2, "10.0.1.1", &relay, 8192).await;
        let b_address = b.address().await;
        let b_hint = SocketAddr::new(ip("10.0.1.1"), 7500);
        a.set_hint(b_address.peer_id(), b_hint).await.unwrap();
        a.send_message(&b_address, b"before").await.unwrap();
        let _ = messages(&mut b_events, 1, 5).await;

        if revoke {
            a.close_peer(b_address.peer_id(), 7).await;
        } else {
            a.close(b_address.peer_id(), 7).await;
        }
        let closed = convesso_stream::Reason::SessionClosed { code: 7 };
        let mut buf = [0u8; 2048];
        let reset = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(ContextEvent::ChannelReset { reason, .. }) =
                    a_events.next(&mut buf).await
                {
                    return reason;
                }
            }
        })
        .await
        .expect("a reset on the closing side at once");
        assert_eq!(reset, closed);

        a.send_message(&b_address, b"after").await.unwrap();
        let got = timeout(Duration::from_secs(5), async {
            loop {
                match b_events.next(&mut buf).await {
                    Some(ContextEvent::Message { data, .. }) => return data.to_vec(),
                    Some(ContextEvent::ChannelReset { reason, .. }) => assert_eq!(reason, closed),
                    _ => {}
                }
            }
        })
        .await
        .expect("the message after the close");
        assert_eq!(got, b"after");
        // No second reset on the closing side.
        let more = timeout(Duration::from_millis(500), async {
            loop {
                if let Some(ContextEvent::ChannelReset { reason, .. }) =
                    a_events.next(&mut buf).await
                {
                    return reason;
                }
            }
        })
        .await;
        assert!(more.is_err(), "a second reset: {more:?}");
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_after_close_arrives() {
    a_message_after_closing_arrives(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_message_after_close_peer_arrives() {
    a_message_after_closing_arrives(true).await;
}

/// Scenario: a slow reader holds the sender back without losing messages:
/// the receiver's event buffer holds one message, the application does not
/// read for a second, the sender's sends wait, and every message arrives in
/// order once it reads.
#[tokio::test(flavor = "current_thread")]
async fn a_slow_reader_holds_the_sender_back() {
    local(async {
        let (net, relay) = world();
        let (a, _a_events) = node(&net, 1, "10.0.0.1", &relay, 8192).await;
        let (b, mut b_events) = node(&net, 2, "10.0.1.1", &relay, 2048 + 400).await;
        let b_address = b.address().await;
        let b_hint = SocketAddr::new(ip("10.0.1.1"), 7500);
        a.set_hint(b_address.peer_id(), b_hint).await.unwrap();
        let sent: Vec<_> = (0..20).map(|i| vec![i as u8; 1500]).collect();
        let to_b = sent.clone();
        let sender = tokio::task::spawn_local(async move {
            for m in &to_b {
                a.send_message(&b_address, m).await.unwrap();
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!sender.is_finished(), "the sender waits for the reader");
        assert_eq!(messages(&mut b_events, 20, 30).await, sent);
        sender.await.unwrap();
    })
    .await;
}

/// Scenario: on the embedded driver, a peer without credit waits alone. The
/// application takes a firmware's pieces one at a time, granting one piece's
/// cost after writing each slowly; another peer's alarm, with credit, is
/// handed out at once, and no piece is lost.
#[tokio::test(flavor = "current_thread")]
async fn a_peer_without_credit_waits_alone() {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Instant;

    local(async {
        let (net, relay) = world();
        let (r, mut r_events) = node_with(&net, 1, "10.0.0.1", &relay, 8192, true).await;
        let (a, _a_events) = node(&net, 2, "10.0.1.1", &relay, 8192).await;
        let (c, _c_events) = node(&net, 3, "10.0.2.1", &relay, 8192).await;
        let r_address = r.address().await;
        let r_hint = SocketAddr::new(ip("10.0.0.1"), 7500);
        a.set_hint(r_address.peer_id(), r_hint).await.unwrap();
        c.set_hint(r_address.peer_id(), r_hint).await.unwrap();
        let (a_id, c_id) = (a.address().await.peer_id(), c.address().await.peer_id());
        let cost = 1500 + convesso_stream::ELEMENT_COST;
        r.grant(a_id, cost).await.unwrap();
        r.grant(c_id, 2 * (2048 + convesso_stream::ELEMENT_COST))
            .await
            .unwrap();

        let pieces: Vec<_> = (0..8).map(|i| vec![i as u8; 1500]).collect();
        let to_r = pieces.clone();
        tokio::task::spawn_local(async move {
            for piece in &to_r {
                a.send_message(&r_address, piece).await.unwrap();
            }
        });
        let alarm_sent: Rc<Cell<Option<Instant>>> = Rc::default();
        let sent = alarm_sent.clone();
        tokio::task::spawn_local(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            sent.set(Some(Instant::now()));
            c.send_message(&r_address, b"alarm").await.unwrap();
        });

        let mut got = Vec::new();
        let mut alarm_after = None;
        let mut buf = [0u8; 2048];
        timeout(Duration::from_secs(20), async {
            while got.len() < pieces.len() || alarm_after.is_none() {
                match r_events.next(&mut buf).await {
                    Some(ContextEvent::Message { peer, data }) if peer == a_id => {
                        got.push(data.to_vec());
                        // Writing the piece to flash, slowly.
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        r.grant(a_id, cost).await.unwrap();
                    }
                    Some(ContextEvent::Message { peer, .. }) if peer == c_id => {
                        alarm_after = alarm_sent.get().map(|at| at.elapsed());
                    }
                    Some(ContextEvent::ChannelReset { reason, .. }) => {
                        panic!("a reset: {reason:?}")
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("every piece and the alarm");
        assert_eq!(got, pieces, "no piece lost");
        let alarm_after = alarm_after.unwrap();
        assert!(
            alarm_after < Duration::from_millis(700),
            "the alarm waited {alarm_after:?}"
        );
    })
    .await;
}
