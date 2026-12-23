//! The relay link never holds the node back (`DESIGN.md §5`): a link that
//! stops taking bytes keeps a bounded backlog in whole frames, drops what does
//! not fit, and lets the node go on with everything else; what waited for a
//! closed link never reaches the next one.
//!
//! Node A reaches the relay through a TCP proxy that can stop reading from it,
//! as a network that went silent: nothing listens for UDP at the proxy's
//! address, so all of A's relay traffic rides its link.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use convesso_core::identity::Identity;
use convesso_relay::{Config as RelayConfig, Open, Relay};
use convesso_tokio::entropy::OsEntropy;
use convesso_tokio::{
    Access, BoundPq, Config, Context, ContextEvent, ContextEvents, ContextOptions, Events,
    LINK_CONTROL_RESERVE, LINK_QUEUE, Node, NodeEvent, PqKey, RelayLocation,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout, timeout_at};

fn identity(seed: u8) -> Identity {
    Identity::from_ed25519_seed(&[seed; 32]).unwrap()
}

fn pq_key(seed: u8) -> convesso_tokio::PqKey {
    PqKey::from_seed(&[seed; 64]).unwrap()
}

/// A relay on the loopback: its location, and its port.
async fn relay() -> (RelayLocation, u16) {
    let identity = identity(100);
    let address = *identity.address();
    let (udp, listener, port) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            break (udp, listener, port);
        }
    };
    let relay_pq = PqKey::from_seed(&[0xee; 64]).unwrap();
    let relay_pq_hash = relay_pq.pq_key_hash();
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
        relay,
        convesso_tokio::relay_server::RelayKeys::new(relay_pq),
        udp,
        listener,
    ));
    let location = RelayLocation {
        address,
        pq: BoundPq::ExpectedHash(relay_pq_hash),
        host: format!("127.0.0.1:{port}"),
        tls: false,
    };
    (location, port)
}

/// A TCP proxy to the relay that can stop reading from its clients, and drop
/// every connection it carries.
struct Proxy {
    address: SocketAddr,
    frozen: Arc<AtomicBool>,
    kill: Arc<Notify>,
    accepted: Arc<AtomicUsize>,
}

async fn proxy(relay_port: u16) -> Proxy {
    let socket = TcpSocket::new_v4().unwrap();
    // A small receive buffer: the kernel holds little of what is not read.
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    let listener = socket.listen(16).unwrap();
    let frozen = Arc::new(AtomicBool::new(false));
    let kill = Arc::new(Notify::new());
    let accepted = Arc::new(AtomicUsize::new(0));
    let (f, k, a) = (frozen.clone(), kill.clone(), accepted.clone());
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            a.fetch_add(1, Ordering::SeqCst);
            let relay = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
            let (frozen, kill) = (f.clone(), k.clone());
            tokio::spawn(async move {
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_relay, mut to_relay) = relay.into_split();
                let up = async {
                    let mut buf = [0u8; 4096];
                    loop {
                        while frozen.load(Ordering::SeqCst) {
                            sleep(Duration::from_millis(5)).await;
                        }
                        let n = from_client.read(&mut buf).await.unwrap_or(0);
                        // A read begun before the freeze holds its bytes:
                        // nothing read while frozen goes on until it thaws,
                        // and a connection killed meanwhile drops them.
                        while frozen.load(Ordering::SeqCst) {
                            sleep(Duration::from_millis(5)).await;
                        }
                        if n == 0 || to_relay.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                };
                let down = tokio::io::copy(&mut from_relay, &mut to_client);
                tokio::select! {
                    () = up => {}
                    _ = down => {}
                    () = kill.notified() => {}
                }
            });
        }
    });
    Proxy {
        address,
        frozen,
        kill,
        accepted,
    }
}

async fn node(seed: u8, relay: Option<RelayLocation>) -> (Node, Events, Context, ContextEvents) {
    let (node, events) = convesso_tokio::start(
        identity(seed),
        pq_key(seed),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            relay,
            ..Config::default()
        },
    )
    .await
    .unwrap();
    let (app, app_events) = node
        .context(
            b"app",
            ContextOptions {
                access: Access::Everyone {
                    pq: BoundPq::EphemeralUnauthenticated,
                },
                events: 8192,
                ..ContextOptions::new(Access::Everyone {
                    pq: BoundPq::EphemeralUnauthenticated,
                })
            },
        )
        .await
        .unwrap();
    (node, events, app, app_events)
}

/// Waits for the relay to register the node.
async fn registered(node: &Node, events: &mut Events) {
    node.set_reachable(true).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while let Some(event) = events.next().await {
            if event == NodeEvent::RelayAvailable {
                return;
            }
        }
    })
    .await
    .expect("registered within five seconds");
}

/// The datagrams received within `wait`, whose text starts with `prefix`.
async fn received(events: &mut ContextEvents, prefix: &str, wait: Duration) -> Vec<String> {
    let end = Instant::now() + wait;
    let mut got = Vec::new();
    while let Ok(Some(event)) = timeout_at(end, events.next()).await {
        if let ContextEvent::Datagram { data, .. } = event {
            let text = String::from_utf8_lossy(&data[..data.len().min(16)]).to_string();
            if text.starts_with(prefix) {
                got.push(text);
            }
        }
    }
    got
}

/// A datagram of 1,000 bytes that starts with `label` and its sequence.
fn numbered(label: &str, seq: usize) -> Vec<u8> {
    let mut data = format!("{label}{seq:06}").into_bytes();
    data.resize(1000, b'.');
    data
}

/// A through the proxy, B on the relay, C beside A on the loopback with a
/// direct session to it.
struct Setup {
    proxy: Proxy,
    a: Node,
    a_app: Context,
    a_events: ContextEvents,
    b: Node,
    b_events: ContextEvents,
    c: Node,
    c_events: ContextEvents,
    /// The other handles, kept: a context whose handle is dropped closes its
    /// sessions.
    _kept: (Events, Context, Events, Context, Events),
}

async fn setup() -> Setup {
    let (relay, port) = relay().await;
    let proxy = proxy(port).await;
    let through_proxy = RelayLocation {
        host: proxy.address.to_string(),
        ..relay.clone()
    };
    let (a, mut a_node, a_app, a_events) = node(1, Some(through_proxy)).await;
    let (b, mut b_node, b_app, mut b_events) = node(2, Some(relay)).await;
    let (c, c_node, c_app, mut c_events) = node(3, None).await;
    registered(&a, &mut a_node).await;
    registered(&b, &mut b_node).await;
    a_app.send(b.address(), numbered("warm", 0)).await.unwrap();
    assert_eq!(
        received(&mut b_events, "warm", Duration::from_secs(3))
            .await
            .len(),
        1
    );
    a.set_hint(c.address().peer_id(), c.local_addr())
        .await
        .unwrap();
    c.set_hint(a.address().peer_id(), a.local_addr())
        .await
        .unwrap();
    a_app.send(c.address(), numbered("dirc", 0)).await.unwrap();
    c_app.send(a.address(), numbered("dirc", 0)).await.unwrap();
    assert!(
        !received(&mut c_events, "dirc", Duration::from_secs(1))
            .await
            .is_empty()
    );
    Setup {
        proxy,
        a,
        a_app,
        a_events,
        b,
        b_events,
        c,
        c_events,
        _kept: (a_node, b_app, b_node, c_app, c_node),
    }
}

/// Scenario: a stuck link does not stop the node. With A's link taking no
/// bytes, thousands of datagrams to B fill its backlog to its bound and are
/// dropped beyond it, while A's direct session with C goes on. Scenario:
/// frames leave whole and in order once the link takes bytes again.
#[tokio::test]
async fn a_stuck_link_does_not_stop_the_node() {
    let mut s = setup().await;
    s.proxy.frozen.store(true, Ordering::SeqCst);
    let bound = (LINK_QUEUE + LINK_CONTROL_RESERVE) as u64;
    let mut peak = 0;
    for seq in 1..=3000 {
        s.a_app
            .send(s.b.address(), numbered("seq-", seq))
            .await
            .unwrap();
        if seq % 100 == 0 {
            peak = peak.max(s.a.stats().await.unwrap().link_queued_bytes);
        }
    }
    // The node still serves its direct session, in both directions.
    s.a_app
        .send(s.c.address(), numbered("live", 1))
        .await
        .unwrap();
    assert_eq!(
        received(&mut s.c_events, "live", Duration::from_secs(2))
            .await
            .len(),
        1,
        "a direct datagram while the link is stuck"
    );
    let stats = s.a.stats().await.unwrap();
    std::println!(
        "a stuck link: {} frames dropped, {peak} bytes held at most (bound {bound})",
        stats.link_frames_dropped
    );
    assert!(peak <= bound, "{peak} bytes held, bound {bound}");
    assert!(
        stats.link_frames_dropped > 0,
        "frames beyond the bound dropped"
    );
    // The link takes bytes again, well within the 10 s after which an active
    // client asks the relay: what it carries arrives whole and in order.
    s.proxy.frozen.store(false, Ordering::SeqCst);
    let got = received(&mut s.b_events, "seq-", Duration::from_secs(3)).await;
    let seqs: Vec<usize> = got.iter().map(|t| t[4..10].parse().unwrap()).collect();
    assert!(!seqs.is_empty(), "the backlog reaches B");
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "in order: {seqs:?}");
    assert_eq!(
        s.a.stats().await.unwrap().links_opened,
        1,
        "the relay never closed the link for a cut frame"
    );
    drop((s.b, s.c, s.a_events));
}

/// Scenario: nothing of a closed link reaches a new one. Datagrams wait for a
/// stuck link, the link is closed, and A's next link carries only what was
/// sent after it.
#[tokio::test]
async fn nothing_of_a_closed_link_reaches_a_new_one() {
    let mut s = setup().await;
    s.proxy.frozen.store(true, Ordering::SeqCst);
    for seq in 1..=200 {
        s.a_app
            .send(s.b.address(), numbered("old-", seq))
            .await
            .unwrap();
    }
    sleep(Duration::from_millis(200)).await;
    // The connection is dropped while frozen, then the proxy thaws for the
    // next one.
    s.proxy.kill.notify_waiters();
    sleep(Duration::from_millis(100)).await;
    s.proxy.frozen.store(false, Ordering::SeqCst);
    // A reopens its link at once: it was registered on the one lost.
    timeout(Duration::from_secs(5), async {
        while s.proxy.accepted.load(Ordering::SeqCst) < 2 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a new link");
    sleep(Duration::from_millis(500)).await;
    for seq in 1..=5 {
        s.a_app
            .send(s.b.address(), numbered("new-", seq))
            .await
            .unwrap();
    }
    let got = received(&mut s.b_events, "", Duration::from_secs(3)).await;
    assert!(got.iter().any(|t| t.starts_with("new-")), "{got:?}");
    assert!(
        !got.iter().any(|t| t.starts_with("old-")),
        "nothing that waited for the closed link: {got:?}"
    );
    drop((s.c, s.c_events, s.a_events));
}

/// Reliable messages lose nothing to a stuck link: frames the link had no
/// room for are dropped, and the channel sends them again. Datagrams fill A's
/// backlog while its link takes nothing; messages sent then find no room;
/// once the link takes bytes, every message reaches B, in order.
#[cfg(feature = "stream")]
#[tokio::test]
async fn reliable_messages_lose_nothing_to_a_stuck_link() {
    let mut s = setup().await;
    s.proxy.frozen.store(true, Ordering::SeqCst);
    // Until the backlog is full: how much the kernel takes first depends on
    // the platform.
    let mut dropped = 0;
    for seq in 1..=10_000 {
        s.a_app
            .send(s.b.address(), numbered("fill", seq))
            .await
            .unwrap();
        if seq % 50 == 0 {
            dropped = s.a.stats().await.unwrap().link_frames_dropped;
            if dropped > 0 {
                break;
            }
        }
    }
    assert!(dropped > 0, "the backlog is full");
    let (app, to) = (s.a_app.clone(), s.b.address());
    let sender = tokio::spawn(async move {
        for i in 0u32..100 {
            app.send_message(to, i.to_le_bytes().repeat(100))
                .await
                .unwrap();
        }
    });
    sleep(Duration::from_secs(2)).await;
    assert!(
        s.a.stats().await.unwrap().link_frames_dropped > dropped,
        "frames of the messages dropped too"
    );
    s.proxy.frozen.store(false, Ordering::SeqCst);
    let mut got = Vec::new();
    let end = Instant::now() + Duration::from_secs(60);
    while got.len() < 100 {
        match timeout_at(end, s.b_events.next()).await {
            Ok(Some(ContextEvent::Message { data, .. })) => got.push(data),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    sender.await.unwrap();
    assert_eq!(
        got,
        (0u32..100)
            .map(|i| i.to_le_bytes().repeat(100))
            .collect::<Vec<_>>(),
        "every message, in order"
    );
    drop((s.c, s.c_events, s.a_events));
}
