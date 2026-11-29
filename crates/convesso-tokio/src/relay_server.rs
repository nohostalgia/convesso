//! The relay server on tokio: one UDP socket and one TCP listener around the
//! sans-IO [`Relay`].
//!
//! One task owns the relay and does what it says. Each link has a reader task,
//! which hands the relay what it reads, and a writer task, which writes what the
//! relay outputs and reports how much is still waiting, so that the relay can
//! drop packets for a slow recipient instead of waiting for it.
//!
//! A link is told apart by its first byte (`PROTOCOL.md §6`): a preamble's is
//! served plain, a TLS handshake's inside TLS when the relay has a certificate
//! (feature `tls`), and anything else is closed without a word.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant as Clock};

use convesso_core::handshake::Entropy;
use convesso_core::relay::framing::PREAMBLE;
use convesso_core::time::Instant;
use convesso_relay::{Action, LinkId, Policy, Relay};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

enum LinkNews {
    Read(LinkId, Vec<u8>),
    Closed(LinkId),
    Written(LinkId, usize),
}

struct LinkTasks {
    writer: mpsc::UnboundedSender<Vec<u8>>,
    reader: JoinHandle<()>,
    backlog: usize,
}

/// The first byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

/// How long a new connection has for its first byte, and then for its TLS
/// handshake: a connection that never starts holds its slot no longer.
const OPENING_WITHIN: Duration = Duration::from_secs(10);

/// How long the listener rests after a failed accept, before the next one.
/// An accept fails on a transient condition, the descriptors exhausted
/// above all, which an immediate retry would only meet again in a spin; the
/// relay goes on serving its UDP clients and its open links meanwhile. Sends
/// nothing.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

/// How many reads of the links wait for the relay's task at most. A reader
/// waits for room beyond it, so that a link sending faster than the relay
/// handles is slowed by TCP rather than queued in memory.
const NEWS_CAPACITY: usize = 1024;

/// What the relay's task does with the result of an accept: the connection,
/// or, after an error of any kind, the instant the listener may accept
/// again. The relay never stops because an accept failed.
fn accepted(
    result: std::io::Result<(TcpStream, SocketAddr)>,
    now: Clock,
) -> Result<(TcpStream, SocketAddr), Clock> {
    result.map_err(|_| now + ACCEPT_PAUSE)
}

/// What serves TLS: the acceptor with the feature, nothing without it.
#[cfg(feature = "tls")]
type Acceptor = crate::tls::TlsAcceptor;
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
enum Acceptor {}

/// Serves `relay` on `udp` and `listener` until an I/O error ends it, plain
/// links only: a connection that starts a TLS handshake is closed.
///
/// # Errors
///
/// The UDP socket or the listener failing.
pub async fn serve<P, E>(
    relay: Relay<P, E>,
    udp: UdpSocket,
    listener: TcpListener,
) -> std::io::Result<()>
where
    P: Policy + Send + 'static,
    E: Entropy + Send + 'static,
{
    run(relay, udp, listener, None).await
}

/// As [`serve`], and with `tls` serves TLS-wrapped links too, on the same
/// port.
///
/// # Errors
///
/// The UDP socket or the listener failing.
#[cfg(feature = "tls")]
pub async fn serve_with<P, E>(
    relay: Relay<P, E>,
    udp: UdpSocket,
    listener: TcpListener,
    tls: Option<crate::tls::TlsAcceptor>,
) -> std::io::Result<()>
where
    P: Policy + Send + 'static,
    E: Entropy + Send + 'static,
{
    run(relay, udp, listener, tls).await
}

/// Where the relay's task takes its TCP connections from: the listener, or,
/// in the tests, one that fails as a listener can.
trait Listen {
    fn accept(
        &self,
    ) -> impl std::future::Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send;
}

impl Listen for TcpListener {
    fn accept(
        &self,
    ) -> impl std::future::Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send {
        TcpListener::accept(self)
    }
}

async fn run<P, E, L>(
    mut relay: Relay<P, E>,
    udp: UdpSocket,
    listener: L,
    tls: Option<Acceptor>,
) -> std::io::Result<()>
where
    P: Policy + Send + 'static,
    E: Entropy + Send + 'static,
    L: Listen,
{
    let clock = Clock::now();
    let now = |clock: &Clock| {
        Instant::from_millis(u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX))
    };
    let (news_tx, mut news) = mpsc::channel(NEWS_CAPACITY);
    let mut links: HashMap<LinkId, LinkTasks> = HashMap::new();
    let mut next_link: LinkId = 1;
    let mut buffer = vec![0u8; 2048];
    let mut deadline: Option<Instant> = None;
    // Set after a failed accept: the listener rests until then.
    let mut resting: Option<Clock> = None;
    ignore_icmp_errors(&udp);
    // An IPv6 socket may carry IPv4 too (`[::]` on Linux): the relay names
    // IPv4 clients as IPv4, and the socket takes them IPv4-mapped.
    let v6 = udp.local_addr()?.is_ipv6();
    loop {
        let sleep = deadline.map(|at| {
            tokio::time::sleep_until(
                (clock + std::time::Duration::from_millis(at.as_millis())).into(),
            )
        });
        tokio::select! {
            received = udp.recv_from(&mut buffer) => {
                // A failed receive, an ICMP error reported late on some
                // systems, is skipped: the next datagram is read as usual.
                if let Ok((len, from)) = received {
                    relay.udp(buffer.get(..len).unwrap_or_default(), from, now(&clock));
                }
            }
            result = listener.accept(), if resting.is_none() => {
                match accepted(result, Clock::now()) {
                    Ok((stream, from)) => {
                        let id = next_link;
                        next_link += 1;
                        // The relay counts the link from here, before its first byte.
                        if relay.link_opened(id, from, now(&clock)) {
                            let _ = stream.set_nodelay(true);
                            links.insert(id, spawn_link(id, stream, tls.clone(), news_tx.clone()));
                        }
                    }
                    Err(until) => resting = Some(until),
                }
            }
            () = async {
                if let Some(until) = resting {
                    tokio::time::sleep_until(until.into()).await;
                }
            }, if resting.is_some() => resting = None,
            Some(item) = news.recv() => match item {
                LinkNews::Read(id, bytes) => relay.link_bytes(id, &bytes, now(&clock)),
                LinkNews::Closed(id) => {
                    relay.link_closed(id);
                    if let Some(tasks) = links.remove(&id) {
                        tasks.reader.abort();
                    }
                }
                LinkNews::Written(id, len) => {
                    if let Some(tasks) = links.get_mut(&id) {
                        tasks.backlog = tasks.backlog.saturating_sub(len);
                        relay.set_link_backlog(id, tasks.backlog);
                    }
                }
            },
            () = async { if let Some(sleep) = sleep { sleep.await } else { std::future::pending().await } } => {}
        }
        deadline = relay.poll(now(&clock));
        while let Some(action) = relay.next_action() {
            match action {
                Action::Udp { to, packet } => {
                    let to = match to.ip() {
                        std::net::IpAddr::V4(v4) if v6 => {
                            SocketAddr::new(v4.to_ipv6_mapped().into(), to.port())
                        }
                        _ => to,
                    };
                    let _ = udp.send_to(&packet, to).await;
                }
                Action::Link { id, bytes } => {
                    if let Some(tasks) = links.get_mut(&id) {
                        tasks.backlog += bytes.len();
                        let _ = tasks.writer.send(bytes);
                    }
                }
                Action::Close { id } => {
                    if let Some(tasks) = links.remove(&id) {
                        tasks.reader.abort();
                    }
                }
            }
        }
    }
}

fn spawn_link(
    id: LinkId,
    stream: TcpStream,
    tls: Option<Acceptor>,
    news: mpsc::Sender<LinkNews>,
) -> LinkTasks {
    let (writer, to_write) = mpsc::unbounded_channel::<Vec<u8>>();
    let reader = tokio::spawn(async move {
        match opening(stream, tls).await {
            Some(Opened::Plain(stream)) => carry(id, stream, to_write, news).await,
            #[cfg(feature = "tls")]
            Some(Opened::Tls(stream)) => carry(id, *stream, to_write, news).await,
            None => {
                let _ = news.send(LinkNews::Closed(id)).await;
            }
        }
    });
    LinkTasks {
        writer,
        reader,
        backlog: 0,
    }
}

/// A connection that started as a link does.
enum Opened {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

/// Tells a new connection apart by its first byte, within
/// [`OPENING_WITHIN`], and runs its TLS handshake, within as long again;
/// `None` for one to close, having sent nothing.
async fn opening(stream: TcpStream, tls: Option<Acceptor>) -> Option<Opened> {
    let mut first = [0u8; 1];
    let peeked = tokio::time::timeout(OPENING_WITHIN, stream.peek(&mut first)).await;
    if !matches!(peeked, Ok(Ok(1..))) {
        return None;
    }
    match first[0] {
        byte if byte == PREAMBLE[0] => Some(Opened::Plain(stream)),
        #[cfg(feature = "tls")]
        TLS_HANDSHAKE => {
            let acceptor = tls?.0;
            let accepted = tokio::time::timeout(OPENING_WITHIN, acceptor.accept(stream)).await;
            accepted
                .ok()?
                .ok()
                .map(|stream| Opened::Tls(Box::new(stream)))
        }
        // Without the feature, a TLS handshake is a byte like any other.
        _ => {
            let _ = (tls, TLS_HANDSHAKE);
            None
        }
    }
}

/// Carries a link: what it reads to the relay, and what the relay outputs to
/// it, until either side ends it.
async fn carry<S>(
    id: LinkId,
    stream: S,
    mut to_write: mpsc::UnboundedReceiver<Vec<u8>>,
    news: mpsc::Sender<LinkNews>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut read, mut write) = tokio::io::split(stream);
    let written = news.clone();
    tokio::spawn(async move {
        while let Some(bytes) = to_write.recv().await {
            if write.write_all(&bytes).await.is_err() {
                break;
            }
            let _ = written.send(LinkNews::Written(id, bytes.len())).await;
        }
        // The relay dropped the link: the writer half closes with it.
        let _ = write.shutdown().await;
    });
    let mut buffer = vec![0u8; 4096];
    loop {
        match read.read(&mut buffer).await {
            Ok(0) | Err(_) => {
                let _ = news.send(LinkNews::Closed(id)).await;
                return;
            }
            Ok(len) => {
                let bytes = buffer.get(..len).unwrap_or_default().to_vec();
                // Waits for room: what a link sends is held in its socket,
                // and TCP slows its sender, rather than queued here.
                if news.send(LinkNews::Read(id, bytes)).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Turns off, on Windows, the report of an ICMP port-unreachable as an error
/// of the next receive (`SIO_UDP_CONNRESET`): a datagram sent to a client
/// that went away must not fail the relay's next read. Elsewhere, an
/// unconnected UDP socket reports no such error, and nothing is done.
#[cfg(windows)]
fn ignore_icmp_errors(udp: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET, WSAIoctl};
    let off: u32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: the socket is open for the call's length, the input buffer is
    // the 4-byte flag WSAIoctl reads for this code, and no output buffer,
    // overlapped structure or completion routine is given.
    unsafe {
        WSAIoctl(
            udp.as_raw_socket() as SOCKET,
            SIO_UDP_CONNRESET,
            (&raw const off).cast(),
            4,
            std::ptr::null_mut(),
            0,
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

#[cfg(not(windows))]
fn ignore_icmp_errors(_udp: &UdpSocket) {}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a test reports failure by panicking"
)]
mod tests {
    use super::*;

    /// Every kind of accept error leaves the relay accepting again after
    /// the pause, never stopped.
    #[test]
    fn an_accept_error_rests_the_listener_and_never_stops_it() {
        let now = Clock::now();
        #[cfg(unix)]
        let emfile = std::io::Error::from_raw_os_error(24);
        #[cfg(windows)]
        let emfile = std::io::Error::from_raw_os_error(10024);
        for error in [
            emfile,
            std::io::Error::from(std::io::ErrorKind::ConnectionAborted),
            std::io::Error::from(std::io::ErrorKind::OutOfMemory),
            std::io::Error::from(std::io::ErrorKind::Other),
        ] {
            assert_eq!(accepted(Err(error), now).err(), Some(now + ACCEPT_PAUSE));
        }
    }

    /// Scenario: a receive error is skipped. Strangers that know the relay's
    /// address send it first contacts of a version it does not speak, and
    /// close their sockets before its answer: on Windows each answer's ICMP
    /// port-unreachable is what fails a receive. The relay then still carries
    /// datagrams between two nodes.
    #[tokio::test]
    async fn a_receive_error_is_skipped() {
        use crate::{Access, Config, ContextEvent, ContextOptions, RelayLocation};
        use convesso_core::identity::Identity;
        use convesso_core::wire::Mac1Key;
        use tokio::time::timeout;

        let identity = |seed: u8| Identity::from_ed25519_seed(&[seed; 32]).expect("a seed");
        let relay_identity = identity(91);
        let relay_address = *relay_identity.address();
        let (udp, listener, port) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.expect("a UDP socket");
            let port = udp.local_addr().expect("bound").port();
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                break (udp, listener, port);
            }
        };
        let relay = Relay::new(
            relay_identity,
            convesso_relay::Open,
            crate::entropy::OsEntropy,
            convesso_relay::Config::default(),
            Instant::from_millis(0),
        )
        .expect("a relay");
        tokio::spawn(run(relay, udp, listener, None));
        let at = SocketAddr::from(([127, 0, 0, 1], port));
        let key = Mac1Key::for_address(relay_address.as_bytes());
        for _ in 0..20 {
            let stranger = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
            let mut packet = vec![0u8; 64];
            packet[0] = 0x02;
            let n = packet.len();
            let mac1 = key.compute(&packet[..n - 32]);
            packet[n - 32..n - 16].copy_from_slice(&mac1);
            stranger.send_to(&packet, at).expect("sent");
            drop(stranger);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let location = RelayLocation {
            address: relay_address,
            host: format!("127.0.0.1:{port}"),
            tls: false,
        };
        let options = || ContextOptions {
            access: Access::Everyone,
            events: 64,
            ..ContextOptions::default()
        };
        let mut nodes = Vec::new();
        for seed in [11, 12] {
            let (node, events) = crate::start(
                identity(seed),
                Config {
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    relay: Some(location.clone()),
                    ..Config::default()
                },
            )
            .await
            .expect("a node");
            let (app, app_events) = node.context(b"app", options()).await.expect("a context");
            nodes.push((node, events, app, app_events));
        }
        let b_address = nodes[1].0.address();
        nodes[1].0.set_reachable(true).await.expect("reachable");
        let node_events = &mut nodes[1].1;
        timeout(Duration::from_secs(3), async {
            loop {
                if let Some(crate::NodeEvent::RelayAvailable) = node_events.next().await {
                    return;
                }
            }
        })
        .await
        .expect("B registered");
        nodes[0]
            .2
            .send(b_address, b"after the errors".to_vec())
            .await
            .expect("sent");
        let events = &mut nodes[1].3;
        let data = timeout(Duration::from_secs(3), async {
            loop {
                if let Some(ContextEvent::Datagram { data, .. }) = events.next().await {
                    return data;
                }
            }
        })
        .await
        .expect("the relay still carries datagrams");
        assert_eq!(data, b"after the errors".to_vec());
    }

    /// Scenario: a reader that outpaces the relay is held back. Nothing takes
    /// what a link's reader hands over: the reader waits, and the link's
    /// sender is slowed by TCP instead of being read into memory.
    #[tokio::test]
    async fn a_reader_that_outpaces_the_relay_is_held_back() {
        use tokio::time::timeout;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
        let at = listener.local_addr().expect("bound");
        let mut client = TcpStream::connect(at).await.expect("connected");
        let (server, _) = listener.accept().await.expect("accepted");
        let (news_tx, _news) = mpsc::channel(NEWS_CAPACITY);
        let (_writer, to_write) = mpsc::unbounded_channel();
        tokio::spawn(carry(1, server, to_write, news_tx));
        let chunk = vec![0u8; 1 << 20];
        // 256 MiB, far more than the channel and the sockets' buffers hold.
        let wrote = timeout(Duration::from_secs(3), async {
            for _ in 0..256 {
                client.write_all(&chunk).await.expect("written");
            }
        })
        .await;
        assert!(
            wrote.is_err(),
            "the sender was held back once the reader waited"
        );
    }

    /// A listener whose accepts fail until `until`, as when the descriptors
    /// run out, and then succeed.
    struct Failing {
        inner: TcpListener,
        until: Clock,
        failures: std::sync::atomic::AtomicUsize,
    }

    impl Listen for Failing {
        async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
            if Clock::now() < self.until {
                self.failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // Ready at once, as a real accept that fails is.
                return Err(std::io::Error::other("too many open files"));
            }
            self.inner.accept().await
        }
    }

    /// Scenario: descriptors run out and come back. While every accept fails,
    /// for a second, two nodes keep talking through the relay over UDP; once
    /// accepts succeed again, a node opens its link and is registered.
    #[tokio::test]
    async fn descriptors_run_out_and_come_back() {
        use crate::{Access, Config, ContextEvent, ContextOptions, NodeEvent, RelayLocation};
        use convesso_core::identity::Identity;
        use tokio::time::timeout;

        let identity = |seed: u8| Identity::from_ed25519_seed(&[seed; 32]).expect("a seed");
        let relay_identity = identity(90);
        let relay_address = *relay_identity.address();
        let (udp, inner, port) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.expect("a UDP socket");
            let port = udp.local_addr().expect("bound").port();
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                break (udp, listener, port);
            }
        };
        let listener = Failing {
            inner,
            until: Clock::now() + Duration::from_secs(1),
            failures: std::sync::atomic::AtomicUsize::new(0),
        };
        let relay = Relay::new(
            relay_identity,
            convesso_relay::Open,
            crate::entropy::OsEntropy,
            convesso_relay::Config::default(),
            Instant::from_millis(0),
        )
        .expect("a relay");
        let failing = std::sync::Arc::new(listener);
        let shared = std::sync::Arc::clone(&failing);
        struct Shared(std::sync::Arc<Failing>);
        impl Listen for Shared {
            fn accept(
                &self,
            ) -> impl std::future::Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send
            {
                let listener = std::sync::Arc::clone(&self.0);
                async move { listener.accept().await }
            }
        }
        tokio::spawn(run(relay, udp, Shared(shared), None));
        let location = RelayLocation {
            address: relay_address,
            host: format!("127.0.0.1:{port}"),
            tls: false,
        };
        let start = |seed: u8| {
            let location = location.clone();
            async move {
                crate::start(
                    identity(seed),
                    Config {
                        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                        relay: Some(location),
                        ..Config::default()
                    },
                )
                .await
                .expect("a node")
            }
        };
        let options = || ContextOptions {
            access: Access::Everyone,
            events: 64,
            ..ContextOptions::default()
        };
        let (a, _a_events) = start(1).await;
        let (b, _b_events) = start(2).await;
        let (a_app, _) = a.context(b"app", options()).await.expect("a context");
        let (_b_app, mut b_app_events) = b.context(b"app", options()).await.expect("a context");
        // B asks for its link while accepts fail: it does not get one yet.
        b.set_reachable(true).await.expect("reachable");
        // A reaches B over UDP through the relay, while every accept fails.
        let sent_at = Clock::now();
        a_app
            .send(b.address(), b"over udp".to_vec())
            .await
            .expect("sent");
        let data = timeout(Duration::from_secs(2), async {
            loop {
                if let Some(ContextEvent::Datagram { data, .. }) = b_app_events.next().await {
                    return data;
                }
            }
        })
        .await
        .expect("delivered while accepts fail");
        assert_eq!(data, b"over udp".to_vec());
        assert!(
            sent_at < failing.until,
            "delivered before the accepts came back"
        );
        assert!(
            failing.failures.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "accepts failed meanwhile"
        );
        // Once accepts succeed, C opens its link and is registered.
        let (c, mut c_events) = start(3).await;
        c.set_reachable(true).await.expect("reachable");
        timeout(Duration::from_secs(25), async {
            loop {
                if let Some(NodeEvent::RelayAvailable) = c_events.next().await {
                    return;
                }
            }
        })
        .await
        .expect("registered once accepts succeed");
    }
}
