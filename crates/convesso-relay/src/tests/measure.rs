//! Measurements. Ignored by default: only a release build measures
//! anything. Run them with
//! `cargo test -p convesso-relay --release --lib measure -- --ignored --nocapture`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant as Clock;

use convesso_core::endpoint::{Output, To};
use convesso_core::relay::Link;
use convesso_core::relay::framing::{Deframed, Deframer};

use super::world::*;
use crate::{Action, Config, Limits, Open, Relay};

const DATAGRAM: usize = 1280;

/// A, sending, and B, on a link, with sessions through the relay; limits high
/// enough not to be what is measured.
fn ready() -> World<Open> {
    let unlimited = Limits {
        bytes_per_second: u64::MAX / 2000,
        bytes_burst: u64::MAX / 2000,
        packets_per_second: u64::MAX / 2000,
        packets_burst: u64::MAX / 2000,
    };
    let config = Config {
        limits: unlimited,
        ..Config::default()
    };
    let mut world = World::new(Open, config, 2);
    world.open_link(1);
    world.run_for(1000);
    world.send(0, 1, b"warm").unwrap();
    world.run_for(2000);
    world
}

/// A's next datagram to B, sealed and wrapped for the relay by the core.
fn forward_from_a(world: &mut World<Open>, data: &[u8]) -> Vec<u8> {
    let b = world.clients[1].address();
    let now = world.instant();
    let client = &mut world.clients[0];
    let mut out = [0u8; 2048];
    let Ok(Output::Transmit {
        to: To::Relay(_),
        len,
    }) = client.endpoint.send(
        convesso_core::endpoint::Target::Address(&b),
        SESSION,
        data,
        RELAY_PATH_MAX,
        now,
        &mut client.policy,
        &mut client.entropy,
        &mut out,
    )
    else {
        panic!("A has a session with B, through the relay");
    };
    out[..len].to_vec()
}

#[test]
#[ignore = "a measurement, meaningful only in release"]
fn relay_forwarding_rate() {
    let mut world = ready();
    let data = [0x5au8; DATAGRAM];
    let packets: Vec<Vec<u8>> = (0..20_000)
        .map(|_| forward_from_a(&mut world, &data))
        .collect();
    let from = world.clients[0].nat;
    let now = world.instant();
    let start = Clock::now();
    let mut delivered = 0usize;
    for packet in &packets {
        world.relay.udp(packet, from, now);
        while let Some(action) = world.relay.next_action() {
            if matches!(action, Action::Link { .. } | Action::Udp { .. }) {
                delivered += 1;
            }
        }
        let b_link = world.relay.clients[world.clients[1].peer_id().as_bytes()]
            .link
            .unwrap();
        world.relay.set_link_backlog(b_link, 0);
    }
    let elapsed = start.elapsed();
    let rate = packets.len() as f64 / elapsed.as_secs_f64();
    std::println!(
        "relay, one core: {} forwards of {DATAGRAM}-byte datagrams in {:?}: {:.0} packets/s, {:.0} Mbit/s; {} delivered",
        packets.len(),
        elapsed,
        rate,
        rate * DATAGRAM as f64 * 8.0 / 1e6,
        delivered
    );
    assert_eq!(delivered, packets.len());
}

#[test]
#[ignore = "a measurement, meaningful only in release"]
fn client_wrap_and_unwrap() {
    let mut world = ready();
    let data = [0x5au8; DATAGRAM];
    // Wrapping: the time of through_relay alone, on a packet already sealed.
    let b = world.clients[1].peer_id();
    let now = world.instant();
    let mut times = Vec::new();
    for _ in 0..2000 {
        let client = &mut world.clients[0];
        let mut out = [0u8; 2048];
        out[..DATAGRAM + 35].fill(0x01);
        let start = Clock::now();
        let result = client.endpoint.through_relay(
            b,
            DATAGRAM + 35,
            now,
            &mut client.policy,
            &mut client.entropy,
            &mut out,
        );
        times.push(start.elapsed());
        assert!(result.is_ok());
    }
    times.sort();
    let wrap = times[times.len() / 2];

    // Unwrapping: B handling delivers from the relay.
    let packets: Vec<Vec<u8>> = (0..2000)
        .map(|_| forward_from_a(&mut world, &data))
        .collect();
    let from = world.clients[0].nat;
    let mut delivers = Vec::new();
    let mut deframer = Deframer::default();
    let mut started = false;
    for packet in &packets {
        world.relay.udp(packet, from, now);
        while let Some(action) = world.relay.next_action() {
            if let Action::Udp { packet, .. } = &action {
                delivers.push(packet.clone());
            }
            if let Action::Link { bytes, .. } = action {
                let mut stream = bytes;
                if !started {
                    stream.splice(0..0, convesso_core::relay::framing::PREAMBLE);
                    started = true;
                }
                let mut at = 0;
                loop {
                    let (used, result) = deframer.feed(&stream[at..]);
                    at += used;
                    match result {
                        Deframed::Packet(p) => delivers.push(p.to_vec()),
                        Deframed::NeedMore | Deframed::Closed(_) => break,
                        Deframed::KeepAlive => {}
                    }
                }
            }
        }
    }
    let mut times = Vec::new();
    let client = &mut world.clients[1];
    for packet in &mut delivers {
        let mut out = [0u8; 2048];
        let start = Clock::now();
        let output = client.endpoint.handle_relay_packet(
            packet,
            Link::Tcp,
            now,
            &mut client.policy,
            &mut client.entropy,
            &mut out,
        );
        times.push(start.elapsed());
        assert!(matches!(output, Output::Event(_)), "{output:?}");
    }
    times.sort();
    let unwrap = times[times.len() / 2];
    std::println!(
        "client, {DATAGRAM}-byte datagram: wrap and seal a forward {wrap:?}, open a deliver and its datagram {unwrap:?} (medians)"
    );
}

#[test]
#[ignore = "a measurement, meaningful only in release"]
fn a_wake_on_the_relay() {
    let mut world = ready();
    let wake = world.clients[0].udp_log[0].clone();
    let from = world.clients[0].nat;
    let mut times = Vec::new();
    for _ in 0..200 {
        world.run_for(5_100);
        let now = world.instant();
        let start = Clock::now();
        world.relay.udp(&wake, from, now);
        times.push(start.elapsed());
        world.relay_actions();
    }
    times.sort();
    std::println!(
        "relay, a wake (first contact with a forward, two Diffie-Hellmans and the forward): {:?} (median)",
        times[times.len() / 2]
    );
}

// --- the return of a relay's clients after it restarts ----------------------------------

/// How long `n` resting clients, each keeping a link, take to be registered
/// again after their relay restarts with the default configuration: the time
/// for 99% of them and for all, in virtual milliseconds after the restart,
/// or `None` for those not back within `within`. `place` gives client `i`
/// its addresses before it first connects.
fn return_after_restart(
    n: usize,
    within: u64,
    place: impl Fn(&mut World<Open>, usize),
) -> (Option<u64>, Option<u64>) {
    // The first connections are not what is measured: no limit holds them.
    let generous = Config {
        new_links_per_second: 1_000_000,
        new_links_burst: 1_000_000,
        links_per_ip: 1_000_000,
        handshakes_per_ip: 1_000_000,
        handshakes_burst: 1_000_000,
        ..Config::default()
    };
    let mut world = World::new(Open, generous, n);
    world.direct = false;
    world.sparse = true;
    for i in 0..n {
        place(&mut world, i);
    }
    let now = world.instant();
    for client in &mut world.clients {
        client.endpoint.set_reachable(true, now);
    }
    world.touch_all();
    world.run_for(30_000);
    // A client is back when the relay holds a link bound to its key: the
    // relay's own view, which no event of the client can anticipate.
    let bound = |world: &World<Open>, i: usize| {
        let peer = world.clients[i].peer_id();
        world
            .relay
            .clients
            .get(peer.as_bytes())
            .and_then(|client| client.link)
            .and_then(|link| world.relay.links.get(&link))
            .is_some_and(|link| link.bound == Some(*peer.as_bytes()))
    };
    assert!(
        (0..n).all(|i| bound(&world, i)),
        "every client registered before the restart"
    );
    let restart = world.now;
    let relay = Relay::new(
        identity(0),
        super::world::relay_pq_key(&identity(0)),
        Open,
        TestEntropy(7),
        Config::default(),
        world.instant(),
    )
    .unwrap();
    world.replace_relay(relay);
    let mut back: Vec<Option<u64>> = vec![None; n];
    while world.now < restart + within && back.iter().any(Option::is_none) {
        world.run_for(100);
        for (i, slot) in back.iter_mut().enumerate() {
            if slot.is_none() && bound(&world, i) {
                *slot = Some(world.now - restart);
            }
        }
    }
    let mut times: Vec<u64> = back.iter().flatten().copied().collect();
    times.sort_unstable();
    let p99 = (times.len() * 100 >= n * 99).then(|| times[(n * 99).div_ceil(100) - 1]);
    let all = (times.len() == n).then(|| times[n - 1]);
    std::println!(
        "{n} clients back after a relay restart: {} of {n} within {within} ms; 99% at {p99:?} ms, all at {all:?} ms",
        times.len()
    );
    (p99, all)
}

/// Each client on its own address, as the world places them.
fn own_address(_: &mut World<Open>, _: usize) {}

/// Every client behind one IPv4 address, each on its own ports.
fn behind_one_ipv4(world: &mut World<Open>, i: usize) {
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let port = 20_000 + u16::try_from(i).unwrap();
    world.clients[i].nat = SocketAddr::new(ip, port);
    world.clients[i].tcp_from = SocketAddr::new(ip, port + 20_000);
}

/// Every client's link from its own address of one IPv6 /64.
fn on_one_ipv6_prefix(world: &mut World<Open>, i: usize) {
    let ip: std::net::Ipv6Addr = format!("2001:db8:0:1::{:x}", i + 1).parse().unwrap();
    world.clients[i].tcp_from = SocketAddr::new(IpAddr::V6(ip), 50_000);
}

/// The bounds measured at `1745cd6`, before the hardening, as (99%, all):
/// none may grow. Times are virtual milliseconds after the restart, taken
/// every 100 ms from the relay's side.
mod baseline {
    pub(super) const RETURN_1000: (u64, u64) = (193_400, 196_500);
    pub(super) const RETURN_10000: (u64, u64) = (1_970_600, 2_002_500);
    pub(super) const RETURN_64_BEHIND_ONE_IPV4: (u64, u64) = (4_300, 4_300);
    pub(super) const RETURN_200_ON_ONE_IPV6_PREFIX: (u64, u64) = (41_800, 42_800);
}

fn assert_within(measured: (Option<u64>, Option<u64>), bound: (u64, u64)) {
    let (p99, all) = measured;
    let p99 = p99.expect("99% of the clients came back");
    let all = all.expect("every client came back");
    assert!(
        p99 <= bound.0,
        "99% back at {p99} ms, the baseline is {} ms",
        bound.0
    );
    assert!(
        all <= bound.1,
        "all back at {all} ms, the baseline is {} ms",
        bound.1
    );
}

#[test]
#[ignore = "a measurement of the baseline, slow in debug"]
fn return_of_1000_clients_after_a_relay_restart() {
    let measured = return_after_restart(1000, 4 * 3_600_000, own_address);
    assert_within(measured, baseline::RETURN_1000);
}

#[test]
#[ignore = "a measurement of the baseline, slow in debug"]
fn return_of_10000_clients_after_a_relay_restart() {
    let measured = return_after_restart(10_000, 4 * 3_600_000, own_address);
    assert_within(measured, baseline::RETURN_10000);
}

#[test]
#[ignore = "a measurement of the baseline, slow in debug"]
fn return_of_64_clients_behind_one_ipv4_after_a_relay_restart() {
    let measured = return_after_restart(64, 4 * 3_600_000, behind_one_ipv4);
    assert_within(measured, baseline::RETURN_64_BEHIND_ONE_IPV4);
}

#[test]
#[ignore = "a measurement of the baseline, slow in debug"]
fn return_of_200_clients_on_one_ipv6_prefix_after_a_relay_restart() {
    let measured = return_after_restart(200, 4 * 3_600_000, on_one_ipv6_prefix);
    assert_within(measured, baseline::RETURN_200_ON_ONE_IPV6_PREFIX);
}
