//! The relay link's lifecycle, decided by the core, and the relay's
//! answer to keep-alives.

use convesso_core::relay::framing::PREAMBLE;

use super::world::*;
use crate::{Config, Open};
use convesso_core::endpoint::{LinkFailure, RelayError};
use convesso_core::handshake::DialError;

const HOUR: u64 = 3_600_000;

/// Scenario: a closed link is reopened at once.
#[test]
fn a_closed_link_is_reopened_at_once() {
    let mut world = World::new(Open, Config::default(), 1);
    let first = world.open_link(0);
    world.run_for(5_000);
    let at = world.now;
    world.relay.link_closed(first);
    world.clients[0].link = None;
    let now = world.instant();
    world.clients[0].endpoint.relay_link_closed(now);
    world.run_for(1);
    assert_eq!(world.clients[0].opens.last(), Some(&at));
    assert_ne!(world.clients[0].link, Some(first));
    assert!(world.clients[0].link.is_some());
}

/// Scenario: an unreachable relay is retried every 15 to 22.5 seconds: the
/// backoff grows from about a second to the cap, never waits more than 22.5
/// seconds, and once capped never less than 15.
#[test]
fn an_unreachable_relay_is_retried_every_15_to_22_seconds() {
    let mut world = World::new(Open, Config::default(), 1);
    world.clients[0].tcp_refused = true;
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(HOUR);
    let opens = &world.clients[0].opens;
    let gaps: Vec<u64> = opens.windows(2).map(|w| w[1] - w[0]).collect();
    std::println!("attempts: {}, gaps (ms): {gaps:?}", opens.len());
    assert!(gaps[0] >= 1_000 && gaps[0] <= 1_500, "{gaps:?}");
    assert!(gaps.iter().all(|&gap| gap <= 22_500), "{gaps:?}");
    let capped = gaps.iter().position(|&gap| gap >= 15_000).unwrap();
    assert!(gaps[capped..].iter().all(|&gap| gap >= 15_000), "{gaps:?}");
    assert!(opens.len() <= 5 + 240, "at most one every 15 s once capped");
    // The relay comes back: the next attempt succeeds.
    world.clients[0].tcp_refused = false;
    world.run_for(23_000);
    assert!(world.clients[0].link.is_some());
}

/// A client whose UDP and TCP to the relay fail, its backoff at the cap.
fn cut_off_and_capped() -> World<Open> {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.open_link(1);
    world.clients[0].tcp_refused = true;
    world.clients[0].udp_blocked = true;
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(5 * 60_000);
    world
}

/// Scenario: a packet to send brings the link forward: the relay is back
/// just after an attempt, so the next one is 15 seconds away; the
/// application sends, the link is asked for at once, and the datagram
/// arrives.
#[test]
fn a_packet_to_send_brings_the_link_forward() {
    let mut world = cut_off_and_capped();
    let last = *world.clients[0].opens.last().unwrap();
    world.run_until(last + 100);
    world.clients[0].tcp_refused = false;
    let sent_at = world.now;
    world.send(0, 1, b"now").unwrap();
    world.run_for(2000);
    assert_eq!(
        world.clients[0].opens.last(),
        Some(&sent_at),
        "asked for at once"
    );
    let a = world.clients[0].peer_id();
    let got = world.clients[1]
        .events
        .iter()
        .any(|e| matches!(e, Ev::Datagram { peer, data, .. } if *peer == a && data == b"now"));
    assert!(got, "the datagram reached the peer");
}

/// Scenario: sending brings the link forward at most once a second: ten
/// datagrams a second for a minute towards an unreachable relay.
#[test]
fn sending_brings_the_link_forward_at_most_once_a_second() {
    let mut world = cut_off_and_capped();
    let start = world.now;
    let before = world.clients[0].opens.len();
    while world.now < start + 60_000 {
        let _ = world.send(0, 1, b"tick");
        world.run_for(100);
    }
    let opens = &world.clients[0].opens[before..];
    let gaps: Vec<u64> = opens.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        opens.len() >= 30,
        "brought forward: {} attempts",
        opens.len()
    );
    assert!(gaps.iter().all(|&gap| gap >= 1_000), "{gaps:?}");
}

/// Scenario: proven UDP brings nothing forward: with UDP to the relay
/// working, packets go over it, and the link attempts keep the backoff.
#[test]
fn proven_udp_brings_nothing_forward() {
    let mut world = cut_off_and_capped();
    world.clients[0].udp_blocked = false;
    let start = world.now;
    let before = world.clients[0].opens.len();
    let mut delivered = 0;
    while world.now < start + 60_000 {
        let _ = world.send(0, 1, b"tick");
        let _ = world.send(1, 0, b"tock");
        world.run_for(500);
        delivered = world.clients[1].datagrams().len();
    }
    assert!(delivered > 100, "UDP carries the traffic: {delivered}");
    let opens = &world.clients[0].opens[before..];
    let gaps: Vec<u64> = opens.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(opens.len() <= 5, "{} attempts", opens.len());
    assert!(gaps.iter().all(|&gap| gap >= 15_000), "{gaps:?}");
}

/// Scenario: a link that dies silently is noticed within 80 seconds, and
/// replaced at once.
#[test]
fn a_link_that_dies_silently_is_noticed_within_80_seconds() {
    let mut world = World::new(Open, Config::default(), 1);
    let first = world.open_link(0);
    world.run_for(10_000);
    let died = world.now;
    world.clients[0].link_blackhole = true;
    world.run_for(100_000);
    let closed = *world.clients[0].closes.first().unwrap();
    assert!(
        closed - died <= 80_000,
        "noticed after {} ms",
        closed - died
    );
    let reopened = world.clients[0]
        .opens
        .iter()
        .find(|&&at| at >= closed)
        .unwrap();
    assert_eq!(*reopened, closed, "a new link at once");
    assert_ne!(world.clients[0].link, Some(first));
}

/// Two clients through the relay, client 0 on its link alone (its UDP
/// blocked, so its traffic rides the link), with a session to client 1.
fn sending_on_the_link() -> World<Open> {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.clients[0].udp_blocked = true;
    world.open_link(1);
    world.open_link(0);
    world.run_for(2_000);
    world.send(0, 1, b"opens the session").unwrap();
    world.run_for(2_000);
    assert!(
        world.clients[1]
            .datagrams()
            .iter()
            .any(|(data, _)| data.as_slice() == b"opens the session"),
        "the session is open"
    );
    world
}

/// Scenario: a link that dies while the client sends is noticed within 20
/// seconds of the last frame from the relay, and replaced at once.
#[test]
fn a_link_that_dies_while_the_client_sends_is_noticed_within_20_seconds() {
    let mut world = sending_on_the_link();
    let first = world.clients[0].link;
    let died = world.now;
    world.clients[0].link_blackhole = true;
    for _ in 0..60 {
        let _ = world.send(0, 1, b"every second");
        world.run_for(1_000);
    }
    let closed = *world.clients[0].closes.first().expect("closed");
    std::println!(
        "a link dead while sending: noticed after {} ms",
        closed - died
    );
    assert!(
        closed - died <= 20_000,
        "noticed after {} ms",
        closed - died
    );
    let reopened = world.clients[0]
        .opens
        .iter()
        .find(|&&at| at >= closed)
        .unwrap();
    assert_eq!(*reopened, closed, "a new link at once");
    assert_ne!(world.clients[0].link, first);
}

/// Scenario: a client that sends one way keeps a live link. Its peer never
/// answers; the relay answers each keep-alive, one about every 10 seconds.
#[test]
fn a_client_that_sends_one_way_keeps_a_live_link() {
    let mut world = sending_on_the_link();
    let answers = world.clients[0].keepalive_answers;
    let start = world.now;
    for _ in 0..3_600 {
        let _ = world.send(0, 1, b"one way");
        world.run_for(1_000);
    }
    let probes = world.clients[0].keepalive_answers - answers;
    std::println!(
        "one way for an hour: {probes} keep-alives in {} s, the link closed {} times",
        (world.now - start) / 1000,
        world.clients[0].closes.len()
    );
    assert!(world.clients[0].closes.is_empty(), "never taken for dead");
    assert!(probes <= 360, "at most one every 10 seconds: {probes}");
    assert!(probes >= 300, "about one every 10 seconds: {probes}");
}

/// Scenario: an active client that hears its relay sends no extra
/// keep-alive. Client 0 sends every second, and client 1 answers every 5.
#[test]
fn an_active_client_that_hears_its_relay_sends_no_keepalive() {
    let mut world = sending_on_the_link();
    let answers = world.clients[0].keepalive_answers;
    for second in 0..600 {
        let _ = world.send(0, 1, b"every second");
        if second % 5 == 0 {
            let _ = world.send(1, 0, b"every five");
        }
        world.run_for(1_000);
    }
    assert!(world.clients[0].closes.is_empty());
    assert_eq!(
        world.clients[0].keepalive_answers, answers,
        "no keep-alive while frames come back"
    );
}

/// Scenario: a client that need not be reachable keeps no link, and one that
/// stops being reachable closes its link and opens no other.
#[test]
fn a_client_that_need_not_be_reachable_keeps_no_link() {
    let mut world = World::new(Open, Config::default(), 1);
    world.run_for(HOUR);
    assert!(world.clients[0].opens.is_empty());
    assert_eq!(world.clients[0].sent, Sent::default());
    world.open_link(0);
    world.run_for(1_000);
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(false, now);
    world.run_for(HOUR);
    assert_eq!(world.clients[0].closes.len(), 1);
    assert_eq!(world.clients[0].opens.len(), 1);
    assert_eq!(world.clients[0].link, None);
    assert_eq!(
        world.clients[0].deadline, None,
        "nothing left to do at rest"
    );
}

/// Scenario: a link opened beside a proven UDP path is established by the
/// answer to its first keep-alive, and lives.
#[test]
fn a_link_beside_proven_udp_is_established() {
    let mut world = World::new(Open, Config::default(), 2);
    world.open_link(1);
    world.run_for(1_000);
    world.send(0, 1, b"proves the UDP path").unwrap();
    world.run_for(1_000);
    assert!(world.clients[0].endpoint.relay_udp_proven(world.instant()));
    world.open_link(0);
    world.run_for(300_000);
    assert_eq!(world.clients[0].opens.len(), 1);
    assert!(world.clients[0].closes.is_empty());
    assert!(world.clients[0].keepalive_answers >= 1);
}

/// Scenario: the relay never starts a keep-alive: a link silent for 179
/// seconds gets nothing but the preamble.
#[test]
fn the_relay_never_starts_a_keepalive() {
    let mut world = World::new(Open, Config::default(), 1);
    let from = std::net::SocketAddr::from(([192, 0, 2, 9], 1234));
    assert!(world.relay.link_opened(55, from, world.instant()));
    world.relay.link_bytes(55, &PREAMBLE, world.instant());
    world.relay_actions();
    world.run_for(179_000);
    assert_eq!(world.relay_link_sent[&55], PREAMBLE.len());
}

/// Scenario: an opening that hangs is a failed attempt: 20 seconds without
/// the driver reporting opened or closed, the core asks to close it, and
/// asks again after the backoff.
#[test]
fn an_opening_that_hangs_is_a_failed_attempt() {
    let mut world = World::new(Open, Config::default(), 1);
    world.clients[0].tcp_hangs = true;
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(30_000);
    let client = &world.clients[0];
    assert_eq!(client.closes.first(), Some(&20_000));
    assert!(client.opens.len() >= 2);
    assert!(
        client.opens[1] >= 21_000,
        "after the backoff: {:?}",
        client.opens
    );
}

// --- refusals, and what the application is told ---------------------------------------

/// A relay shedding load: it refuses everyone, as busy.
struct Busy;

impl crate::Policy for Busy {
    fn admit(&mut self, _peer: &convesso_core::identity::PeerId) -> crate::Admit {
        crate::Admit::Refuse(convesso_core::handshake::RefusalCode::BUSY)
    }
}

fn refused() -> Ev {
    Ev::RelayUnavailable(RelayError::Dial(DialError::Refused(
        convesso_core::handshake::RefusalCode::BUSY,
    )))
}

fn count(world: &World<impl crate::Policy>, ev: &Ev) -> usize {
    world.clients[0].events.iter().filter(|e| *e == ev).count()
}

/// Scenario: a relay that refuses the client is tried at most once a
/// minute: after each refusal the link is closed and nothing more is dialled
/// on it, and the attempts follow the backoff.
#[test]
fn a_relay_that_refuses_the_client_is_tried_at_most_once_a_minute() {
    let mut world = World::new(Busy, Config::default(), 1);
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(HOUR);
    let client = &world.clients[0];
    // The delay between an attempt's end (its close) and the next one.
    let delays: Vec<u64> = client
        .closes
        .iter()
        .zip(client.opens.iter().skip(1))
        .map(|(closed, opened)| opened - closed)
        .collect();
    let gaps: Vec<u64> = client.opens.windows(2).map(|w| w[1] - w[0]).collect();
    std::println!("attempts: {}, delays (ms): {delays:?}", client.opens.len());
    assert!(
        client.keepalive_answers > 0,
        "the relay answers on the link"
    );
    assert!(
        delays.iter().all(|&d| (1_000..=90_000).contains(&d)),
        "{delays:?}"
    );
    let capped = delays.iter().position(|&d| d >= 60_000).unwrap();
    assert!(gaps[capped..].iter().all(|&gap| gap >= 60_000), "{gaps:?}");
    assert!(
        client.opens.len() <= 7 + 60,
        "at most one a minute once capped"
    );
    // One outcome per link, never a second dial on it: refused, or, once
    // the relay's limit on handshakes per address drops them, unanswered.
    let refusals = count(&world, &refused());
    let unanswered = count(
        &world,
        &Ev::RelayUnavailable(RelayError::Dial(DialError::NoResponse)),
    );
    std::println!("{refusals} refused, {unanswered} unanswered");
    assert!(refusals >= 1);
    assert_eq!(refusals + unanswered, client.closes.len());
}

/// Scenario: a relay session never answered is a failed attempt: once the
/// dial gives up, the link is closed, and the next attempt waits for the
/// backoff.
#[test]
fn a_relay_session_never_answered_is_a_failed_attempt() {
    let mut world = World::new(Open, Config::default(), 1);
    world.clients[0].handshakes_ignored = true;
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(10 * 60_000);
    let client = &world.clients[0];
    assert!(
        client.keepalive_answers > 0,
        "the relay answers on the link"
    );
    let delays: Vec<u64> = client
        .closes
        .iter()
        .zip(client.opens.iter().skip(1))
        .map(|(closed, opened)| opened - closed)
        .collect();
    std::println!("attempts: {}, delays (ms): {delays:?}", client.opens.len());
    assert!(!client.closes.is_empty(), "the link is closed");
    assert!(
        delays.iter().all(|&d| d >= 1_000),
        "after the backoff: {delays:?}"
    );
    assert!(client.opens.len() <= 12, "{} attempts", client.opens.len());
    assert!(
        client
            .events
            .contains(&Ev::RelayUnavailable(RelayError::Dial(
                DialError::NoResponse
            )))
    );
}

/// Scenario: a client is told when it is registered, once, and nothing
/// before.
#[test]
fn a_client_is_told_when_it_is_registered() {
    let mut world = World::new(Open, Config::default(), 1);
    world.open_link(0);
    world.run_for(5_000);
    let events = &world.clients[0].events;
    assert_eq!(count(&world, &Ev::RelayAvailable), 1, "{events:?}");
    assert!(
        !events.iter().any(|e| matches!(e, Ev::RelayUnavailable(_))),
        "{events:?}"
    );
}

/// Scenario: a link that cannot take the register is not a registration.
/// The driver closes the first link rather than take the register: the
/// application is never told the relay is available on it, and the next link
/// registers.
#[test]
fn a_link_that_cannot_take_the_register_is_not_a_registration() {
    let mut world = World::new(Open, Config::default(), 1);
    world.clients[0].refuse_control = true;
    let first = world.open_link(0);
    world.run_for(500);
    assert_ne!(world.clients[0].link, Some(first), "the first link closed");
    let events = world.clients[0].events.clone();
    let lost = events
        .iter()
        .position(|e| matches!(e, Ev::RelayUnavailable(_)))
        .expect("told the link was lost");
    assert!(
        !events[..lost].contains(&Ev::RelayAvailable),
        "never told available on the link that refused the register: {events:?}"
    );
    world.run_for(5_000);
    assert!(world.clients[0].link.is_some(), "a new link");
    assert!(
        world.clients[0].events[lost..].contains(&Ev::RelayAvailable),
        "registered on the next link"
    );
}

/// Scenario: a refused client is told once per attempt, with the relay's
/// code, and is never told the relay is available.
#[test]
fn a_refused_client_is_told_once_per_attempt() {
    let mut world = World::new(Busy, Config::default(), 1);
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(10 * 60_000);
    // The attempts that ended.
    let ended = world.clients[0].closes.len();
    assert!(ended >= 5, "{ended}");
    assert_eq!(count(&world, &Ev::RelayAvailable), 0);
    let unavailable = world.clients[0]
        .events
        .iter()
        .filter(|e| matches!(e, Ev::RelayUnavailable(_)))
        .count();
    assert_eq!(unavailable, ended, "one event per attempt");
    assert!(count(&world, &refused()) >= 1, "naming the refusal");
}

/// Scenario: a link that cannot be opened is told, once per attempt, and
/// the next attempt follows the backoff.
#[test]
fn a_link_that_cannot_be_opened_is_told() {
    let mut world = World::new(Open, Config::default(), 1);
    world.clients[0].tcp_refused = true;
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(true, now);
    world.run_for(10_000);
    let attempts = world.clients[0].opens.len();
    assert!((2..=5).contains(&attempts), "{attempts}");
    assert_eq!(
        count(
            &world,
            &Ev::RelayUnavailable(RelayError::Link(LinkFailure::NotOpened))
        ),
        attempts
    );
}

/// Scenario: a lost link is told, and its return: a link the client was
/// registered on closes, the next one is registered.
#[test]
fn a_lost_link_is_told_and_its_return() {
    let mut world = World::new(Open, Config::default(), 1);
    let first = world.open_link(0);
    world.run_for(5_000);
    world.relay.link_closed(first);
    world.clients[0].link = None;
    let now = world.instant();
    world.clients[0].endpoint.relay_link_closed(now);
    world.run_for(5_000);
    let events: Vec<&Ev> = world.clients[0]
        .events
        .iter()
        .filter(|e| matches!(e, Ev::RelayAvailable | Ev::RelayUnavailable(_)))
        .collect();
    assert_eq!(
        events,
        [
            &Ev::RelayAvailable,
            &Ev::RelayUnavailable(RelayError::Link(LinkFailure::Lost)),
            &Ev::RelayAvailable
        ]
    );
}

/// Scenario: stopping is not unavailability: a registered client asked to
/// stop being reachable closes its link, and is told nothing.
#[test]
fn stopping_is_not_unavailability() {
    let mut world = World::new(Open, Config::default(), 1);
    world.open_link(0);
    world.run_for(5_000);
    let now = world.instant();
    world.clients[0].endpoint.set_reachable(false, now);
    world.run_for(5_000);
    assert!(!world.clients[0].closes.is_empty(), "the link is closed");
    assert!(
        !world.clients[0]
            .events
            .iter()
            .any(|e| matches!(e, Ev::RelayUnavailable(_))),
        "{:?}",
        world.clients[0].events
    );
}

// --- links that do not authenticate --------------------------------------------------

/// A relay with nothing else: links opened on it directly, as a driver does.
fn bare_relay(config: Config) -> crate::Relay<Open, TestEntropy> {
    crate::Relay::new(
        identity(0),
        super::world::relay_pq_key(&identity(0)),
        Open,
        TestEntropy(9),
        config,
        t(0),
    )
    .unwrap()
}

/// The bytes the relay wrote on link `id` since the last call, and whether it
/// closed it.
fn written(relay: &mut crate::Relay<Open, TestEntropy>, id: crate::LinkId) -> (usize, usize, bool) {
    let (mut writes, mut bytes, mut closed) = (0, 0, false);
    while let Some(action) = relay.next_action() {
        match action {
            crate::Action::Link { id: link, bytes: b } if link == id => {
                writes += 1;
                bytes += b.len();
            }
            crate::Action::Close { id: link } if link == id => closed = true,
            _ => {}
        }
    }
    (writes, bytes, closed)
}

/// Scenario: a flood of keep-alives gets one answer. 100,000 keep-alives in
/// one read, on a link that never authenticated, are answered with one.
#[test]
fn a_flood_of_keepalives_gets_one_answer() {
    let mut relay = bare_relay(Config::default());
    let from = "198.51.100.1:40000".parse().unwrap();
    assert!(relay.link_opened(1, from, t(1)));
    let _ = written(&mut relay, 1);
    let mut bytes = PREAMBLE.to_vec();
    bytes.extend(std::iter::repeat_n(0u8, 2 * 100_000));
    relay.link_bytes(1, &bytes, t(1));
    assert_eq!(written(&mut relay, 1), (1, 2, false));
}

/// A keep-alive that comes less than a second after the last answer is
/// answered once, a second after it: none goes unanswered, and none is
/// answered twice.
#[test]
fn a_keepalive_too_soon_is_answered_a_second_after_the_last() {
    let mut relay = bare_relay(Config::default());
    let from = "198.51.100.1:40000".parse().unwrap();
    assert!(relay.link_opened(1, from, t(1)));
    relay.link_bytes(1, &PREAMBLE, t(1));
    let _ = written(&mut relay, 1);
    relay.link_bytes(1, &[0, 0], t(10));
    assert_eq!(written(&mut relay, 1), (1, 2, false), "answered at once");
    relay.link_bytes(1, &[0, 0, 0, 0], t(500));
    assert_eq!(written(&mut relay, 1), (0, 0, false), "owed");
    let next = relay.poll(t(600));
    assert_eq!(next, Some(t(1010)), "due a second after the last answer");
    let _ = relay.poll(t(1010));
    assert_eq!(written(&mut relay, 1), (1, 2, false), "answered once");
    let _ = relay.poll(t(5000));
    assert_eq!(written(&mut relay, 1), (0, 0, false), "and not again");
}

/// Scenario: a link that stops reading is closed, not fed. Its keep-alive
/// answers count against its backlog, which its writer never empties; the
/// relay closes it there, having held no more than the bound.
#[test]
fn a_link_that_stops_reading_is_closed_not_fed() {
    let config = Config {
        queue_per_recipient: 100,
        ..Config::default()
    };
    let mut relay = bare_relay(config);
    let from = "198.51.100.1:40000".parse().unwrap();
    assert!(relay.link_opened(1, from, t(1)));
    relay.link_bytes(1, &PREAMBLE, t(1));
    let mut total = 0;
    let mut closed = false;
    for second in 0..200 {
        relay.link_bytes(1, &[0, 0], t(1 + second * 1_100));
        let (_, bytes, done) = written(&mut relay, 1);
        total += bytes;
        if done {
            closed = true;
            break;
        }
    }
    assert!(closed, "closed at its backlog");
    assert!(total <= 100, "held {total} bytes, the bound is 100");
}

/// Scenario: an anonymous link does not stay. It sends the preamble and a
/// keep-alive every 5 seconds, and never a packet that opens under a key:
/// the relay closes it 20 seconds after accepting it.
#[test]
fn an_anonymous_link_does_not_stay() {
    let mut relay = bare_relay(Config::default());
    let from = "198.51.100.1:40000".parse().unwrap();
    assert!(relay.link_opened(1, from, t(0)));
    relay.link_bytes(1, &PREAMBLE, t(0));
    let mut closed_at = None;
    for ms in (0..=22_000).step_by(500) {
        if ms % 5_000 == 0 {
            relay.link_bytes(1, &[0, 0], t(ms));
        }
        let _ = relay.poll(t(ms));
        if written(&mut relay, 1).2 {
            closed_at = Some(ms);
            break;
        }
    }
    assert_eq!(closed_at, Some(20_000));
    assert_eq!(relay.table_sizes().1, 0, "and forgotten");
}

/// Scenario: a /64 holds a bounded number of anonymous links. 100 addresses
/// of one IPv6 /64 each open a link that never binds: the relay holds at most
/// 64 of them at once, closes the others, and holds none 20 seconds later.
#[test]
fn a_prefix_holds_a_bounded_number_of_anonymous_links() {
    let config = Config {
        new_links_burst: 1_000,
        ..Config::default()
    };
    let mut relay = bare_relay(config);
    let mut kept = 0;
    for host in 1..=100u64 {
        let from = format!("[2001:db8:0:7::{host:x}]:40000").parse().unwrap();
        if relay.link_opened(host, from, t(0)) {
            kept += 1;
        }
    }
    assert_eq!(kept, 64);
    assert_eq!(relay.table_sizes().1, 64);
    let _ = relay.poll(t(20_000));
    assert_eq!(relay.table_sizes().1, 0);
    // The prefix is free again: a new link from it is accepted.
    let from = "[2001:db8:0:7::1]:40001".parse().unwrap();
    assert!(relay.link_opened(1_000, from, t(20_000)));
}

/// Scenario: a client binds well within the deadline. Its relay handshake on
/// the link is late by 2.5 seconds, a cookie round trip and a retry: the link
/// binds, stays open, and the client is registered.
#[test]
fn a_client_binds_well_within_the_deadline() {
    let mut world = World::new(Open, Config::default(), 1);
    world.clients[0].first_contacts_delayed = 2_500;
    let link = world.open_link(0);
    world.run_for(15_000);
    assert_eq!(world.clients[0].link, Some(link), "the link stayed open");
    assert_eq!(count(&world, &Ev::RelayAvailable), 1);
    let bound = world.relay.clients[world.clients[0].peer_id().as_bytes()].link;
    assert_eq!(bound, Some(link));
}
