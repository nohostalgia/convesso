//! Freshness through the relay (`PROTOCOL.md §3`, §6): a replayed wake
//! carries nothing, and a stale one still reaches the peer.

use super::world::*;
use crate::{Config, Open};
use convesso_core::relay::Link;

/// The time B receives `data` from A, if it does.
fn received_at(world: &World<Open>, data: &[u8]) -> Option<u64> {
    let client = &world.clients[1];
    client
        .events
        .iter()
        .zip(&client.event_at)
        .find(|(event, _)| matches!(event, Ev::Datagram { data: d, .. } if d.as_slice() == data))
        .map(|(_, at)| *at)
}

/// Scenario: a replayed wake is not carried. A's wake, recorded on the way and
/// replayed to the relay later than 5 seconds after it, is answered, and
/// nothing reaches B: a first contact carries no frame.
#[test]
fn a_replayed_wake_is_not_carried() {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.open_link(1);
    world.run_for(1000);
    world.send(0, 1, b"wake").unwrap();
    world.run_for(1000);
    assert!(received_at(&world, b"wake").is_some());
    let wake = world.clients[0].udp_log[0].clone();
    assert_eq!(&wake[..2], &[0x02, 0x01], "a first contact");
    let carried = world.relay.first_contacts_forwarded.len();
    world.run_for(6_000);
    let from = world.clients[0].nat;
    let now = world.instant();
    world.relay.udp(&wake, from, now);
    world.relay_actions();
    world.run_for(1000);
    assert_eq!(
        world.relay.first_contacts_forwarded.len(),
        carried,
        "the replay carried nothing"
    );
}

/// The delay between A's datagram to B and its arrival, A waking through the
/// relay; `stale` restarts A with an epoch below the one the relay remembers.
fn wake_delay(stale: bool) -> u64 {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.clients[0]
        .endpoint
        .identity()
        .unwrap()
        .set_boot_epoch(2_000)
        .unwrap();
    world.open_link(1);
    world.run_for(1000);
    world.send(0, 1, b"first").unwrap();
    world.run_for(1000);
    assert!(received_at(&world, b"first").is_some());
    // Long after: every session gone.
    world.run_for(400_000);
    world.restart(0);
    let epoch = if stale { 1_000 } else { 3_000 };
    world.clients[0]
        .endpoint
        .identity()
        .unwrap()
        .set_boot_epoch(epoch)
        .unwrap();
    let start = world.now;
    world.send(0, 1, b"second").unwrap();
    world.run_for(5_000);
    received_at(&world, b"second").expect("B receives it") - start
}

/// Scenario: a stale wake still reaches the peer. A restarted with an epoch
/// below the one the relay remembers: its first contact carries nothing, so
/// a stale one costs nothing more, and B receives the datagram as soon as
/// after a fresh wake.
#[test]
fn a_stale_wake_still_reaches_the_peer() {
    let fresh = wake_delay(false);
    let stale = wake_delay(true);
    std::println!("a wake: fresh, {fresh} ms; stale, {stale} ms");
    assert_eq!(stale, fresh, "the stale wake costs nothing more");
}

/// Scenario: a replayed wake of the relay is not acted on. The relay wakes a
/// board resting on its link with a first contact; the same first contact
/// delivered again 10 seconds later is answered, and nothing else: the board
/// sends nothing more and reports no event.
#[test]
fn a_replayed_wake_of_the_relay_is_not_acted_on() {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.open_link(0);
    world.run_for(2000);
    world.send(1, 0, b"before").unwrap();
    world.run_for(2000);
    // Six minutes of silence: the board's relay session is dormant.
    world.run_for(360_000);
    let seen = world.clients[0].from_relay.len();
    world.send(1, 0, b"wake").unwrap();
    world.run_for(2000);
    let wake = world.clients[0].from_relay[seen..]
        .iter()
        .find(|p| p.len() > 2 && p[0] == 0x02 && p[1] == 0x01)
        .expect("the relay woke the board with a first contact")
        .clone();
    world.run_for(10_000);
    let sent = world.clients[0].sent;
    let events = world.clients[0].events.len();
    world.client_receives(0, Link::Tcp, &wake);
    world.relay_actions();
    world.run_for(500);
    let after = world.clients[0].sent;
    assert_eq!(
        (after.udp + after.tcp) - (sent.udp + sent.tcp),
        1,
        "one answer to the relay, and nothing else"
    );
    assert_eq!(world.clients[0].events.len(), events, "no event");
}

/// Scenario: an embedded device without an epoch still connects after a
/// reset. A board of the microcontroller profile, given no epoch, wakes its
/// peer through the relay, is reset, and wakes it again: its new random boot
/// is fresh at the relay. The times, in hops of 20 ms: 14, its relay session
/// cold on both sides (3 round trips, 6 hops), then the peer's handshake and
/// upgrade through the relay (8); then 18 after the reset, the peer's relay
/// session, dormant after the silence, reopened by the relay first, warm, a
/// handshake and an upgrade on its link (4 more).
#[test]
fn a_board_without_an_epoch_wakes_after_a_reset() {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.open_link(1);
    world.run_for(1000);
    let b = world.clients[1].peer_id();
    let mut delays = Vec::new();
    for round in 0..2 {
        if round == 1 {
            world.run_for(400_000);
            world.restart(0);
        }
        let start = world.now;
        let seen = world.clients[0].events.len();
        world.send(0, 1, b"wake").unwrap();
        world.run_for(1000);
        let client = &world.clients[0];
        let connected = client.events[seen..]
            .iter()
            .zip(&client.event_at[seen..])
            .find(|(event, _)| **event == Ev::Connected(b))
            .map(|(_, at)| *at)
            .expect("the session opens");
        delays.push(connected - start);
    }
    assert_eq!(
        delays,
        vec![14 * world.delay, 18 * world.delay],
        "no round trip more than the relay session's"
    );
}
