//! The relay session's upgrade (`PROTOCOL.md §6`): no frame travels either
//! way before it completes, the client authenticates the relay by its static
//! KEM key, and the relay its clients by the first key each proved.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use convesso_core::identity::PeerId;
use convesso_core::relay::CONTEXT;

use super::world::*;
use crate::{Config, Open, Relay};

/// The time client `i` first received `data`, if it did.
fn received_at(world: &World<Open>, i: usize, data: &[u8]) -> Option<u64> {
    let client = &world.clients[i];
    client
        .events
        .iter()
        .zip(&client.event_at)
        .find(|(event, _)| matches!(event, Ev::Datagram { data: d, .. } if d.as_slice() == data))
        .map(|(_, at)| *at)
}

/// The hash of the static KEM key the relay's session with `peer` proved.
fn proved(world: &World<Open>, peer: &PeerId) -> Option<[u8; 32]> {
    world.relay.endpoint.peer_pq_hash(peer, CONTEXT)
}

/// Two clients, no direct path: B keeps a link and has upgraded its relay
/// session.
fn through_relay() -> World<Open> {
    let mut world = World::new(Open, Config::default(), 2);
    world.direct = false;
    world.open_link(1);
    world.run_for(1000);
    world
}

/// Scenario: no forward before the upgrade. A wakes the relay with a datagram
/// for B: the relay forwards A's first contact to B only once A's relay
/// session has upgraded, and keeps the key A proved.
#[test]
fn no_forward_before_the_upgrade() {
    let mut world = through_relay();
    let a = world.clients[0].peer_id();
    assert_eq!(proved(&world, &a), None);
    let forwarded = world.relay.first_contacts_forwarded.len();
    let start = world.now;
    world.send(0, 1, b"wake").unwrap();
    let (mut upgraded_at, mut forwarded_at) = (None, None);
    while world.now < start + 2000 && forwarded_at.is_none() {
        world.run_for(1);
        if upgraded_at.is_none() && proved(&world, &a).is_some() {
            upgraded_at = Some(world.now);
        }
        if world.relay.first_contacts_forwarded.len() > forwarded {
            forwarded_at = Some(world.now);
        }
    }
    let upgraded_at = upgraded_at.expect("A's relay session upgrades");
    let forwarded_at = forwarded_at.expect("the relay forwards A's first contact");
    assert!(
        upgraded_at <= forwarded_at,
        "{upgraded_at} > {forwarded_at}"
    );
    world.run_for(2000);
    assert!(received_at(&world, 1, b"wake").is_some());
    let key = world.clients[0].kem.key_hash();
    assert_eq!(proved(&world, &a), Some(key));
    assert_eq!(world.relay.tofu.kept(&a, world.instant()), Some(key));
}

/// What client 0's relay session costs it on a link alone, with the frames
/// it sends at one instant read by the relay apart or together: the packets
/// it sent on the link, and whether the session upgraded.
fn link_opening(together: bool) -> (usize, bool) {
    let mut world = World::new(Open, Config::default(), 1);
    world.direct = false;
    world.coalesce_link = together;
    world.clients[0].udp_blocked = true;
    world.open_link(0);
    world.run_for(3000);
    let a = world.clients[0].peer_id();
    (world.clients[0].sent.tcp, proved(&world, &a).is_some())
}

/// Scenario: a burst read at once loses nothing. A client's objects reach
/// the relay in one read of its link: the relay answers the first's KEM
/// operation before it reads the next, and the client sends nothing again.
#[test]
fn a_burst_read_at_once_loses_nothing() {
    let apart = link_opening(false);
    let together = link_opening(true);
    assert!(apart.1 && together.1, "the relay session upgrades");
    assert_eq!(together.0, apart.0, "nothing sent again");
}

/// Scenario: a client posing with another key is closed. B keeps a link and
/// has registered; someone holding B's X25519 key but not its KEM key opens
/// a relay session as B from elsewhere: the relay, which remembers B, closes
/// it before acting on anything it carries, and B's key, link, registration
/// and deliveries are untouched.
#[test]
fn a_client_posing_with_another_key_is_closed() {
    let mut world = World::new(Open, Config::default(), 3);
    world.direct = false;
    world.open_link(1);
    world.run_for(1000);
    world.send(0, 1, b"first").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"first").is_some());
    let b = world.clients[1].peer_id();
    let kept = |world: &World<Open>| {
        let client = &world.relay.clients[b.as_bytes()];
        (
            world.relay.tofu.kept(&b, world.instant()),
            client.link,
            client.address,
        )
    };
    let before = kept(&world);
    assert_eq!(before.0, Some(world.clients[1].kem.key_hash()));
    assert!(
        before.1.is_some() && before.2.is_some(),
        "B linked and registered"
    );

    // Client 2 becomes the impostor: B's identity, another KEM key.
    let other = client_kem(99);
    let mut endpoint = convesso_core::endpoint::Endpoint::new(identity(2), &[SESSION]).unwrap();
    endpoint.set_pq_key(Some(other.key_hash()));
    endpoint
        .pin_relay(world.relay.address(), world.relay_pq(), world.instant())
        .unwrap();
    world.clients[2].endpoint = endpoint;
    world.clients[2].kem = other;
    let forwarded = world.relay.first_contacts_forwarded.len();
    world.send(2, 0, b"posing").unwrap();
    world.run_for(5000);
    assert_eq!(received_at(&world, 0, b"posing"), None);
    assert_eq!(
        world.relay.first_contacts_forwarded.len(),
        forwarded,
        "nothing forwarded for the impostor"
    );
    assert_eq!(kept(&world), before, "B's key, link and registration kept");

    world.send(0, 1, b"after").unwrap();
    world.run_for(2000);
    assert!(
        received_at(&world, 1, b"after").is_some(),
        "B still reached"
    );
}

/// Scenario: an entry on probation expires and frees the `PeerId`. A's KEM
/// key changes while the relay keeps A's first key on probation: its relay
/// session is closed. Once the 6 hours of probation are over, the new key is
/// taken, though the relay forgot A's other state long before.
#[test]
fn an_entry_on_probation_expires_and_frees_the_peer_id() {
    let mut world = through_relay();
    world.send(0, 1, b"first").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"first").is_some());
    let a = world.clients[0].peer_id();
    let kept = Some(world.clients[0].kem.key_hash());

    world.restart(0);
    let other = client_kem(99);
    let other_key = other.key_hash();
    world.clients[0].endpoint.set_pq_key(Some(other_key));
    world.clients[0].kem = other;
    world.send(0, 1, b"new key").unwrap();
    world.run_for(5000);
    assert_eq!(received_at(&world, 1, b"new key"), None);
    assert_eq!(
        world.relay.tofu.kept(&a, world.instant()),
        kept,
        "A's key kept"
    );

    // A silent past its probation; the relay forgets its other state after
    // 10 minutes, its key only now.
    world.clients[0].udp_blocked = true;
    world.run_for(u64::try_from(crate::PROBATION_FOR.as_millis()).unwrap());
    let now = world.instant();
    world.relay.poll(now);
    world.relay_actions();
    assert!(
        !world.relay.clients.contains_key(a.as_bytes()),
        "A forgotten"
    );
    assert_eq!(world.relay.tofu.kept(&a, now), None, "its key too");
    world.clients[0].udp_blocked = false;
    world.send(0, 1, b"anew").unwrap();
    world.run_for(5000);
    assert!(received_at(&world, 1, b"anew").is_some());
    assert_eq!(world.relay.tofu.kept(&a, world.instant()), Some(other_key));
    assert_eq!(
        world.relay_key_writes, 0,
        "nothing written for a key on probation"
    );
}

/// Scenario: a stable entry survives the relay's restart. A proves its key
/// twice, 2 hours apart: the relay writes it. After a restart that gives the
/// written keys back, someone with A's X25519 key and another KEM key is
/// closed, and A itself is served.
#[test]
fn a_stable_entry_survives_the_relays_restart() {
    let mut world = World::new(Open, Config::default(), 3);
    world.direct = false;
    world.open_link(1);
    world.run_for(1000);
    world.send(0, 1, b"first").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"first").is_some());
    world.run_for(u64::try_from(crate::PROMOTE_AFTER.as_millis()).unwrap());
    world.send(0, 1, b"again").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"again").is_some());
    let a = world.clients[0].peer_id();
    let key = world.clients[0].kem.key_hash();
    assert_eq!(world.relay_keys.get(&a).map(|(hash, _)| *hash), Some(key));

    world.restart_relay();
    assert_eq!(world.relay.tofu.kept(&a, world.instant()), Some(key));
    // A's and B's, linked all along: both present at moments 2 hours apart.
    assert_eq!(world.relay.key_sizes(), (0, 2));

    // Client 2 becomes the impostor: A's identity, another KEM key.
    let other = client_kem(99);
    let mut endpoint = convesso_core::endpoint::Endpoint::new(identity(1), &[SESSION]).unwrap();
    endpoint.set_pq_key(Some(other.key_hash()));
    endpoint
        .pin_relay(world.relay.address(), world.relay_pq(), world.instant())
        .unwrap();
    let conflicts = world.relay_conflicts.len();
    world.clients[2].endpoint = endpoint;
    world.clients[2].kem = other;
    world.send(2, 1, b"posing").unwrap();
    world.run_for(5000);
    assert_eq!(received_at(&world, 1, b"posing"), None);
    // The restarted relay's driver holds no key of A's: the relay asks the
    // impostor for its key, and refuses it.
    assert!(
        world.relay_conflicts.len() > conflicts,
        "the conflict reported"
    );
    assert!(
        world.relay_conflicts[conflicts..]
            .iter()
            .all(|c| *c == (a, key))
    );

    world.send(0, 1, b"after the restart").unwrap();
    world.run_for(5000);
    assert!(received_at(&world, 1, b"after the restart").is_some());
}

/// Scenario: a relay that cannot prove its key gets no forward. Someone
/// holding the relay's X25519 key but not its KEM key takes its place: A's
/// datagram for B never reaches it as a forward, and B's link carries nothing
/// for it.
#[test]
fn a_relay_that_cannot_prove_its_key_gets_no_forward() {
    let mut world = through_relay();
    let other = relay_kem(identity(4).address());
    let relay = Relay::new(
        identity(0),
        other.key_hash(),
        Open,
        TestEntropy(7),
        Config::default(),
        world.instant(),
    )
    .unwrap();
    world.replace_relay_keyed(relay, other);
    world.send(0, 1, b"to the impostor").unwrap();
    world.run_for(10_000);
    assert_eq!(received_at(&world, 1, b"to the impostor"), None);
    assert!(world.relay.first_contacts_forwarded.is_empty());
    assert!(world.relay.arrivals_sent.is_empty());
    let (a, b) = (world.clients[0].peer_id(), world.clients[1].peer_id());
    assert_eq!(proved(&world, &a), None);
    assert_eq!(proved(&world, &b), None);
    assert!(
        world.clients[0]
            .events
            .iter()
            .any(|event| matches!(event, Ev::RelayUnavailable(_))),
        "{:?}",
        world.clients[0].events
    );
}

/// Scenario: a wake reaches the peer after the upgrade. A, at rest long
/// enough for its relay session to have dropped its keys, sends to B: its
/// relay session upgrades again, and B receives the datagram.
#[test]
fn a_wake_reaches_the_peer_after_the_upgrade() {
    let mut world = through_relay();
    world.send(0, 1, b"first").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"first").is_some());
    world.run_for(400_000);
    let a = world.clients[0].peer_id();
    assert!(!world.relay.endpoint.is_live(&a, CONTEXT, world.instant()));
    let start = world.now;
    world.send(0, 1, b"after rest").unwrap();
    world.run_for(5000);
    let at = received_at(&world, 1, b"after rest").expect("B receives it");
    std::println!("a wake after rest: B receives it {} ms after", at - start);
    assert_eq!(proved(&world, &a), Some(world.clients[0].kem.key_hash()));
}

/// Scenario: a dormant client receives a deliver after the upgrade. B rests
/// on its link until its relay session has dropped its keys; A's datagram
/// reaches it once the relay has reopened that session, authenticating B by
/// the key it proved first.
#[test]
fn a_dormant_client_receives_a_deliver_after_the_upgrade() {
    let mut world = through_relay();
    world.send(0, 1, b"before").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"before").is_some());
    world.run_for(360_000);
    let b = world.clients[1].peer_id();
    assert!(!world.relay.endpoint.is_live(&b, CONTEXT, world.instant()));
    world.send(0, 1, b"wake").unwrap();
    world.run_for(5000);
    assert!(received_at(&world, 1, b"wake").is_some());
    assert_eq!(proved(&world, &b), Some(world.clients[1].kem.key_hash()));
}

/// Scenario: a replayed wake costs nothing beyond the prefix's rate. Every
/// packet A sent to the relay, its wake and its upgrade's objects among them,
/// replayed a hundred times from another address at once: the relay runs no
/// KEM operation for them, and answers no more first contacts than the
/// prefix's burst.
#[test]
fn a_replayed_wake_costs_nothing_beyond_the_prefixs_rate() {
    let mut world = through_relay();
    world.send(0, 1, b"wake").unwrap();
    world.run_for(2000);
    assert!(received_at(&world, 1, b"wake").is_some());
    let packets = world.clients[0].udp_log.clone();
    assert!(packets.len() >= 3, "the wake, the upgrade, the forward");
    let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66)), 6666);
    let operations = world.relay_kem.operations;
    let sent = world.relay_udp_sent.len();
    for _ in 0..100 {
        for packet in &packets {
            world.inject_udp(attacker, packet);
        }
    }
    world.run_for(1000);
    assert_eq!(world.relay_kem.operations, operations, "no KEM work");
    let answers = world.relay_udp_sent[sent..]
        .iter()
        .filter(|(to, _)| *to == attacker)
        .count();
    let burst = usize::try_from(Config::default().handshakes_burst).unwrap();
    assert!(answers <= burst, "{answers} answers");
}

/// While `n` clients connect at once and their relay sessions upgrade
/// together, from a world with no limit on new links: the upgrades the
/// relay's endpoint looked at, and the packets the clients sent it.
fn wave(n: usize) -> (usize, usize) {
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
    let now = world.instant();
    for client in &mut world.clients {
        client.endpoint.set_reachable(true, now);
    }
    let visits = world.relay.endpoint.upgrade_visits();
    world.touch_all();
    world.run_for(2_000);
    for client in &world.clients {
        let peer = client.peer_id();
        assert!(
            world
                .relay
                .endpoint
                .is_live(&peer, CONTEXT, world.instant())
        );
    }
    let packets = world
        .clients
        .iter()
        .map(|client| client.sent.tcp + client.sent.udp + client.sent.keepalives)
        .sum();
    (world.relay.endpoint.upgrade_visits() - visits, packets)
}

/// Scenario: a packet costs the relay the same however many upgrades are in
/// progress. 10 clients, then 200, connect at once: the relay looks at no
/// more upgrades per packet with 200 in progress than with 10, a few at
/// most, where a walk of its table looks at each upgrade in progress.
/// Counted, not timed.
#[test]
fn a_packet_costs_the_same_however_many_upgrades_are_in_progress() {
    let (few, few_packets) = wave(10);
    let (many, many_packets) = wave(200);
    assert!(
        few <= 4 * few_packets,
        "{few} visits for {few_packets} packets"
    );
    assert!(
        many <= 4 * many_packets,
        "{many} visits for {many_packets} packets"
    );
}
