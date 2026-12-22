//! A client with a pinned relay, against an in-memory relay peer and a third
//! endpoint, shared by the reference and the vectors firmware: a wake, then a
//! forward and a deliver each way (`PROTOCOL.md §6`).
//!
//! The relay peer is a core endpoint serving the relay context; it forwards by
//! hand what a relay server would, so that the firmware links the client's side
//! of the protocol and only that.

use core::hint::black_box;

use convesso_core::endpoint::{Endpoint, Target};
use convesso_core::identity::{Address, Identity};
use convesso_core::pq::BoundPq;
use convesso_core::relay;
use convesso_core::storage::Mcu;
use convesso_core::time::Instant;
use convesso_core::upgrade::SEED_LEN;

use static_cell::StaticCell;

use crate::exchange::{AcceptAll, Net, Role, Sequence, static_key_hash};
use crate::handshake::hex32;

const RELAY_SCALAR: [u8; 32] =
    hex32("357c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de90f");
const RELAY_ADDRESS: [u8; 32] =
    hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
const CLIENT_SCALAR: [u8; 32] =
    hex32("6ebd9ed75882d52815a97585caf4790a7f6c6b3b7f821c5e259a24b02e502e11");
const CLIENT_ADDRESS: [u8; 32] =
    hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
const PEER_SCALAR: [u8; 32] =
    hex32("909a8b755ed902849023a55b15c23d11ba4d7f4ec5c2f51b1325a181991ea99c");
const PEER_ADDRESS: [u8; 32] =
    hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");

/// The seed of the relay's static ML-KEM key, by whose hash the client pins
/// it.
const RELAY_SEED: [u8; SEED_LEN] = [0x52; SEED_LEN];

const CLIENT_SOURCE: &[u8] = &[10, 0, 0, 1, 0, 1];
const RELAY_SOURCE: &[u8] = &[10, 0, 0, 9, 0, 9];
const PEER_SOURCE: &[u8] = &[10, 0, 0, 3, 0, 3];

/// The endpoints, by their index in the network.
const CLIENT: usize = 0;
const RELAY: usize = 1;
const PEER: usize = 2;

fn identity(scalar: [u8; 32], address: [u8; 32]) -> Option<(Identity, Address)> {
    let address = Address::parse(black_box(address)).ok()?;
    Some((
        Identity::from_parts(black_box(scalar), address).ok()?,
        address,
    ))
}

/// Runs the scenario; returns whether each step did what the spec says.
pub fn client() -> bool {
    run().is_some()
}

fn run() -> Option<()> {
    let (relay_identity, relay_address) = identity(RELAY_SCALAR, RELAY_ADDRESS)?;
    let (client_identity, client_address) = identity(CLIENT_SCALAR, CLIENT_ADDRESS)?;
    let (peer_identity, peer_address) = identity(PEER_SCALAR, PEER_ADDRESS)?;
    let now = Instant::from_millis(black_box(0));
    // Each endpoint built at compile time and started in place, as a device
    // keeps one: none crosses the stack.
    static RELAY_EP: StaticCell<Endpoint<Mcu>> = StaticCell::new();
    static CLIENT_EP: StaticCell<Endpoint<Mcu>> = StaticCell::new();
    static PEER_EP: StaticCell<Endpoint<Mcu>> = StaticCell::new();
    let relay_ep = RELAY_EP.init_with(|| const { Endpoint::EMPTY });
    relay_ep.start(relay_identity, &[]).ok()?;
    relay_ep.serve_relay_context().ok()?;
    let relay_pq = static_key_hash(&RELAY_SEED)?;
    relay_ep.set_pq_key(Some(relay_pq));
    let client = CLIENT_EP.init_with(|| const { Endpoint::EMPTY });
    client.start(client_identity, &[b"session"]).ok()?;
    // The relay pinned by its static key's hash: the client holds no copy of
    // the key, so it asks the relay for it, and encapsulates to it.
    client
        .pin_relay(relay_address, BoundPq::ExpectedHash(relay_pq), now)
        .ok()?;
    let peer = PEER_EP.init_with(|| const { Endpoint::EMPTY });
    peer.start(peer_identity, &[b"session"]).ok()?;
    let mut net = Net::new(
        [client, relay_ep, peer],
        [
            Role::Client { relay: RELAY },
            Role::Relay {
                client: CLIENT,
                peer: PEER,
            },
            Role::Behind {
                relay: RELAY,
                client: CLIENT,
            },
        ],
        [CLIENT_SOURCE, RELAY_SOURCE, PEER_SOURCE],
        [
            Sequence(black_box(6)),
            Sequence(black_box(5)),
            Sequence(black_box(7)),
        ],
        now,
    );
    net.holds_static(RELAY, RELAY_SEED);

    // The wake: the client dials the peer, and the core opens the relay
    // session first and upgrades it; the first contact for the peer waits
    // for that, then goes as a forward. The peer's answers come delivered,
    // until both sides of the peer's session are upgraded.
    let (client, entropy, out) = net.at(CLIENT)?;
    let output = client
        .connect(&peer_address, b"session", now, &mut AcceptAll, entropy, out)
        .ok()?;
    if !net.sent(CLIENT, output)
        || !net.seen.get(CLIENT)?.connected
        || !net.seen.get(PEER)?.connected
    {
        return None;
    }
    // The relay proved the key the client pinned.
    let (client, _, _) = net.at(CLIENT)?;
    if client.peer_pq_hash(&relay_address.peer_id(), relay::CONTEXT) != Some(relay_pq) {
        return None;
    }

    // A forward: the client's datagram to the peer, which the core sends
    // through the relay, where it heard the peer.
    let (client, entropy, out) = net.at(CLIENT)?;
    let output = client
        .send(
            Target::Address(&peer_address),
            b"session",
            black_box(b"reading"),
            relay::MAX_CARRIED,
            now,
            &mut AcceptAll,
            entropy,
            out,
        )
        .ok()?;
    if !net.sent(CLIENT, output) || !net.seen.get(PEER)?.got(b"reading", false) {
        return None;
    }

    // A deliver: the peer's reply, marked relayed at the client.
    let (peer, entropy, out) = net.at(PEER)?;
    let output = peer
        .send(
            Target::Peer(client_address.peer_id()),
            b"session",
            black_box(b"ack"),
            1400,
            now,
            &mut AcceptAll,
            entropy,
            out,
        )
        .ok()?;
    (net.sent(PEER, output) && net.seen.get(CLIENT)?.got(b"ack", true)).then_some(())
}
