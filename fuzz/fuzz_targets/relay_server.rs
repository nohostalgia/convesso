//! A relay fed arbitrary UDP packets, TCP streams and link events never
//! panics, and its tables stay within bounds.
//!
//! The input is a script of operations. Before it runs, a real client opens and
//! upgrades a relay session over UDP, so that the script's forwards (packets the client
//! seals for an arbitrary recipient) reach the relay's authenticated paths, not
//! only its decoders.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use convesso_core::endpoint::{Endpoint, Output, Poll};
use convesso_core::handshake::{Admission, Decision, Entropy};
use convesso_core::identity::{Address, Identity, PeerId};
use convesso_core::pq::BoundPq;
use convesso_core::relay::Link;
use convesso_core::relay::framing::PREAMBLE;
use convesso_core::storage::Mcu;
use convesso_core::time::Instant;
use convesso_core::upgrade::toy::ToyKem;
use convesso_core::upgrade::{CT_LEN, EK_LEN, KemResult, OBJECT_AT};
use convesso_relay::{Action, Config, Open, Relay};
use libfuzzer_sys::fuzz_target;

const RELAY_SCALAR: [u8; 32] =
    hex32("357c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de90f");
const RELAY_ADDRESS: [u8; 32] =
    hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
const CLIENT_SCALAR: [u8; 32] =
    hex32("6ebd9ed75882d52815a97585caf4790a7f6c6b3b7f821c5e259a24b02e502e11");
const CLIENT_ADDRESS: [u8; 32] =
    hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
/// The seeds of the static KEM keys.
const RELAY_KEM: [u8; 64] = [0x52; 64];
const CLIENT_KEM: [u8; 64] = [0x43; 64];

const fn hex32(text: &str) -> [u8; 32] {
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nibble(bytes[2 * i]) << 4 | nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

struct Counter(u64);
impl Entropy for Counter {
    fn fill(&mut self, dest: &mut [u8]) {
        for byte in dest {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (self.0 >> 56) as u8;
        }
    }
}

struct Accept;
impl Admission for Accept {
    fn admit(&mut self, _peer: &PeerId, _context: &[u8]) -> Decision {
        Decision::Accept {
            psk: None,
            pq: BoundPq::EphemeralUnauthenticated,
        }
    }
    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        BoundPq::EphemeralUnauthenticated
    }
}

fn identity(scalar: [u8; 32], address: [u8; 32]) -> Identity {
    Identity::from_parts(scalar, Address::parse(address).expect("valid")).expect("matching")
}

fn addr(n: u8) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, n % 4, 1)),
        1000 + u16::from(n),
    )
}

const CLIENT_UDP: u8 = 200;

/// The relay's next actions, its KEM operations answered at once: the UDP
/// datagrams for the client.
fn actions(relay: &mut Relay<Open, Counter>, kem: &mut ToyKem, now: Instant) -> Vec<Vec<u8>> {
    let mut to_client = Vec::new();
    while let Some(action) = relay.next_action() {
        match action {
            Action::Udp { to, packet } if to == addr(CLIENT_UDP) => to_client.push(packet),
            Action::Kem(request) => {
                let input = relay.kem_input(request.handle).map(<[u8]>::to_vec);
                let mut frame = vec![0u8; OBJECT_AT + EK_LEN];
                let result = kem.answer(&request, input.as_deref(), &mut frame);
                let len = match result {
                    KemResult::Written => EK_LEN,
                    KemResult::Encapsulated { .. } => CT_LEN,
                    _ => 0,
                };
                relay.kem_done(
                    request.handle,
                    &result,
                    &frame[OBJECT_AT..OBJECT_AT + len],
                    now,
                );
            }
            _ => {}
        }
    }
    to_client
}

/// Hands the relay's UDP datagrams for the client to it; drops the rest.
fn exchange(
    relay: &mut Relay<Open, Counter>,
    kems: &mut (ToyKem, ToyKem),
    client: &mut Endpoint<Mcu>,
    now: Instant,
    entropy: &mut Counter,
) {
    let mut to_client = actions(relay, &mut kems.0, now);
    for _ in 0..8 {
        let mut to_relay = Vec::new();
        // Each side polled after each packet, its KEM answered, as a driver
        // does: an upgrade's slot holds one object at a time.
        let mut packets: Vec<Option<Vec<u8>>> = vec![None];
        packets.extend(to_client.drain(..).map(Some));
        for packet in packets {
            let mut out = [0u8; 2048];
            if let Some(mut packet) = packet
                && let Output::Transmit { len, .. } = client.handle_relay_packet(
                    &mut packet,
                    Link::Udp,
                    now,
                    &mut Accept,
                    entropy,
                    &mut out,
                )
            {
                to_relay.push(out[..len].to_vec());
            }
            loop {
                match kems.1.poll(client, now, &mut Accept, entropy, &mut out) {
                    Poll::Transmit { len, .. } => to_relay.push(out[..len].to_vec()),
                    Poll::Event(_) | Poll::OpenRelayLink | Poll::CloseRelayLink => {}
                    Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => break,
                }
            }
        }
        if to_relay.is_empty() {
            return;
        }
        for packet in to_relay {
            relay.udp(&packet, addr(CLIENT_UDP), now);
            to_client.extend(actions(relay, &mut kems.0, now));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::from_millis(0);
    let mut kems = (ToyKem::new(RELAY_KEM), ToyKem::new(CLIENT_KEM));
    let mut relay = Relay::new(
        identity(RELAY_SCALAR, RELAY_ADDRESS),
        kems.0.key_hash(),
        Open,
        Counter(1),
        Config::default(),
        now,
    )
    .expect("a relay");
    let mut client: Endpoint<Mcu> =
        Endpoint::new(identity(CLIENT_SCALAR, CLIENT_ADDRESS), &[b"session"]).expect("context");
    client.set_pq_key(Some(kems.1.key_hash()));
    client
        .pin_relay(
            Address::parse(RELAY_ADDRESS).expect("valid"),
            BoundPq::ExpectedHash(kems.0.key_hash()),
            now,
        )
        .expect("pinned");
    let mut entropy = Counter(2);

    let mut ops = data;
    let mut opened = 0usize;
    while let [op, arg, rest @ ..] = ops {
        let len = usize::from(*arg).min(rest.len());
        let (bytes, tail) = rest.split_at(len);
        ops = tail;
        match op % 6 {
            0 => relay.udp(bytes, addr(*arg), now),
            1 => {
                opened += 1;
                if relay.link_opened(u64::from(*arg % 8), addr(*arg), now) && arg % 2 == 0 {
                    relay.link_bytes(u64::from(*arg % 8), &PREAMBLE, now);
                }
            }
            // What the relay leaves untaken, behind a packet that asked for
            // a KEM operation, is dropped: the target answers no KEM, and
            // a shorter input reaches the same states.
            2 => {
                let _ = relay.link_bytes(u64::from(*arg % 8), bytes, now);
            }
            3 => relay.link_closed(u64::from(*arg % 8)),
            4 => {
                now = now.saturating_add(core::time::Duration::from_millis(u64::from(*arg) * 1000));
                let _ = relay.poll(now);
            }
            _ => {
                // A forward the client seals for the recipient the bytes name.
                let mut recipient = [0u8; 32];
                for (slot, byte) in recipient.iter_mut().zip(bytes) {
                    *slot = *byte;
                }
                let packet = if bytes.is_empty() { &[1u8][..] } else { bytes };
                let mut out = [0u8; 2048];
                out[..packet.len()].copy_from_slice(packet);
                let peer = Address::parse(recipient)
                    .map_or(client.identity().unwrap().peer_id(), |a| a.peer_id());
                if let Ok(Output::Transmit { len, .. }) = client.through_relay(
                    peer,
                    packet.len(),
                    now,
                    &mut Accept,
                    &mut entropy,
                    &mut out,
                ) {
                    relay.udp(&out[..len], addr(CLIENT_UDP), now);
                }
                exchange(&mut relay, &mut kems, &mut client, now, &mut entropy);
            }
        }
        let _ = actions(&mut relay, &mut kems.0, now);
        let (clients, links, ips, notices) = relay.table_sizes();
        assert!(clients <= 4, "{clients} clients");
        assert!(links <= 8 && links <= opened);
        assert!(ips <= 5, "{ips} addresses");
        assert!(notices <= 64, "{notices} notices");
    }
});
