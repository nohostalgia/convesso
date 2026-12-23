//! An endpoint fed arbitrary packets, in the middle of an upgrade or with a
//! live session, never panics.
//!
//! Each run first runs a real handshake between two endpoints, its upgrade's
//! KEM operations answered by the core's test KEM. The first byte chooses
//! how each side authenticates the other, and when the packet comes:
//! - in the middle of the upgrade, B holding A's first object: the packet,
//!   its first byte the inner type, is sealed under the upgrade's classical
//!   keys as an attacker who broke X25519 could, so that every inner type
//!   and every object and state reach the upgrade; then it comes as it is;
//! - with the session live: half the inputs then get the live session's
//!   receiver index grafted in, so that the fuzzer reaches decryption and
//!   anti-replay rather than stopping at the index lookup. The next four
//!   bytes are changes to the contexts B serves (serving, a change of
//!   access, closing), two before the packet and two between it and its
//!   replay, so that the packet meets every state a context can be in.

#![no_main]

use convesso_core::dos::Source;
use convesso_core::endpoint::{Endpoint, Output, Poll, Settings};
use convesso_core::handshake::{Access, Admission, Decision, Entropy, RefusalCode};
use convesso_core::identity::{Address, Identity, PeerId};
use convesso_core::pq::BoundPq;
use convesso_core::storage::Mcu;
use convesso_core::time::Instant;
use convesso_core::upgrade::toy::ToyKem;
use libfuzzer_sys::fuzz_target;

const B_SCALAR: [u8; 32] =
    hex32("357c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de90f");
const B_ADDRESS: [u8; 32] =
    hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
const A_SCALAR: [u8; 32] =
    hex32("6ebd9ed75882d52815a97585caf4790a7f6c6b3b7f821c5e259a24b02e502e11");
const A_ADDRESS: [u8; 32] =
    hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
const A_SOURCE: [u8; 6] = [10, 0, 0, 1, 0, 1];
const B_SOURCE: [u8; 6] = [10, 0, 0, 2, 0, 2];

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

/// Accepts everyone, authenticating each as it holds.
struct Accept(BoundPq);
impl Admission for Accept {
    fn admit(&mut self, _peer: &PeerId, _context: &[u8]) -> Decision {
        Decision::Accept {
            psk: None,
            pq: self.0,
        }
    }
    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        self.0
    }
}

/// Accepts everyone, authenticating no one.
const fn open() -> Accept {
    Accept(BoundPq::EphemeralUnauthenticated)
}

/// Refuses everyone, with an application's code.
struct Refuse;
impl Admission for Refuse {
    fn admit(&mut self, _peer: &PeerId, _context: &[u8]) -> Decision {
        Decision::Refuse {
            code: RefusalCode::application(0x0100).expect("an application's code"),
            psk: None,
        }
    }
    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        BoundPq::EphemeralUnauthenticated
    }
}

const CONTEXTS: [&[u8]; 3] = [b"session", b"other", b"third"];

/// Applies the change to B's contexts that `op` names; a refusal is fine.
fn change(b: &mut Endpoint<Mcu>, op: u8, a: PeerId) {
    let context = CONTEXTS[usize::from(op / 8) % CONTEXTS.len()];
    let _ = match op % 8 {
        0 => b.serve(context, Access::Policy),
        1 => b.serve(
            context,
            Access::Bound {
                peer: a,
                pq: convesso_core::pq::BoundPq::EphemeralUnauthenticated,
            },
        ),
        2 => b.set_access(context, None, 0x0200, &mut open()),
        3 => b.set_access(context, Some(Access::Policy), 0x0200, &mut Refuse),
        4 => b.set_access(context, Some(Access::Policy), 0x0200, &mut open()),
        5 => b.set_access(
            context,
            Some(Access::Bound {
                peer: a,
                pq: convesso_core::pq::BoundPq::EphemeralUnauthenticated,
            }),
            0x0200,
            &mut open(),
        ),
        6 => b.close_context(context, 0x0201),
        _ => b.set_context_settings(
            context,
            Settings {
                passive_keepalive: true,
            },
        ),
    };
    assert!(b.contexts_served() <= 4, "the profile's table holds 4");
}

fn endpoint(scalar: [u8; 32], address: [u8; 32], kem: &ToyKem) -> Endpoint<Mcu> {
    let identity =
        Identity::from_parts(scalar, Address::parse(address).expect("valid")).expect("matching");
    let mut endpoint = Endpoint::new(identity, &[b"session"]).expect("a context");
    endpoint.set_pq_key(Some(kem.key_hash()));
    endpoint
}

/// One side: its endpoint, policy, entropy and driver's KEM.
struct Side {
    endpoint: Endpoint<Mcu>,
    policy: Accept,
    entropy: Counter,
    kem: ToyKem,
}

impl Side {
    fn new(scalar: [u8; 32], address: [u8; 32], seed: u8, pq: BoundPq) -> Self {
        let kem = ToyKem::new([seed; 64]);
        Self {
            endpoint: endpoint(scalar, address, &kem),
            policy: Accept(pq),
            entropy: Counter(u64::from(seed)),
            kem,
        }
    }

    /// Hands it `packet` from `source`; returns its answer, if any.
    fn take(&mut self, packet: &[u8], source: &[u8; 6]) -> Option<Vec<u8>> {
        let mut packet = packet.to_vec();
        let mut out = [0u8; 2048];
        match self.endpoint.handle_packet(
            &mut packet,
            Source::Direct(source),
            Instant::from_millis(0),
            &mut self.policy,
            &mut self.entropy,
            &mut out,
        ) {
            Output::Transmit { len, .. } => Some(out[..len].to_vec()),
            _ => None,
        }
    }

    /// Polls it until it waits, each KEM operation answered at once: the
    /// packets it sends.
    fn drain(&mut self) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        for _ in 0..64 {
            let mut out = [0u8; 2048];
            match self.kem.poll(
                &mut self.endpoint,
                Instant::from_millis(0),
                &mut self.policy,
                &mut self.entropy,
                &mut out,
            ) {
                Poll::Transmit { len, .. } => sent.push(out[..len].to_vec()),
                Poll::Event(_) | Poll::OpenRelayLink | Poll::CloseRelayLink => {}
                Poll::Wait(_) | Poll::Idle | Poll::Kem(_) => break,
            }
        }
        sent
    }
}

/// Grafts the index of `live`, a packet to B, into `packet` when the fuzzer
/// asks for it, so that the packet reaches B's keys.
fn graft(packet: &mut [u8], live: &[u8]) {
    if packet.len() >= 35 && packet[0] == 0x02 && packet[1] == 0x04 && packet[2] & 1 == 1 {
        packet[2..10].copy_from_slice(&live[2..10]);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let authenticates = |bit: u8| {
        if mode & bit != 0 {
            BoundPq::VerifyUpperLayer
        } else {
            BoundPq::EphemeralUnauthenticated
        }
    };
    let now = Instant::from_millis(0);
    let mut a = Side::new(A_SCALAR, A_ADDRESS, 1, authenticates(2));
    let mut b = Side::new(B_SCALAR, B_ADDRESS, 2, authenticates(4));
    let b_address = Address::parse(B_ADDRESS).expect("valid");
    let b_peer = b_address.peer_id();
    a.endpoint
        .set_hints(b_peer, &[&B_SOURCE], now)
        .expect("a direct source");

    // A connects; B answers; A begins its upgrade.
    let mut out = [0u8; 2048];
    let Ok(Output::Transmit { len, .. }) = a.endpoint.connect(
        &b_address,
        b"session",
        now,
        &mut a.policy,
        &mut a.entropy,
        &mut out,
    ) else {
        return;
    };
    let Some(response) = b.take(&out[..len], &A_SOURCE) else {
        return;
    };
    let _ = a.take(&response, &B_SOURCE);
    let burst = a.drain();
    let Some(first) = burst.first().cloned() else {
        return;
    };

    if mode & 1 == 1 {
        // B holds A's first object, its upgrade under way.
        let _ = b.take(&first, &A_SOURCE);
        let _ = b.drain();
        if let Some((&inner_type, body)) = data.split_first()
            && let Some(len) = a
                .endpoint
                .seal_under_upgrade(b_peer, b"session", inner_type, body, &mut out)
        {
            let _ = b.take(&out[..len], &A_SOURCE);
            let _ = b.drain();
        }
        let mut packet = data.to_vec();
        graft(&mut packet, &first);
        let _ = b.take(&packet, &A_SOURCE);
        let _ = b.drain();
        return;
    }

    // The whole exchange, until neither side sends.
    let mut to_b: Vec<Vec<u8>> = burst;
    for _ in 0..16 {
        let mut to_a = Vec::new();
        for packet in core::mem::take(&mut to_b) {
            to_a.extend(b.take(&packet, &A_SOURCE));
            to_a.extend(b.drain());
        }
        for packet in to_a {
            to_b.extend(a.take(&packet, &B_SOURCE));
            to_b.extend(a.drain());
        }
        if to_b.is_empty() {
            break;
        }
    }

    let a_peer = Address::parse(A_ADDRESS).expect("valid").peer_id();
    let (ops, data) = data.split_at(data.len().min(4));
    let op = |i: usize| ops.get(i).copied();

    // The fuzzed packet, with the live session's index grafted in half the time.
    let mut packet = data.to_vec();
    graft(&mut packet, &first);
    for round in 0..2 {
        for i in [2 * round, 2 * round + 1] {
            if let Some(op) = op(i) {
                change(&mut b.endpoint, op, a_peer);
            }
        }
        let _ = b.take(&packet, &A_SOURCE);
        let _ = b.drain();
    }
});
