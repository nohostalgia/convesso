//! One complete version 2 handshake, in memory, shared by the reference and
//! the vectors firmware.

use core::hint::black_box;

use convesso_core::dos::Source;
use convesso_core::handshake::{Dial, DialEvent, Responder, ResponderOutput};
use convesso_core::identity::{Address, Identity};
use convesso_core::storage::Mcu;
use convesso_core::time::Instant;

use crate::exchange::{AcceptAll, Net, PATH_MAX, Role, Sequence};

/// RFC 8032 §7.1 TEST 1 and TEST 2: X25519 scalar and Ed25519 address.
const RESPONDER_SCALAR: [u8; 32] =
    hex32("357c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de90f");
const RESPONDER_ADDRESS: [u8; 32] =
    hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
const INITIATOR_SCALAR: [u8; 32] =
    hex32("6ebd9ed75882d52815a97585caf4790a7f6c6b3b7f821c5e259a24b02e502e11");
const INITIATOR_ADDRESS: [u8; 32] =
    hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");

pub(crate) const fn hex32(text: &str) -> [u8; 32] {
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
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

/// Runs a dial against a responder, both on this device. Returns whether the
/// handshake completed with equal handshake hashes on both sides, the
/// classical keys the upgrade then builds on.
pub fn run() -> bool {
    let (Ok(responder_address), Ok(initiator_address)) = (
        Address::parse(black_box(RESPONDER_ADDRESS)),
        Address::parse(black_box(INITIATOR_ADDRESS)),
    ) else {
        return false;
    };
    let (Ok(responder_identity), Ok(initiator)) = (
        Identity::from_parts(black_box(RESPONDER_SCALAR), responder_address),
        Identity::from_parts(black_box(INITIATOR_SCALAR), initiator_address),
    ) else {
        return false;
    };
    let Ok(mut responder) = Responder::<Mcu>::new(responder_identity, &[b"session"]) else {
        return false;
    };
    let mut entropy = Sequence(black_box(1));
    let now = Instant::from_millis(black_box(0));

    let mut first = [0u8; 160];
    let Ok((mut dial, len)) = Dial::start(
        &initiator,
        &responder_address,
        b"session",
        None,
        now,
        &mut entropy,
        &mut first,
    ) else {
        return false;
    };
    let mut response = [0u8; convesso_core::handshake::MAX_RESPONDER_OUTPUT];
    let ResponderOutput::Send(response_len) = responder.handle(
        black_box(&first[..len]),
        Source::Direct(black_box(&[192, 0, 2, 1, 0xCA, 0x6C])),
        now,
        &mut AcceptAll,
        &mut entropy,
        &mut response,
    ) else {
        return false;
    };
    let DialEvent::Established(established) =
        dial.handle(&initiator, black_box(&response[..response_len]), now)
    else {
        return false;
    };
    responder
        .pending(established.remote_index())
        .is_some_and(|pending| pending.handshake_hash() == established.handshake_hash())
}

/// Drives a responder past its load bucket: five dials take its burst, the
/// sixth meets a cookie reply, and that dial keeps the cookie. Returns whether
/// all of that happened.
pub fn under_load() -> bool {
    let (Ok(responder_address), Ok(initiator_address)) = (
        Address::parse(black_box(RESPONDER_ADDRESS)),
        Address::parse(black_box(INITIATOR_ADDRESS)),
    ) else {
        return false;
    };
    let (Ok(responder_identity), Ok(initiator)) = (
        Identity::from_parts(black_box(RESPONDER_SCALAR), responder_address),
        Identity::from_parts(black_box(INITIATOR_SCALAR), initiator_address),
    ) else {
        return false;
    };
    let Ok(mut responder) = Responder::<Mcu>::new(responder_identity, &[b"session"]) else {
        return false;
    };
    let mut entropy = Sequence(black_box(2));
    let now = Instant::from_millis(black_box(0));
    let source = Source::Direct(black_box(&[192, 0, 2, 1, 0xCA, 0x6C]));

    for attempt in 0..6 {
        let mut first = [0u8; 160];
        let Ok((mut dial, len)) = Dial::start(
            &initiator,
            &responder_address,
            b"session",
            None,
            now,
            &mut entropy,
            &mut first,
        ) else {
            return false;
        };
        let mut answer = [0u8; convesso_core::handshake::MAX_RESPONDER_OUTPUT];
        let ResponderOutput::Send(answer_len) = responder.handle(
            black_box(&first[..len]),
            source,
            now,
            &mut AcceptAll,
            &mut entropy,
            &mut answer,
        ) else {
            return false;
        };
        let expected = if attempt < 5 {
            convesso_core::handshake::RESPONSE_LEN
        } else {
            convesso_core::dos::COOKIE_REPLY_LEN
        };
        if answer_len != expected {
            return false;
        }
        if attempt == 5 {
            let _ = dial.handle(&initiator, black_box(&answer[..answer_len]), now);
            return dial.cookie_at(now).is_some();
        }
    }
    false
}

/// Two endpoints on this device: a handshake through `connect` and its
/// upgrade, a datagram each way, and an authenticated close. Returns whether
/// each step did what the spec says.
pub fn endpoints() -> bool {
    endpoints_run().is_some()
}

fn endpoints_run() -> Option<()> {
    use convesso_core::endpoint::{Endpoint, Target};

    const A_SOURCE: &[u8] = &[10, 0, 0, 1, 0, 1];
    const B_SOURCE: &[u8] = &[10, 0, 0, 2, 0, 2];
    let b_address = Address::parse(black_box(RESPONDER_ADDRESS)).ok()?;
    let a_address = Address::parse(black_box(INITIATOR_ADDRESS)).ok()?;
    let b_identity = Identity::from_parts(black_box(RESPONDER_SCALAR), b_address).ok()?;
    let a_identity = Identity::from_parts(black_box(INITIATOR_SCALAR), a_address).ok()?;
    // Built at compile time and started in place, as a device keeps them.
    static A: static_cell::StaticCell<Endpoint<Mcu>> = static_cell::StaticCell::new();
    static B: static_cell::StaticCell<Endpoint<Mcu>> = static_cell::StaticCell::new();
    let (a, b) = (
        A.init_with(|| const { Endpoint::EMPTY }),
        B.init_with(|| const { Endpoint::EMPTY }),
    );
    a.start(a_identity, &[b"session"]).ok()?;
    b.start(b_identity, &[b"session"]).ok()?;
    let now = Instant::from_millis(black_box(0));
    // No relay: each is given where the other is.
    a.set_hints(b_address.peer_id(), &[B_SOURCE], now).ok()?;
    let mut net = Net::new(
        [a, b],
        [Role::Direct { to: 1 }, Role::Direct { to: 0 }],
        [A_SOURCE, B_SOURCE],
        [Sequence(black_box(3)), Sequence(black_box(4))],
        now,
    );

    // The handshake and its upgrade, until each side is connected.
    let (a, entropy, out) = net.at(0)?;
    let output = a
        .connect(&b_address, b"session", now, &mut AcceptAll, entropy, out)
        .ok()?;
    if !net.sent(0, output) || !net.seen.iter().all(|seen| seen.connected) {
        return None;
    }

    // A datagram from A to B.
    let (a, entropy, out) = net.at(0)?;
    let output = a
        .send(
            Target::Address(&b_address),
            b"session",
            black_box(b"reading"),
            PATH_MAX,
            now,
            &mut AcceptAll,
            entropy,
            out,
        )
        .ok()?;
    if !net.sent(0, output) || !net.seen.get(1)?.got(b"reading", false) {
        return None;
    }

    // A reply from B, by PeerId.
    let (b, entropy, out) = net.at(1)?;
    let output = b
        .send(
            Target::Peer(a_address.peer_id()),
            b"session",
            black_box(b"ack"),
            PATH_MAX,
            now,
            &mut AcceptAll,
            entropy,
            out,
        )
        .ok()?;
    if !net.sent(1, output) || !net.seen.first()?.got(b"ack", false) {
        return None;
    }

    // An authenticated close.
    let (a, _, out) = net.at(0)?;
    let output = a.close(b_address.peer_id(), b"session", 0x0101, now, out);
    (net.sent(0, output) && net.seen.get(1)?.closed == Some((0x0101, true))).then_some(())
}
