//! The handshake's scenarios (`PROTOCOL.md §3`), driven by a virtual clock and a
//! deterministic entropy source. Inside the crate, because some of them compare
//! the transport keys the two sides derived.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::format;
use std::vec;
use std::vec::Vec;

use serde_json::Value;
use x25519_dalek::StaticSecret;

use super::messages::{
    self, DecisionError, INITIATION_NOISE_LEN, MessageError, RESPONSE_NOISE_LEN, WireDecision,
};
use super::*;
use crate::dos::Source;
use crate::identity::{Address, Identity, PeerId};
use crate::noise::{self, CipherState};
#[cfg(feature = "alloc")]
use crate::storage::Server;
use crate::storage::{Config, Mcu};
use crate::time::Instant;
use crate::wire::{Mac1Key, Version, VersionNotSupported};

// --- fixtures ---------------------------------------------------------------

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../vectors/identity.json")).unwrap()
}

fn bytes32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// The identity of the `i`-th key in the vectors.
fn identity(i: usize) -> Identity {
    let key = &vectors()["keys"][i];
    Identity::from_parts(
        bytes32(&key["x25519_scalar"]),
        Address::parse(bytes32(&key["address"])).unwrap(),
    )
    .unwrap()
}

/// Deterministic, never repeating within a test: BLAKE2s of a counter.
struct TestEntropy(u64);

impl Entropy for TestEntropy {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            self.0 += 1;
            let block = crate::noise::tests_support::hash(&self.0.to_le_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

/// Admission that answers with a fixed decision and counts how often it is asked.
struct Fixed {
    decision: Decision,
    asked: usize,
    last: Option<PeerId>,
}

impl Fixed {
    fn accept() -> Self {
        Self::with(Decision::Accept {
            psk: None,
            pq: crate::pq::BoundPq::EphemeralUnauthenticated,
        })
    }
    fn with(decision: Decision) -> Self {
        Self {
            decision,
            asked: 0,
            last: None,
        }
    }
}

impl Admission for Fixed {
    fn admit(&mut self, peer: &PeerId, _context: &[u8]) -> Decision {
        self.asked += 1;
        self.last = Some(*peer);
        self.decision
    }
    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> crate::pq::BoundPq {
        match self.decision {
            Decision::Accept { pq, .. } => pq,
            Decision::Refuse { .. } => crate::pq::BoundPq::EphemeralUnauthenticated,
        }
    }
}

const CONTEXT: &[u8] = b"session";

/// The source every test packet arrives from, unless a test says otherwise.
const SOURCE: Source<'static> = Source::Direct(&[192, 0, 2, 1, 0xCA, 0x6C]);
const RESPONDER: usize = 0;
const INITIATOR: usize = 1;

fn t(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn responder() -> Responder<Mcu> {
    Responder::new(identity(RESPONDER), &[CONTEXT]).unwrap()
}

fn responder_address() -> Address {
    *identity(RESPONDER).address()
}

/// Starts a dial from `INITIATOR` to the responder; returns it and its first contact.
fn dial(entropy: &mut TestEntropy, psk: Option<Psk>) -> (Dial, Vec<u8>) {
    let mut out = [0u8; 256];
    let (dial, len) = Dial::start(
        &identity(INITIATOR),
        &responder_address(),
        CONTEXT,
        psk,
        t(0),
        entropy,
        &mut out,
    )
    .unwrap();
    assert_eq!(len, FIRST_CONTACT_LEN);
    (dial, out[..len].to_vec())
}

fn answer(
    responder: &mut Responder<Mcu>,
    packet: &[u8],
    now: Instant,
    admission: &mut Fixed,
    entropy: &mut TestEntropy,
) -> Option<Vec<u8>> {
    let mut out = [0u8; 256];
    match responder.handle(packet, SOURCE, now, admission, entropy, &mut out) {
        ResponderOutput::Send(len) => Some(out[..len].to_vec()),
        ResponderOutput::Silent => None,
    }
}

fn established(event: DialEvent) -> Established {
    match event {
        DialEvent::Established(established) => established,
        DialEvent::Ignored => panic!("ignored"),
        DialEvent::Failed(error) => panic!("failed: {error}"),
    }
}

fn seal(cipher: &mut CipherState, message: &[u8]) -> Vec<u8> {
    let mut buffer = message.to_vec();
    buffer.resize(message.len() + 16, 0);
    let len = cipher
        .encrypt_with_ad(&[], &mut buffer, message.len())
        .unwrap();
    buffer.truncate(len);
    buffer
}

fn open(cipher: &mut CipherState, message: &[u8]) -> Vec<u8> {
    let mut buffer = message.to_vec();
    let len = cipher.decrypt_with_ad(&[], &mut buffer).unwrap();
    buffer.truncate(len);
    buffer
}

/// Builds a first contact by hand: presenting `presented` as the static key,
/// with `ephemeral_secret`, to `address`, under `context`.
fn crafted_first_contact(
    initiator: &Identity,
    presented: &[u8; 32],
    address: &Address,
    context: &[u8],
    ephemeral_secret: [u8; 32],
) -> Vec<u8> {
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = Context::new(context)
        .unwrap()
        .prologue(messages::TYPE_INITIATION, &mut prologue)
        .to_vec();
    let mut noise_out = [0u8; INITIATION_NOISE_LEN];
    noise::write_initiation_presenting(
        initiator.secret(),
        presented,
        address.peer_id().as_bytes(),
        StaticSecret::from(ephemeral_secret),
        &prologue,
        &[0x11; crate::handshake::FRESHNESS_LEN],
        &mut noise_out,
    )
    .unwrap();
    let mut packet = vec![0u8; FIRST_CONTACT_LEN];
    messages::write_first_contact_into(
        &mut packet,
        7,
        &noise_out,
        false,
        &Mac1Key::for_address(address.as_bytes()),
        None,
    )
    .unwrap();
    packet
}

// --- messages ----------------------------------------------------------------

/// Scenario: a first contact of any other length or type is dropped.
#[test]
fn only_exact_messages_parse() {
    let mut entropy = TestEntropy(0);
    let (_, first) = dial(&mut entropy, None);
    assert_eq!(first.len(), FIRST_CONTACT_LEN);
    assert_eq!(&first[..2], &[0x02, 0x01]);
    assert!(messages::parse_first_contact(&first).is_ok());
    assert_eq!(
        messages::parse_first_contact(&first[..FIRST_CONTACT_LEN - 1]),
        Err(MessageError::WrongLength {
            expected: FIRST_CONTACT_LEN,
            actual: FIRST_CONTACT_LEN - 1
        })
    );
    let mut longer = first.clone();
    longer.push(0);
    assert!(messages::parse_first_contact(&longer).is_err());
    let mut wrong_type = first.clone();
    wrong_type[1] = 0x03;
    assert_eq!(
        messages::parse_first_contact(&wrong_type),
        Err(MessageError::WrongType)
    );

    let mut responder = responder();
    let mut admission = Fixed::accept();
    for packet in [
        &first[..FIRST_CONTACT_LEN - 1],
        &longer[..],
        &wrong_type[..],
    ] {
        assert_eq!(
            answer(&mut responder, packet, t(0), &mut admission, &mut entropy),
            None
        );
    }
    // A response sent to a responder is not a first contact either.
    let response = answer(&mut responder, &first, t(0), &mut admission, &mut entropy).unwrap();
    assert_eq!(response.len(), 69);
    assert_eq!(&response[..2], &[0x02, 0x02]);
    assert!(messages::parse_response(&response).is_ok());
    assert!(messages::parse_response(&response[..60]).is_err());
    assert_eq!(
        answer(
            &mut responder,
            &response,
            t(0),
            &mut admission,
            &mut entropy
        ),
        None
    );
    assert_eq!(admission.asked, 1);
}

#[test]
fn decisions_decode_strictly() {
    use messages::decode_decision;
    assert_eq!(decode_decision(&[0, 0, 0]), Ok(WireDecision::Accept));
    assert_eq!(
        decode_decision(&[1, 0x00, 0x01]),
        Ok(WireDecision::Refuse(
            RefusalCode::application(0x0100).unwrap()
        ))
    );
    assert_eq!(
        decode_decision(&[1, 0x01, 0x00]),
        Ok(WireDecision::Refuse(RefusalCode::CAPACITY_EXHAUSTED))
    );
    // Version 1's acceptance with the payload not taken is no decision.
    assert_eq!(
        decode_decision(&[0, 1, 0]),
        Err(DecisionError::AcceptWithCode)
    );
    assert_eq!(
        decode_decision(&[0, 2, 0]),
        Err(DecisionError::AcceptWithCode)
    );
    assert_eq!(
        decode_decision(&[1, 0, 0]),
        Err(DecisionError::RefuseWithoutCode)
    );
    assert_eq!(decode_decision(&[2, 0, 0]), Ok(WireDecision::AcceptAsNew));
    assert_eq!(
        decode_decision(&[2, 1, 0]),
        Err(DecisionError::AcceptWithCode)
    );
    // BUSY, with the wait before trying again, little-endian.
    assert_eq!(decode_decision(&[3, 0, 0]), Ok(WireDecision::Busy(0)));
    assert_eq!(
        decode_decision(&[3, 0x88, 0x13]),
        Ok(WireDecision::Busy(5000))
    );
    assert_eq!(
        messages::encode_decision(WireDecision::Busy(5000)),
        [3, 0x88, 0x13]
    );
    assert_eq!(
        decode_decision(&[4, 0, 0]),
        Err(DecisionError::UnknownStatus)
    );
    assert_eq!(
        messages::encode_decision(WireDecision::AcceptAsNew),
        [2, 0, 0]
    );
    assert_eq!(decode_decision(&[0, 0]), Err(DecisionError::WrongLength));
    assert_eq!(
        messages::encode_decision(WireDecision::Refuse(RefusalCode::BUSY)),
        [1, 2, 0]
    );
}

/// Scenario: a malformed decision is not acted on.
#[test]
fn a_malformed_decision_is_ignored() {
    let mut entropy = TestEntropy(100);
    let (mut dial, first) = dial(&mut entropy, None);

    // Answer as the responder would, but with a malformed decision.
    let responder_identity = identity(RESPONDER);
    let parsed = messages::parse_first_contact(&first).unwrap();
    let (re, es) = noise::initiation_es(responder_identity.secret(), parsed.noise).unwrap();
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = Context::new(CONTEXT)
        .unwrap()
        .prologue(messages::TYPE_INITIATION, &mut prologue)
        .to_vec();
    let mut buffer = *parsed.noise;
    let (read, _) = noise::read_initiation(
        responder_identity.secret(),
        &prologue,
        &re,
        &es,
        &mut buffer,
    )
    .unwrap();
    let mut noise_out = [0u8; RESPONSE_NOISE_LEN];
    noise::write_response(
        read,
        &StaticSecret::from([42; 32]),
        &NO_PSK,
        &[0x00, 0x01, 0x00],
        &mut noise_out,
    )
    .unwrap();
    let response = messages::write_response(9, parsed.initiator_index, &noise_out);

    assert!(matches!(
        dial.handle(&identity(INITIATOR), &response, t(10)),
        DialEvent::Ignored
    ));
    // The attempt continues: the genuine answer still completes it.
    let mut responder = responder();
    let genuine = answer(
        &mut responder,
        &first,
        t(20),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    established(dial.handle(&identity(INITIATOR), &genuine, t(30)));
}

// --- the responder ------------------------------------------------------------

/// Scenarios: an admitted initiator is accepted; acceptance establishes the
/// session keys on both sides; the bindings agree.
#[test]
fn a_handshake_completes_with_matching_keys() {
    let mut entropy = TestEntropy(200);
    let (mut dial, first) = dial(&mut entropy, None);
    let mut responder = responder();
    let mut admission = Fixed::accept();

    let response = answer(&mut responder, &first, t(5), &mut admission, &mut entropy).unwrap();
    assert_eq!(admission.asked, 1);
    assert_eq!(admission.last, Some(identity(INITIATOR).peer_id()));

    let mut established = established(dial.handle(&identity(INITIATOR), &response, t(10)));
    assert_eq!(established.peer(), &identity(RESPONDER).peer_id());

    let index = established.remote_index();
    assert_eq!(responder.pending_count(), 1);
    let pending = responder.pending_mut(index).unwrap();
    assert_eq!(pending.peer(), &identity(INITIATOR).peer_id());
    assert_eq!(pending.initiator_index(), established.local_index());
    assert_eq!(pending.expires_at(), t(5 + 5000));
    assert_eq!(pending.handshake_hash(), established.handshake_hash());

    let ours = established.completed_mut();
    let theirs = pending.completed_mut();
    let sealed = seal(&mut ours.transport.send, b"from the initiator");
    assert_eq!(
        open(&mut theirs.transport.recv, &sealed),
        b"from the initiator"
    );
    let sealed = seal(&mut theirs.transport.send, b"from the responder");
    assert_eq!(
        open(&mut ours.transport.recv, &sealed),
        b"from the responder"
    );
}

/// Scenario: a wrong mac1 costs no Diffie-Hellman — including one computed for
/// the negation of the responder's address, which is how a dial to that
/// address arrives.
#[test]
fn a_dial_to_the_negated_address_meets_silence() {
    let mut entropy = TestEntropy(300);
    let negated =
        Address::parse(bytes32(&vectors()["keys"][RESPONDER]["negated_address"])).unwrap();
    assert_eq!(negated.peer_id(), responder_address().peer_id());
    let mut out = [0u8; 256];
    let (_, len) = Dial::start(
        &identity(INITIATOR),
        &negated,
        CONTEXT,
        None,
        t(0),
        &mut entropy,
        &mut out,
    )
    .unwrap();

    let mut responder = responder();
    let mut admission = Fixed::accept();
    assert_eq!(
        answer(
            &mut responder,
            &out[..len],
            t(0),
            &mut admission,
            &mut entropy
        ),
        None
    );
    assert_eq!(admission.asked, 0);
    assert_eq!(responder.pending_count(), 0);

    // Any other wrong mac1 too.
    let (_, mut first) = dial(&mut entropy, None);
    first[110] ^= 1;
    assert_eq!(
        answer(&mut responder, &first, t(0), &mut admission, &mut entropy),
        None
    );
    assert_eq!(admission.asked, 0);
}

/// Scenario: different contexts never complete a handshake.
#[test]
fn an_unserved_context_meets_silence() {
    let mut entropy = TestEntropy(400);
    let mut out = [0u8; 256];
    let (_, len) = Dial::start(
        &identity(INITIATOR),
        &responder_address(),
        b"pairing",
        None,
        t(0),
        &mut entropy,
        &mut out,
    )
    .unwrap();
    let mut responder = responder();
    let mut admission = Fixed::accept();
    assert_eq!(
        answer(
            &mut responder,
            &out[..len],
            t(0),
            &mut admission,
            &mut entropy
        ),
        None
    );
    assert_eq!(admission.asked, 0);

    // A responder serving both contexts answers it.
    let mut both: Responder<Mcu> =
        Responder::new(identity(RESPONDER), &[CONTEXT, b"pairing"]).unwrap();
    assert!(answer(&mut both, &out[..len], t(0), &mut admission, &mut entropy).is_some());
}

/// Scenario: a context longer than 32 bytes is refused.
#[test]
fn contexts_are_bounded() {
    let mut entropy = TestEntropy(500);
    let mut out = [0u8; 256];
    assert!(matches!(
        Dial::start(
            &identity(INITIATOR),
            &responder_address(),
            &[0; 33],
            None,
            t(0),
            &mut entropy,
            &mut out
        ),
        Err(DialError::ContextTooLong(ContextTooLong { len: 33 }))
    ));
    assert_eq!(out, [0u8; 256]);
    assert!(matches!(
        Responder::<Mcu>::new(identity(RESPONDER), &[&[0; 33]]),
        Err(ResponderError::ContextTooLong(_))
    ));
    assert_eq!(
        Responder::<Mcu>::new(identity(RESPONDER), &[])
            .unwrap()
            .contexts_served(),
        0
    );
    assert!(matches!(
        Responder::<Mcu>::new(identity(RESPONDER), &[b"a", b"b", b"c", b"d", b"e"]),
        Err(ResponderError::TooManyContexts { capacity: 4 })
    ));
    assert!(matches!(
        Responder::<Mcu>::new(identity(RESPONDER), &[b"a", b"a"]),
        Err(ResponderError::AlreadyServed)
    ));
    assert!(Responder::<Mcu>::new(identity(RESPONDER), &[&[0; 32]]).is_ok());
}

/// Scenario: equivalent encodings of a valid key are refused, without asking
/// admission, while the canonical key of the same initiator is accepted.
#[test]
fn equivalent_static_keys_are_refused_without_admission() {
    let vectors = vectors();
    let owner = identity(0);
    let responder_identity = identity(2);
    let address = *responder_identity.address();
    let mut responder: Responder<Mcu> = Responder::new(responder_identity, &[CONTEXT]).unwrap();
    let mut admission = Fixed::accept();
    let mut entropy = TestEntropy(600);

    let equivalents: Vec<[u8; 32]> = vectors["invalid_statics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["equivalent"] == true && s["of_key"] == vectors["keys"][0]["name"])
        .map(|s| bytes32(&s["static"]))
        .collect();
    assert!(equivalents.len() >= 8);
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = Context::new(CONTEXT)
        .unwrap()
        .prologue(messages::TYPE_INITIATION, &mut prologue)
        .to_vec();
    let responder_secret = identity(2);
    for (i, presented) in equivalents.iter().enumerate() {
        let packet = crafted_first_contact(&owner, presented, &address, CONTEXT, [i as u8 + 1; 32]);
        // It really is an equivalent key: the first contact decrypts, and only
        // the canonical-key check stands between it and admission.
        let parsed = messages::parse_first_contact(&packet).unwrap();
        let (re, es) = noise::initiation_es(responder_secret.secret(), parsed.noise).unwrap();
        let mut buffer = *parsed.noise;
        let (read, _) =
            noise::read_initiation(responder_secret.secret(), &prologue, &re, &es, &mut buffer)
                .expect("an equivalent key decrypts");
        assert_eq!(read.remote_static(), presented);
        assert!(PeerId::from_static(*presented).is_err());
        // A second apart, so that the responder never comes under load and its
        // silence is the canonical-key check's, not the load bucket's.
        let now = t(1000 * i as u64);
        assert_eq!(
            answer(&mut responder, &packet, now, &mut admission, &mut entropy),
            None,
            "equivalent {i}"
        );
    }
    assert_eq!(admission.asked, 0);

    let canonical = *owner.peer_id().as_bytes();
    let packet = crafted_first_contact(&owner, &canonical, &address, CONTEXT, [99; 32]);
    assert!(
        answer(
            &mut responder,
            &packet,
            t(60_000),
            &mut admission,
            &mut entropy
        )
        .is_some()
    );
    assert_eq!(admission.last, Some(owner.peer_id()));
}

/// Scenario: a small-order key is refused silently.
#[test]
fn a_small_order_ephemeral_meets_silence() {
    let mut entropy = TestEntropy(700);
    let (_, mut first) = dial(&mut entropy, None);
    // Replace `e` with the u-coordinate 0, a point of small order, and re-MAC.
    first[10..42].copy_from_slice(&[0; 32]);
    let mac1 = Mac1Key::for_address(responder_address().as_bytes())
        .compute(&first[..FIRST_CONTACT_LEN - 32]);
    first[FIRST_CONTACT_LEN - 32..FIRST_CONTACT_LEN - 16].copy_from_slice(&mac1);
    let mut admission = Fixed::accept();
    assert_eq!(
        answer(&mut responder(), &first, t(0), &mut admission, &mut entropy),
        None
    );
    assert_eq!(admission.asked, 0);
}

/// Scenario: a refused initiator learns why, from the responder only.
#[test]
fn a_refusal_names_its_code() {
    for code in [
        RefusalCode::application(0x0101).unwrap(),
        RefusalCode::application(0xFFFF).unwrap(),
    ] {
        let mut entropy = TestEntropy(800);
        let (mut dial, first) = dial(&mut entropy, None);
        let mut responder = responder();
        let mut admission = Fixed::with(Decision::Refuse { code, psk: None });
        let response = answer(&mut responder, &first, t(0), &mut admission, &mut entropy).unwrap();
        assert_eq!(response.len(), 69);
        assert_eq!(responder.pending_count(), 0);
        assert!(matches!(
            dial.handle(&identity(INITIATOR), &response, t(1)),
            DialEvent::Failed(DialError::Refused(c)) if c == code
        ));
        // The dial is over.
        assert!(matches!(
            dial.poll(&identity(INITIATOR), t(2000), &mut entropy, &mut [0; 256]),
            DialPoll::Failed(_)
        ));
    }
}

/// Refusals and acceptances under a PSK are read by an initiator holding it;
/// one without it sees nothing.
#[test]
fn a_psk_covers_acceptance_and_refusal() {
    let psk = [7; 32];
    let code = RefusalCode::application(0x0200).unwrap();
    for decision in [
        Decision::Accept {
            psk: Some(psk),
            pq: crate::pq::BoundPq::EphemeralUnauthenticated,
        },
        Decision::Refuse {
            code,
            psk: Some(psk),
        },
    ] {
        let mut entropy = TestEntropy(900);
        let (mut with, first) = dial(&mut entropy, Some(psk));
        let response = answer(
            &mut responder(),
            &first,
            t(0),
            &mut Fixed::with(decision),
            &mut entropy,
        )
        .unwrap();
        match (decision, with.handle(&identity(INITIATOR), &response, t(1))) {
            (Decision::Accept { .. }, DialEvent::Established(_)) => {}
            (Decision::Refuse { .. }, DialEvent::Failed(DialError::Refused(c))) => {
                assert_eq!(c, code);
            }
            _ => panic!("unexpected outcome"),
        }

        let mut entropy = TestEntropy(900);
        let (mut without, first) = dial(&mut entropy, None);
        let response = answer(
            &mut responder(),
            &first,
            t(0),
            &mut Fixed::with(decision),
            &mut entropy,
        )
        .unwrap();
        assert!(matches!(
            without.handle(&identity(INITIATOR), &response, t(1)),
            DialEvent::Ignored
        ));
    }
}

/// Scenario: a forged refusal is not believed.
#[test]
fn a_forged_response_is_ignored() {
    let mut entropy = TestEntropy(1000);
    let (mut dial, first) = dial(&mut entropy, None);
    let index = messages::parse_first_contact(&first)
        .unwrap()
        .initiator_index;
    let forged = messages::write_response(1, index, &[0x55; RESPONSE_NOISE_LEN]);
    assert!(matches!(
        dial.handle(&identity(INITIATOR), &forged, t(1)),
        DialEvent::Ignored
    ));
    let genuine = answer(
        &mut responder(),
        &first,
        t(2),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    established(dial.handle(&identity(INITIATOR), &genuine, t(3)));
}

/// Scenario: a response to no attempt is ignored.
#[test]
fn a_response_to_no_attempt_is_ignored() {
    let mut entropy = TestEntropy(1100);
    let (mut a, first_a) = dial(&mut entropy, None);
    let (mut b, _) = dial(&mut entropy, None);
    let response_a = answer(
        &mut responder(),
        &first_a,
        t(0),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        b.handle(&identity(INITIATOR), &response_a, t(1)),
        DialEvent::Ignored
    ));
    established(a.handle(&identity(INITIATOR), &response_a, t(1)));
}

/// Scenario: a replayed first contact never becomes a connection.
#[test]
fn a_replay_only_ever_pends_and_expires() {
    let mut entropy = TestEntropy(1200);
    let (_, first) = dial(&mut entropy, None);
    let mut responder = responder();
    let mut admission = Fixed::accept();
    answer(&mut responder, &first, t(0), &mut admission, &mut entropy).unwrap();
    assert_eq!(responder.diffie_hellmans, 1);

    // The same bytes within 5 seconds: dropped before any Diffie-Hellman
    // (PROTOCOL.md §4, recent ephemerals).
    assert_eq!(
        answer(
            &mut responder,
            &first,
            t(1000),
            &mut admission,
            &mut entropy
        ),
        None
    );
    assert_eq!(responder.diffie_hellmans, 1);
    assert_eq!(admission.asked, 1);

    // The same bytes later: processed again, and still only pending.
    answer(
        &mut responder,
        &first,
        t(6000),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(responder.pending_count(), 1);
    assert_eq!(responder.next_deadline(), Some(t(11_000)));
    responder.expire(t(11_000));
    assert_eq!(responder.pending_count(), 0);
    assert_eq!(responder.next_deadline(), None);
}

/// Scenario: pending handshakes per peer are bounded.
#[test]
fn at_most_two_pend_per_peer() {
    let mut entropy = TestEntropy(1300);
    let mut responder = responder();
    let mut admission = Fixed::accept();
    let mut indices = Vec::new();
    for i in 0..3 {
        let (_, first) = dial(&mut entropy, None);
        let response = answer(&mut responder, &first, t(i), &mut admission, &mut entropy).unwrap();
        indices.push(messages::parse_response(&response).unwrap().responder_index);
    }
    assert_eq!(responder.pending_for(&identity(INITIATOR).peer_id()), 2);
    assert!(responder.pending(indices[0]).is_none());
    assert!(responder.pending(indices[1]).is_some());
    assert!(responder.pending(indices[2]).is_some());
}

/// Scenario: a full responder refuses with capacity exhausted.
#[test]
fn a_full_responder_refuses_with_capacity_exhausted() {
    let mut entropy = TestEntropy(1400);
    let mut responder = responder();
    let mut admission = Fixed::accept();
    // Four initiators fill the microcontroller configuration's four slots.
    for key in 1..=4 {
        let initiator = identity(key);
        let mut out = [0u8; 256];
        let (_, len) = Dial::start(
            &initiator,
            &responder_address(),
            CONTEXT,
            None,
            t(0),
            &mut entropy,
            &mut out,
        )
        .unwrap();
        answer(
            &mut responder,
            &out[..len],
            t(0),
            &mut admission,
            &mut entropy,
        )
        .unwrap();
    }
    assert_eq!(responder.pending_count(), 4);

    // A fifth initiator with none pending is refused, and leaves no state. The
    // vectors hold five keys; the fifth initiator is the responder's own key,
    // which is a different PeerId from the four pending.
    let fifth = identity(RESPONDER);
    let mut out = [0u8; 256];
    let (mut dial, len) = Dial::start(
        &fifth,
        &responder_address(),
        CONTEXT,
        None,
        t(0),
        &mut entropy,
        &mut out,
    )
    .unwrap();
    let response = answer(
        &mut responder,
        &out[..len],
        t(1),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(responder.pending_count(), 4);
    assert!(matches!(
        dial.handle(&fifth, &response, t(2)),
        DialEvent::Failed(DialError::Refused(RefusalCode::CAPACITY_EXHAUSTED))
    ));
}

/// An unknown version from a sender that knows the address is answered, and the
/// initiator that receives the answer reports the versions the peer speaks.
#[test]
fn an_unknown_version_is_answered_and_reported() {
    let mut entropy = TestEntropy(1500);
    let (mut dial, first) = dial(&mut entropy, None);
    let mut responder = responder();
    let mut admission = Fixed::accept();

    // A version 1 first contact: answered with the version spoken.
    let mut v1 = first.clone();
    v1[0] = 0x01;
    let mac1 =
        Mac1Key::for_address(responder_address().as_bytes()).compute(&v1[..FIRST_CONTACT_LEN - 32]);
    v1[FIRST_CONTACT_LEN - 32..FIRST_CONTACT_LEN - 16].copy_from_slice(&mac1);
    let answer_bytes = answer(&mut responder, &v1, t(0), &mut admission, &mut entropy).unwrap();
    let decoded = VersionNotSupported::decode(&answer_bytes).unwrap();
    assert_eq!(decoded.versions(), &[Version::V2]);
    assert_eq!(admission.asked, 0);

    // Our own dial's first contact echoed back as "version not supported":
    // recorded, and reported when the dial gives up.
    let echo = crate::wire::carried_mac1(&first).unwrap();
    let message = version_answer(&[Version::new(9).unwrap()], echo);
    assert!(matches!(
        dial.handle(&identity(INITIATOR), &message, t(1)),
        DialEvent::Ignored
    ));
    match give_up(&mut dial, &mut entropy) {
        DialError::UnsupportedVersion(error) => {
            assert_eq!(error.peer_versions(), &[Version::new(9).unwrap()]);
        }
        other => panic!("expected an unsupported-version error, not {other}"),
    }
}

/// A "version not supported" listing `versions`, echoing `echo`.
fn version_answer(versions: &[Version], echo: crate::wire::Mac) -> Vec<u8> {
    let mut out = [0u8; 64];
    let len = VersionNotSupported::new(versions, echo)
        .unwrap()
        .encode(&mut out)
        .unwrap();
    out[..len].to_vec()
}

/// Polls `dial` without an answer until it gives up; returns why, and checks
/// every first contact it sent meanwhile is of version 2.
fn give_up(dial: &mut Dial, entropy: &mut TestEntropy) -> DialError {
    let mut out = [0u8; 256];
    for now in (0..20_000).step_by(100) {
        match dial.poll(&identity(INITIATOR), t(now), entropy, &mut out) {
            DialPoll::Send(_) => assert_eq!(out[0], 0x02, "version 2, never another"),
            DialPoll::Wait(_) => {}
            DialPoll::Failed(error) => {
                assert_eq!(u128::from(now), GIVE_UP_AFTER.as_millis(), "at its time");
                return error;
            }
        }
    }
    panic!("the dial never gave up")
}

/// Scenario: a matching message ends the attempt with a named error. The
/// dial goes on after it, and gives up at its time naming the versions the
/// peer listed.
#[test]
fn a_matching_version_answer_is_reported_at_give_up() {
    let mut entropy = TestEntropy(1510);
    let (mut dial, first) = dial(&mut entropy, None);
    let echo = crate::wire::carried_mac1(&first).unwrap();
    let message = version_answer(&[Version::new(3).unwrap()], echo);
    assert!(matches!(
        dial.handle(&identity(INITIATOR), &message, t(1)),
        DialEvent::Ignored
    ));
    match give_up(&mut dial, &mut entropy) {
        DialError::UnsupportedVersion(error) => {
            assert_eq!(error.peer_versions(), &[Version::new(3).unwrap()]);
        }
        other => panic!("expected an unsupported-version error, not {other}"),
    }
}

/// Scenario: a forged message does not stop a working dial. A party on the
/// path echoes the first contact's mac1 in a "version not supported"; the
/// responder's genuine response, arriving after it, completes the dial.
#[test]
fn a_forged_version_answer_does_not_stop_a_working_dial() {
    let mut entropy = TestEntropy(1520);
    let (mut dial, first) = dial(&mut entropy, None);
    let echo = crate::wire::carried_mac1(&first).unwrap();
    let forged = version_answer(&[Version::new(3).unwrap()], echo);
    assert!(matches!(
        dial.handle(&identity(INITIATOR), &forged, t(1)),
        DialEvent::Ignored
    ));
    let response = answer(
        &mut responder(),
        &first,
        t(2),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        dial.handle(&identity(INITIATOR), &response, t(3)),
        DialEvent::Established(_)
    ));
}

/// Scenario: a message that matches no attempt is ignored. A dial that
/// receives one gives up, when nothing answers, with no response, not with
/// the versions it listed.
#[test]
fn a_version_answer_that_matches_no_attempt_is_ignored() {
    let mut entropy = TestEntropy(1530);
    let (mut dial, _) = dial(&mut entropy, None);
    let message = version_answer(&[Version::new(3).unwrap()], [0x55; 16]);
    assert!(matches!(
        dial.handle(&identity(INITIATOR), &message, t(1)),
        DialEvent::Ignored
    ));
    assert!(matches!(
        give_up(&mut dial, &mut entropy),
        DialError::NoResponse
    ));
}

// --- the initiator ------------------------------------------------------------

/// Scenario: retries follow the schedule; a dial gives up after 15 seconds,
/// and a response arriving later is ignored.
#[test]
fn retries_follow_the_schedule_then_give_up() {
    let mut entropy = TestEntropy(1600);
    let (mut dial, first) = dial(&mut entropy, None);
    let initiator = identity(INITIATOR);
    let mut sent = vec![(0u64, first)];
    let mut failed_at = None;
    let mut out = [0u8; 256];
    for now in (0..20_000).step_by(100) {
        match dial.poll(&initiator, t(now), &mut entropy, &mut out) {
            DialPoll::Send(len) => sent.push((now, out[..len].to_vec())),
            DialPoll::Wait(deadline) => assert!(deadline > t(now)),
            DialPoll::Failed(DialError::NoResponse) => {
                failed_at.get_or_insert(now);
            }
            DialPoll::Failed(error) => panic!("{error}"),
        }
    }
    let times: Vec<u64> = sent.iter().map(|(at, _)| *at).collect();
    assert_eq!(times, vec![0, 1000, 3000, 5000, 7000, 9000, 11_000, 13_000]);
    assert_eq!(failed_at, Some(15_000));

    // Each attempt has its own index and ephemeral key.
    for (i, (_, a)) in sent.iter().enumerate() {
        for (_, b) in &sent[i + 1..] {
            assert_ne!(a[2..10], b[2..10]);
            assert_ne!(a[10..42], b[10..42]);
        }
    }

    // A response to the first attempt, arriving after the give-up, is ignored.
    let late = answer(
        &mut responder(),
        &sent[0].1,
        t(16_000),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        dial.handle(&initiator, &late, t(16_000)),
        DialEvent::Ignored
    ));
}

/// An entropy source that returns the same byte for everything.
struct Repeating;

impl Entropy for Repeating {
    fn fill(&mut self, dest: &mut [u8]) {
        dest.fill(7);
    }
}

/// Scenario: a repeating generator never hangs a dial. Every index it
/// draws is the first attempt's: no further attempt is sent, every call
/// returns, and the dial gives up at 15 seconds with no response.
#[test]
fn a_repeating_generator_never_hangs_a_dial() {
    let initiator = identity(INITIATOR);
    let mut out = [0u8; 256];
    let (mut dial, _) = Dial::start(
        &initiator,
        &responder_address(),
        CONTEXT,
        None,
        t(0),
        &mut Repeating,
        &mut out,
    )
    .unwrap();
    let mut sent = 0;
    let mut failed_at = None;
    for now in (0..20_000).step_by(100) {
        match dial.poll(&initiator, t(now), &mut Repeating, &mut out) {
            DialPoll::Send(_) => sent += 1,
            DialPoll::Wait(_) => {}
            DialPoll::Failed(DialError::NoResponse) => {
                failed_at.get_or_insert(now);
            }
            DialPoll::Failed(error) => panic!("{error}"),
        }
    }
    assert_eq!(sent, 0, "no attempt after the first");
    assert_eq!(failed_at, Some(15_000));
}

/// Scenario: a late response to an earlier attempt completes the dial.
#[test]
fn a_late_response_to_an_earlier_attempt_completes() {
    let mut entropy = TestEntropy(1700);
    let (mut dial, first) = dial(&mut entropy, None);
    let initiator = identity(INITIATOR);
    let mut out = [0u8; 256];
    assert!(matches!(
        dial.poll(&initiator, t(1000), &mut entropy, &mut out),
        DialPoll::Send(FIRST_CONTACT_LEN)
    ));
    let first_index = messages::parse_first_contact(&first)
        .unwrap()
        .initiator_index;
    let response = answer(
        &mut responder(),
        &first,
        t(1100),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    let established = established(dial.handle(&initiator, &response, t(1200)));
    assert_eq!(established.local_index(), first_index);
    // Nothing more is sent.
    assert!(matches!(
        dial.poll(&initiator, t(3000), &mut entropy, &mut out),
        DialPoll::Failed(_)
    ));
}

/// Scenario: a response to an attempt no longer kept is ignored: after the
/// attempts at 0, 1, 3, 5 and 7 seconds, the one at 0 has given its place to
/// the one at 7; a response to it finds no attempt, and one to any of the four
/// newest completes the dial.
#[test]
fn a_response_to_an_attempt_no_longer_kept_is_ignored() {
    let mut entropy = TestEntropy(1750);
    let (mut dial, first) = dial(&mut entropy, None);
    let initiator = identity(INITIATOR);
    let mut sent = vec![first];
    let mut out = [0u8; 256];
    for at in [1000, 3000, 5000, 7000] {
        let DialPoll::Send(len) = dial.poll(&initiator, t(at), &mut entropy, &mut out) else {
            panic!("an attempt at {at} ms");
        };
        sent.push(out[..len].to_vec());
    }
    let late = answer(
        &mut responder(),
        &sent[0],
        t(7100),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        dial.handle(&initiator, &late, t(7200)),
        DialEvent::Ignored
    ));
    assert!(dial.attempt_indices().count() == crate::handshake::ATTEMPTS_KEPT);
    let kept = answer(
        &mut responder(),
        &sent[1],
        t(7300),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    let index = messages::parse_first_contact(&sent[1])
        .unwrap()
        .initiator_index;
    let established = established(dial.handle(&initiator, &kept, t(7400)));
    assert_eq!(established.local_index(), index);
}

/// Scenario: two handshakes never share a binding.
#[test]
fn two_handshakes_never_share_a_binding() {
    let mut entropy = TestEntropy(1800);
    let mut bindings = Vec::new();
    for _ in 0..2 {
        let (mut dial, first) = dial(&mut entropy, None);
        let response = answer(
            &mut responder(),
            &first,
            t(0),
            &mut Fixed::accept(),
            &mut entropy,
        )
        .unwrap();
        bindings.push(
            *established(dial.handle(&identity(INITIATOR), &response, t(1))).handshake_hash(),
        );
    }
    assert_ne!(bindings[0], bindings[1]);
}

// --- committed transcripts ------------------------------------------------------

/// Entropy that hands out a fixed script of bytes, so a transcript's indices
/// and ephemeral keys are exactly the ones it records.
struct Scripted(Vec<u8>);

impl Entropy for Scripted {
    fn fill(&mut self, dest: &mut [u8]) {
        assert!(self.0.len() >= dest.len(), "script exhausted");
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
    }
}

struct Transcript {
    name: &'static str,
    initiator: usize,
    responder: usize,
    context: &'static [u8],
    psk: Option<Psk>,
    /// The random half of the initiator's index: the tag is its identity's.
    initiator_index: u32,
    initiator_ephemeral: [u8; 32],
    /// The random half of the responder's index.
    responder_index: u32,
    responder_ephemeral: [u8; 32],
    decision: Decision,
    /// For a renewal (type `0x06`), whether the responder holds live keys,
    /// renewed under the key chained to [`TRANSCRIPT_RESUMPTION`], or none,
    /// which it answers `02 00 00` under the application's key.
    renewal: Option<bool>,
}

/// The resumption secret of the session each renewal transcript renews.
const TRANSCRIPT_RESUMPTION: [u8; 32] = [0x7e; 32];

fn transcripts() -> Vec<Transcript> {
    vec![
        Transcript {
            name: "acceptance, no PSK",
            initiator: 1,
            responder: 0,
            context: b"session",
            psk: None,
            initiator_index: 0x0102_0304,
            initiator_ephemeral: [0x11; 32],
            responder_index: 0x0a0b_0c0d,
            responder_ephemeral: [0x22; 32],
            decision: Decision::Accept {
                psk: None,
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
            renewal: None,
        },
        Transcript {
            name: "acceptance under a PSK, empty context",
            initiator: 2,
            responder: 3,
            context: b"",
            psk: Some([0x5a; 32]),
            initiator_index: 0xffff_fffe,
            initiator_ephemeral: [0x33; 32],
            responder_index: 7,
            responder_ephemeral: [0x44; 32],
            decision: Decision::Accept {
                psk: Some([0x5a; 32]),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
            renewal: None,
        },
        Transcript {
            name: "refusal with a library code",
            initiator: 4,
            responder: 0,
            context: b"session",
            psk: None,
            initiator_index: 1,
            initiator_ephemeral: [0x55; 32],
            responder_index: 2,
            responder_ephemeral: [0x66; 32],
            decision: Decision::Refuse {
                code: RefusalCode::CAPACITY_EXHAUSTED,
                psk: None,
            },
            renewal: None,
        },
        Transcript {
            name: "refusal with an application code, 32-byte context",
            initiator: 1,
            responder: 2,
            context: b"0123456789abcdef0123456789abcdef",
            psk: None,
            initiator_index: 0xdead_beef,
            initiator_ephemeral: [0x77; 32],
            responder_index: 0xcafe_babe,
            responder_ephemeral: [0x88; 32],
            decision: Decision::Refuse {
                code: RefusalCode::application(0x1234).unwrap(),
                psk: None,
            },
            renewal: None,
        },
        Transcript {
            name: "a renewal of live keys",
            initiator: 1,
            responder: 0,
            context: b"session",
            psk: None,
            initiator_index: 0x2122_2324,
            initiator_ephemeral: [0x56; 32],
            responder_index: 0x3132_3334,
            responder_ephemeral: [0x78; 32],
            decision: Decision::Accept {
                psk: None,
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
            renewal: Some(true),
        },
        Transcript {
            name: "a renewal without keys, accepted as a new session",
            initiator: 2,
            responder: 3,
            context: b"session",
            psk: Some([0x3c; 32]),
            initiator_index: 0x4142_4344,
            initiator_ephemeral: [0x9a; 32],
            responder_index: 0x5152_5354,
            responder_ephemeral: [0xbc; 32],
            decision: Decision::Accept {
                psk: Some([0x3c; 32]),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
            renewal: Some(false),
        },
    ]
}

fn to_hex(bytes: &[u8]) -> std::string::String {
    bytes.iter().map(|b| std::format!("{b:02x}")).collect()
}

/// Runs one transcript through the real `Dial` and `Responder`, checks the Noise
/// part of each message against `snow`, and returns its JSON form.
fn run_transcript(transcript: &Transcript) -> Value {
    let initiator = identity(transcript.initiator);
    let responder_identity = identity(transcript.responder);
    let address = *responder_identity.address();

    // An ordered epoch, so that the freshness draws nothing: the Unix time
    // in milliseconds of 2025-11-24, as the tokio driver would give it.
    initiator.set_boot_epoch(TRANSCRIPT_EPOCH).unwrap();
    let mut script = transcript.initiator_index.to_le_bytes().to_vec();
    script.extend_from_slice(&transcript.initiator_ephemeral);
    let mut out = [0u8; FIRST_CONTACT_LEN];
    let resumption = crate::upgrade::Resumption::new(TRANSCRIPT_RESUMPTION);
    let chained = resumption.psk(&transcript.psk.unwrap_or(NO_PSK));
    let (mut dial, len) = if transcript.renewal.is_some() {
        Dial::renew(
            &initiator,
            &address,
            transcript.context,
            chained,
            transcript.psk,
            t(0),
            &mut Scripted(script),
            &mut out,
        )
    } else {
        Dial::start(
            &initiator,
            &address,
            transcript.context,
            transcript.psk,
            t(0),
            &mut Scripted(script),
            &mut out,
        )
    }
    .unwrap();
    let first = out[..len].to_vec();
    assert_eq!(first.len(), FIRST_CONTACT_LEN);

    let accept = matches!(transcript.decision, Decision::Accept { .. });
    // The responder draws an index, a second one when it accepts, then its ephemeral.
    let mut script = transcript.responder_index.to_le_bytes().to_vec();
    if accept {
        script.extend_from_slice(&transcript.responder_index.to_le_bytes());
    }
    script.extend_from_slice(&transcript.responder_ephemeral);
    let mut responder: Responder<Mcu> =
        Responder::new(responder_identity, &[transcript.context]).unwrap();
    let mut response_out = [0u8; RESPONSE_LEN];
    let live = transcript.renewal == Some(true);
    let len = match responder.handle_with(
        &first,
        SOURCE,
        t(1),
        &mut Fixed::with(transcript.decision),
        |_, _, _, _| {
            if live {
                Standing::LiveKeys(resumption.clone())
            } else {
                Standing::NoKeys
            }
        },
        &mut Scripted(script),
        &mut response_out,
    ) {
        ResponderOutput::Send(len) => len,
        ResponderOutput::Silent => panic!("{}: the responder stayed silent", transcript.name),
    };
    let response = response_out[..len].to_vec();

    let (binding, decision_bytes) = match dial.handle(&initiator, &response, t(2)) {
        DialEvent::Established(e) if transcript.renewal.is_some() && e.opens() => {
            (Some(*e.handshake_hash()), [2u8, 0, 0])
        }
        DialEvent::Established(e) => (Some(*e.handshake_hash()), [0u8, 0, 0]),
        DialEvent::Failed(DialError::Refused(code)) => {
            let [lo, hi] = code.get().to_le_bytes();
            (None, [1, lo, hi])
        }
        _ => panic!("{}: unexpected outcome", transcript.name),
    };

    // The same handshake through `snow`, with the same keys and ephemerals.
    let params: snow::params::NoiseParams =
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let kind = if transcript.renewal.is_some() {
        messages::TYPE_RENEWAL
    } else {
        messages::TYPE_INITIATION
    };
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = Context::new(transcript.context)
        .unwrap()
        .prologue(kind, &mut prologue)
        .to_vec();
    let psk = if live {
        chained
    } else {
        transcript.psk.unwrap_or(NO_PSK)
    };
    let keys = vectors();
    let initiator_scalar = bytes32(&keys["keys"][transcript.initiator]["x25519_scalar"]);
    let responder_scalar = bytes32(&keys["keys"][transcript.responder]["x25519_scalar"]);
    let mut snow_init = snow::Builder::new(params.clone())
        .local_private_key(&initiator_scalar)
        .unwrap()
        .remote_public_key(address.peer_id().as_bytes())
        .unwrap()
        .prologue(&prologue)
        .unwrap()
        .psk(2, &psk)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&transcript.initiator_ephemeral)
        .build_initiator()
        .unwrap();
    let mut snow_resp = snow::Builder::new(params)
        .local_private_key(&responder_scalar)
        .unwrap()
        .prologue(&prologue)
        .unwrap()
        .psk(2, &psk)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&transcript.responder_ephemeral)
        .build_responder()
        .unwrap();
    let mut buffer = [0u8; 2048];
    let mut read = [0u8; 2048];
    // The Noise payload: the freshness alone.
    let freshness = transcript_freshness();
    let plaintext = freshness.to_vec();
    let n = snow_init.write_message(&plaintext, &mut buffer).unwrap();
    assert_eq!(
        &buffer[..n],
        &first[10..first.len() - 32],
        "{}: snow disagrees on the first contact",
        transcript.name
    );
    let read_len = snow_resp.read_message(&buffer[..n], &mut read).unwrap();
    assert_eq!(
        read[..read_len],
        plaintext[..],
        "{}: snow reads another freshness",
        transcript.name
    );
    let n = snow_resp
        .write_message(&decision_bytes, &mut buffer)
        .unwrap();
    assert_eq!(
        &buffer[..n],
        &response[18..69],
        "{}: snow disagrees on the response",
        transcript.name
    );
    if let Some(binding) = binding {
        assert_eq!(snow_resp.get_handshake_hash(), binding);
    }

    let mut record = serde_json::json!({
        "name": transcript.name,
        "initiator_key": transcript.initiator,
        "responder_key": transcript.responder,
        "context": to_hex(transcript.context),
        "psk": transcript.psk.map(|p| to_hex(&p)),
        "initiator_index": u64::from_le_bytes(first[2..10].try_into().unwrap()),
        "initiator_ephemeral": to_hex(&transcript.initiator_ephemeral),
        "responder_index": u64::from_le_bytes(response[2..10].try_into().unwrap()),
        "responder_ephemeral": to_hex(&transcript.responder_ephemeral),
        "decision": to_hex(&decision_bytes),
        "freshness": to_hex(&freshness),
        "first_contact": to_hex(&first),
        "response": to_hex(&response),
        "noise_handshake_hash": binding.map(|b| to_hex(&b)),
    });
    if transcript.renewal.is_some() {
        record["renewal"] = Value::from(true);
        record["resumption"] = Value::from(to_hex(&TRANSCRIPT_RESUMPTION));
    }
    record
}

/// The boot epoch of every transcript's initiator.
const TRANSCRIPT_EPOCH: u64 = 1_763_942_400_000;

/// The freshness of a transcript's first contact: its ordered boot, and the
/// stamp of a first first contact at 0 ms.
fn transcript_freshness() -> [u8; crate::handshake::FRESHNESS_LEN] {
    let mut out = [0u8; crate::handshake::FRESHNESS_LEN];
    out[..8].copy_from_slice(&(TRANSCRIPT_EPOCH | crate::identity::ORDERED).to_le_bytes());
    out[8..].copy_from_slice(&1u64.to_le_bytes());
    out
}

/// Every committed transcript is rebuilt byte for byte, and `snow` agrees with
/// each message. The file is written by `generate_pq.py`, an implementation of
/// its own: the Rust handshake and the generator agree on every byte.
#[test]
fn the_committed_transcripts_rebuild_byte_for_byte() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/handshake-v2.json");
    let rebuilt = serde_json::json!({
        "description": "Version 2 handshake transcripts (PROTOCOL.md, section 3): the first \
            round trip, before the upgrade of pq-v2.json. Keys are indices into identity.json. \
            Written by generate_pq.py and rebuilt byte for byte by convesso-core's tests, which \
            check each message against snow; do not edit.",
        "transcripts": transcripts().iter().map(run_transcript).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string_pretty(&rebuilt).unwrap() + "\n";
    let committed = std::fs::read_to_string(&path).expect("vectors/handshake-v2.json is committed");
    assert_eq!(committed.replace("\r\n", "\n"), text);
}

/// The time of a complete handshake on the host, both sides: dial, response,
/// established. Ignored by default because only a release build measures
/// anything; run it with
/// `cargo test -p convesso-core --release --lib handshake_time -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, meaningful only in release"]
fn handshake_time() {
    let initiator = identity(INITIATOR);
    let address = responder_address();
    let mut entropy = TestEntropy(9000);
    let mut samples = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let mut responder = responder();
        let started = std::time::Instant::now();
        let mut out = [0u8; 256];
        let (mut dial, len) = Dial::start(
            &initiator,
            &address,
            CONTEXT,
            None,
            t(0),
            &mut entropy,
            &mut out,
        )
        .unwrap();
        let mut response = [0u8; 256];
        let ResponderOutput::Send(n) = responder.handle(
            &out[..len],
            SOURCE,
            t(0),
            &mut Fixed::accept(),
            &mut entropy,
            &mut response,
        ) else {
            panic!("silent");
        };
        established(dial.handle(&initiator, &response[..n], t(0)));
        samples.push(started.elapsed());
    }
    samples.sort_unstable();
    std::println!(
        "complete handshake, both sides, median of 1000: {:?} (min {:?}, max {:?})",
        samples[500],
        samples[0],
        samples[999]
    );
}

// --- under load: the responder --------------------------------------------------------

const OTHER_SOURCE: Source<'static> = Source::Direct(&[198, 51, 100, 7, 0xCA, 0x6C]);

fn answer_from<C: Config>(
    responder: &mut Responder<C>,
    packet: &[u8],
    source: Source<'_>,
    now: Instant,
    admission: &mut Fixed,
    entropy: &mut TestEntropy,
) -> Option<Vec<u8>> {
    let mut out = [0u8; MAX_RESPONDER_OUTPUT];
    match responder.handle(packet, source, now, admission, entropy, &mut out) {
        ResponderOutput::Send(len) => Some(out[..len].to_vec()),
        ResponderOutput::Silent => None,
    }
}

/// Fills the responder's load bucket (burst 5 for `Mcu`) at `now`.
fn exhaust<C: Config>(responder: &mut Responder<C>, now: Instant, entropy: &mut TestEntropy) {
    for _ in 0..C::LOAD_BURST {
        let (_, first) = dial(entropy, None);
        let reply = answer_from(
            responder,
            &first,
            SOURCE,
            now,
            &mut Fixed::accept(),
            entropy,
        )
        .unwrap();
        assert_eq!(reply.len(), RESPONSE_LEN);
    }
}

/// The cookie a responder would give `source`, obtained the honest way: a
/// first contact without mac2 under load, and its cookie reply opened.
fn cookie_for<C: Config>(
    responder: &mut Responder<C>,
    source: Source<'_>,
    now: Instant,
    entropy: &mut TestEntropy,
) -> crate::dos::Cookie {
    let (_, first) = dial(entropy, None);
    let reply = answer_from(
        responder,
        &first,
        source,
        now,
        &mut Fixed::accept(),
        entropy,
    )
    .unwrap();
    assert_eq!(reply.len(), crate::dos::COOKIE_REPLY_LEN);
    let parsed = crate::dos::parse_cookie_reply(&reply).unwrap();
    let mac1 = crate::wire::carried_mac1(&first).unwrap();
    crate::dos::open_cookie_reply(&parsed, responder_address().as_bytes(), &mac1).unwrap()
}

/// A fresh first contact with its mac2 computed under `cookie`.
fn with_mac2(entropy: &mut TestEntropy, cookie: &crate::dos::Cookie) -> Vec<u8> {
    let (_, mut first) = dial(entropy, None);
    let mac2 = crate::dos::mac2(cookie, &first[..FIRST_CONTACT_LEN - 16]);
    first[FIRST_CONTACT_LEN - 16..].copy_from_slice(&mac2);
    first
}

/// Scenario: within the rate, mac2 is not needed.
#[test]
fn within_the_rate_mac2_is_not_needed() {
    let mut entropy = TestEntropy(2000);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    assert_eq!(responder.diffie_hellmans, 5);
}

/// Scenarios: beyond the rate, the responder is under load; a wrong mac2 under
/// load costs no Diffie-Hellman.
#[test]
fn beyond_the_rate_a_cookie_reply_and_no_diffie_hellman() {
    let mut entropy = TestEntropy(2100);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let mut admission = Fixed::accept();

    let (_, zeros) = dial(&mut entropy, None);
    let mut wrong = with_mac2(&mut entropy, &[0x42; 16]);
    wrong[FIRST_CONTACT_LEN - 1] ^= 1;
    for packet in [zeros, wrong] {
        let reply = answer(&mut responder, &packet, t(0), &mut admission, &mut entropy).unwrap();
        assert_eq!(reply.len(), 66);
        assert_eq!(&reply[..2], &[0x02, 0x03]);
        assert_eq!(
            &reply[2..10],
            &packet[2..10],
            "the reply names the initiator's index"
        );
    }
    assert_eq!(responder.diffie_hellmans, 5);
    assert_eq!(admission.asked, 0);
    assert!(responder.pending_count() <= 4);
}

/// Scenario: a valid mac2 is processed under load.
#[test]
fn a_valid_mac2_is_processed_under_load() {
    let mut entropy = TestEntropy(2200);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let cookie = cookie_for(&mut responder, SOURCE, t(0), &mut entropy);
    let packet = with_mac2(&mut entropy, &cookie);
    let reply = answer(
        &mut responder,
        &packet,
        t(0),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert_eq!(reply.len(), RESPONSE_LEN);
    assert_eq!(responder.diffie_hellmans, 6);
}

/// Scenario: a cookie for one source is worth nothing from another.
#[test]
fn a_cookie_from_another_source_is_refused() {
    let mut entropy = TestEntropy(2300);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let cookie = cookie_for(&mut responder, SOURCE, t(0), &mut entropy);
    let packet = with_mac2(&mut entropy, &cookie);
    let reply = answer_from(
        &mut responder,
        &packet,
        OTHER_SOURCE,
        t(0),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert_eq!(reply.len(), 66);
    assert_eq!(responder.diffie_hellmans, 5);
}

/// Scenarios: a burst beyond the rate is dropped; other sources are unaffected.
#[test]
fn under_load_each_source_has_its_rate() {
    let mut entropy = TestEntropy(2400);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let cookie = cookie_for(&mut responder, SOURCE, t(0), &mut entropy);
    let other_cookie = cookie_for(&mut responder, OTHER_SOURCE, t(0), &mut entropy);

    let mut outcomes = Vec::new();
    for _ in 0..3 {
        let packet = with_mac2(&mut entropy, &cookie);
        outcomes.push(
            answer(
                &mut responder,
                &packet,
                t(0),
                &mut Fixed::accept(),
                &mut entropy,
            )
            .is_some(),
        );
    }
    // The microcontroller profile: a burst of 2 from one source.
    assert_eq!(outcomes, [true, true, false]);
    assert_eq!(responder.diffie_hellmans, 5 + 2);

    let packet = with_mac2(&mut entropy, &other_cookie);
    assert!(
        answer_from(
            &mut responder,
            &packet,
            OTHER_SOURCE,
            t(0),
            &mut Fixed::accept(),
            &mut entropy
        )
        .is_some()
    );
    assert_eq!(responder.diffie_hellmans, 5 + 2 + 1);
}

/// Under load, a first contact with a valid `mac2` from `source`, answered or
/// not.
fn passes<C: Config>(
    responder: &mut Responder<C>,
    source: &[u8],
    cookies: &mut std::collections::BTreeMap<Vec<u8>, crate::dos::Cookie>,
    now: Instant,
    entropy: &mut TestEntropy,
) -> bool {
    let cookie = match cookies.get(source) {
        Some(cookie) => *cookie,
        None => {
            let cookie = cookie_for(responder, Source::Direct(source), now, entropy);
            cookies.insert(source.to_vec(), cookie);
            cookie
        }
    };
    let packet = with_mac2(entropy, &cookie);
    answer_from(
        responder,
        &packet,
        Source::Direct(source),
        now,
        &mut Fixed::accept(),
        entropy,
    )
    .is_some()
}

/// An IP source in the drivers' encoding.
fn ip_source(text: &str) -> Vec<u8> {
    let (bytes, len) = crate::dos::encode_ip(text.parse().unwrap());
    bytes[..len].to_vec()
}

/// Scenario: a server's source rate under load. On the server profile, 21
/// first contacts at once from one source with a valid `mac2`: 20 are
/// answered, the burst; then 50 a second.
#[cfg(feature = "alloc")]
#[test]
fn under_load_a_server_answers_a_sources_burst() {
    let mut entropy = TestEntropy(2410);
    let mut responder: Responder<Server> = Responder::new(identity(RESPONDER), &[CONTEXT]).unwrap();
    responder.overload(t(0));
    let mut cookies = std::collections::BTreeMap::new();
    let source = ip_source("192.0.2.1:51820");
    let answered = (0..21)
        .filter(|_| passes(&mut responder, &source, &mut cookies, t(0), &mut entropy))
        .count();
    assert_eq!(answered, 20);
    // 50 a second: one every 20 ms, the load bucket spent again first.
    responder.overload(t(20));
    assert!(passes(
        &mut responder,
        &source,
        &mut cookies,
        t(20),
        &mut entropy
    ));
    assert!(!passes(
        &mut responder,
        &source,
        &mut cookies,
        t(20),
        &mut entropy
    ));
}

/// Scenario: ports and the addresses of one /64 are one source. Under load,
/// 100 ports of one IPv4 address, and 100 addresses of one IPv6 /64, are each
/// answered for one source's burst, and another address still is.
#[test]
fn under_load_ports_and_a_v6_prefix_are_one_source() {
    let mut entropy = TestEntropy(2420);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let mut cookies = std::collections::BTreeMap::new();
    let mut count = |sources: &[Vec<u8>], entropy: &mut TestEntropy| {
        sources
            .iter()
            .filter(|source| passes(&mut responder, source, &mut cookies, t(0), entropy))
            .count()
    };
    let ports: Vec<_> = (0..100)
        .map(|port| ip_source(&format!("192.0.2.1:{}", 1000 + port)))
        .collect();
    assert_eq!(count(&ports, &mut entropy), 2);
    let hosts: Vec<_> = (0..100)
        .map(|host| ip_source(&format!("[2001:db8:1:2::{:x}]:1000", host + 1)))
        .collect();
    assert_eq!(count(&hosts, &mut entropy), 2);
    // Another address: its own burst, within what is left of the cap of 5.
    assert_eq!(count(&[ip_source("198.51.100.7:1000")], &mut entropy), 1);
}

/// Scenario: rotating sources are held to the cap. Under load, on the
/// microcontroller profile, 50 sources at once, then 50 others a second
/// later: 5 are answered each time, the cap, never their bursts together.
#[test]
fn under_load_rotating_sources_are_held_to_the_cap() {
    let mut entropy = TestEntropy(2430);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let mut cookies = std::collections::BTreeMap::new();
    for second in 0..2u64 {
        if second == 1 {
            // A second later the load bucket has refilled: spent again.
            exhaust(&mut responder, t(1000), &mut entropy);
        }
        let answered = (0..50u32)
            .filter(|n| {
                let source = ip_source(&format!("10.{second}.0.{}:1000", n + 1));
                passes(
                    &mut responder,
                    &source,
                    &mut cookies,
                    t(1000 * second),
                    &mut entropy,
                )
            })
            .count();
        assert_eq!(answered, 5, "second {second}");
    }
    assert_eq!(responder.diffie_hellmans, 5 + 5 + 5 + 5);
}

/// Scenario: a server's cap under load. 1,000 sources sending 10 first
/// contacts each at once, all with a valid `mac2`: within their bursts, no
/// more than 4,000 are answered, the cap.
#[cfg(feature = "alloc")]
#[test]
#[ignore = "4,000 Diffie-Hellmans: run with --ignored"]
fn under_load_a_server_answers_no_more_than_its_cap() {
    let mut entropy = TestEntropy(2440);
    let mut responder: Responder<Server> = Responder::new(identity(RESPONDER), &[CONTEXT]).unwrap();
    responder.overload(t(0));
    let mut cookies = std::collections::BTreeMap::new();
    let sources: Vec<_> = (0..1000u32)
        .map(|n| ip_source(&format!("10.0.{}.{}:1000", n / 250, n % 250 + 1)))
        .collect();
    let mut answered = 0;
    for _ in 0..10 {
        for source in &sources {
            if passes(&mut responder, source, &mut cookies, t(0), &mut entropy) {
                answered += 1;
            }
        }
    }
    assert_eq!(answered, 4000);
}

/// A direct source longer than 32 bytes is a driver bug: the packet is dropped.
#[test]
fn an_oversized_source_is_dropped() {
    let mut entropy = TestEntropy(2500);
    let (_, first) = dial(&mut entropy, None);
    let mut admission = Fixed::accept();
    assert_eq!(
        answer_from(
            &mut responder(),
            &first,
            Source::Direct(&[0; 33]),
            t(0),
            &mut admission,
            &mut entropy
        ),
        None
    );
    assert_eq!(admission.asked, 0);
}

// --- under load: the initiator ----------------------------------------------------------

/// Scenario: the next attempt carries mac2, and nothing was sent in between.
#[test]
fn the_next_attempt_carries_mac2() {
    let mut entropy = TestEntropy(2600);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let initiator = identity(INITIATOR);

    let (mut dial, first) = dial(&mut entropy, None);
    assert_eq!(
        &first[FIRST_CONTACT_LEN - 16..],
        &[0; 16],
        "no cookie yet: mac2 is zeros"
    );
    let reply = answer(
        &mut responder,
        &first,
        t(0),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        dial.handle(&initiator, &reply, t(10)),
        DialEvent::Ignored
    ));
    let cookie = *dial.cookie_at(t(10)).expect("the cookie was kept");

    let mut out = [0u8; 256];
    for now in (20..1000).step_by(10) {
        assert!(
            matches!(
                dial.poll(&initiator, t(now), &mut entropy, &mut out),
                DialPoll::Wait(_)
            ),
            "nothing is sent before the schedule"
        );
    }
    let DialPoll::Send(len) = dial.poll(&initiator, t(1000), &mut entropy, &mut out) else {
        panic!("the retry is due at 1 s");
    };
    let retry = &out[..len];
    assert_eq!(
        &retry[FIRST_CONTACT_LEN - 16..],
        &crate::dos::mac2(&cookie, &retry[..FIRST_CONTACT_LEN - 16])
    );

    // Still under load at that instant, the retry goes through on its mac2.
    exhaust(&mut responder, t(1000), &mut entropy);
    let response = answer(
        &mut responder,
        retry,
        t(1000),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    established(dial.handle(&initiator, &response, t(1001)));
}

/// Scenario: a forged cookie reply is ignored.
#[test]
fn a_forged_cookie_reply_is_ignored() {
    let mut entropy = TestEntropy(2700);
    let initiator = identity(INITIATOR);
    let (mut dial, first) = dial(&mut entropy, None);
    let index = u64::from_le_bytes(first[2..10].try_into().unwrap());
    let mac1 = crate::wire::carried_mac1(&first).unwrap();

    let other_address = *identity(2).address().as_bytes();
    let forgeries = [
        // Another index.
        crate::dos::write_cookie_reply(
            responder_address().as_bytes(),
            index ^ 1,
            &[1; 24],
            &[2; 16],
            &mac1,
        )
        .unwrap(),
        // Encrypted for another address.
        crate::dos::write_cookie_reply(&other_address, index, &[1; 24], &[2; 16], &mac1).unwrap(),
        // Bound to another mac1.
        crate::dos::write_cookie_reply(
            responder_address().as_bytes(),
            index,
            &[1; 24],
            &[2; 16],
            &[0; 16],
        )
        .unwrap(),
    ];
    for forged in forgeries {
        assert!(matches!(
            dial.handle(&initiator, &forged, t(1)),
            DialEvent::Ignored
        ));
        assert!(dial.cookie_at(t(1)).is_none());
    }
    let mut out = [0u8; 256];
    let DialPoll::Send(len) = dial.poll(&initiator, t(1000), &mut entropy, &mut out) else {
        panic!("the retry is due at 1 s");
    };
    assert_eq!(&out[FIRST_CONTACT_LEN - 16..len], &[0; 16]);
}

/// Scenario: a cookie older than 120 seconds is no longer used.
#[test]
fn a_cookie_lives_120_seconds() {
    let mut entropy = TestEntropy(2800);
    let mut responder = responder();
    exhaust(&mut responder, t(0), &mut entropy);
    let initiator = identity(INITIATOR);
    let (mut dial, first) = dial(&mut entropy, None);
    let reply = answer(
        &mut responder,
        &first,
        t(0),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    dial.handle(&initiator, &reply, t(5));
    assert!(dial.cookie_at(t(5 + 119_999)).is_some());
    assert!(dial.cookie_at(t(5 + 120_000)).is_none());
}

// --- under load: end to end -------------------------------------------------------------

/// A responder flooded by first contacts from spoofed sources, and an honest
/// initiator dialling it at the same time.
#[test]
fn an_honest_dial_completes_through_a_spoofed_flood() {
    let mut entropy = TestEntropy(2900);
    let mut responder = responder();
    let attacker = identity(3);
    let honest = identity(INITIATOR);
    let mut cookie_replies = 0;
    let mut answered = 0;

    let mut flood = |responder: &mut Responder<Mcu>, now: u64, entropy: &mut TestEntropy| {
        // A spoofed source: a different address for every packet.
        let spoofed = [10, (now >> 8) as u8, now as u8, 1, 0, 1];
        let mut out = [0u8; 256];
        let (_, len) = Dial::start(
            &attacker,
            &responder_address(),
            CONTEXT,
            None,
            t(now),
            entropy,
            &mut out,
        )
        .unwrap();
        match answer_from(
            responder,
            &out[..len],
            Source::Direct(&spoofed),
            t(now),
            &mut Fixed::accept(),
            entropy,
        ) {
            Some(reply) if reply.len() == 66 => cookie_replies += 1,
            Some(_) => answered += 1,
            None => {}
        }
    };

    // The flood starts first and fills the bucket.
    for now in (0..50).step_by(5) {
        flood(&mut responder, now, &mut entropy);
    }
    let (mut dial, first) = dial(&mut entropy, None);
    let reply = answer(
        &mut responder,
        &first,
        t(50),
        &mut Fixed::accept(),
        &mut entropy,
    )
    .unwrap();
    assert_eq!(
        reply.len(),
        66,
        "the honest first contact meets a cookie reply"
    );
    dial.handle(&honest, &reply, t(51));

    let mut established_at = None;
    let mut out = [0u8; 256];
    for now in (55..=1500).step_by(5) {
        flood(&mut responder, now, &mut entropy);
        if established_at.is_none()
            && let DialPoll::Send(len) = dial.poll(&honest, t(now), &mut entropy, &mut out)
        {
            let response = answer(
                &mut responder,
                &out[..len],
                t(now),
                &mut Fixed::accept(),
                &mut entropy,
            )
            .expect("the retry with mac2 is answered");
            established(dial.handle(&honest, &response, t(now)));
            established_at = Some(now);
        }
    }
    // The dial started at 0 (its first contact reached the responder at 50 ms,
    // behind the flood); its retry falls due at 1 s and carries mac2.
    assert_eq!(
        established_at,
        Some(1000),
        "the honest dial completes on its retry at 1 s"
    );

    // The bucket's allowance over 1.5 s: a burst of 5 plus 5 a second.
    let allowance = 5 + 1500 * 5 / 1000;
    let honest_diffie_hellmans = 1;
    assert!(
        responder.diffie_hellmans <= allowance + honest_diffie_hellmans,
        "{} Diffie-Hellmans",
        responder.diffie_hellmans
    );
    assert_eq!(answered, responder.diffie_hellmans - honest_diffie_hellmans);
    assert!(
        cookie_replies > 250,
        "every other spoofed first contact got a cookie reply"
    );
}

/// The time a responder under load spends on a first contact without a valid
/// mac2 (a cookie reply, no Diffie-Hellman) and on one with a valid mac2 (the
/// full handshake). Ignored by default; run it with
/// `cargo test -p convesso-core --release --lib under_load_time -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, meaningful only in release"]
fn under_load_time() {
    let mut entropy = TestEntropy(9500);
    let mut cookie_path = Vec::with_capacity(1000);
    let mut full_path = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let mut responder = responder();
        exhaust(&mut responder, t(0), &mut entropy);
        let (_, without) = dial(&mut entropy, None);
        let started = std::time::Instant::now();
        let reply = answer(
            &mut responder,
            &without,
            t(0),
            &mut Fixed::accept(),
            &mut entropy,
        );
        cookie_path.push(started.elapsed());
        let reply = reply.unwrap();
        assert_eq!(reply.len(), 66);

        let parsed = crate::dos::parse_cookie_reply(&reply).unwrap();
        let mac1 = crate::wire::carried_mac1(&without).unwrap();
        let cookie =
            crate::dos::open_cookie_reply(&parsed, responder_address().as_bytes(), &mac1).unwrap();
        let with = with_mac2(&mut entropy, &cookie);
        let started = std::time::Instant::now();
        let reply = answer(
            &mut responder,
            &with,
            t(0),
            &mut Fixed::accept(),
            &mut entropy,
        );
        full_path.push(started.elapsed());
        assert_eq!(reply.unwrap().len(), RESPONSE_LEN);
    }
    cookie_path.sort_unstable();
    full_path.sort_unstable();
    std::println!(
        "under load, median of 1000: without a valid mac2 (cookie reply) {:?}; with a valid mac2 (full handshake) {:?}",
        cookie_path[500],
        full_path[500]
    );
}

// --- no payload in version 2 -------------------------------------------------------------

const RELAY_CONTEXT: &[u8] = b"convesso-relay";

/// A responder serving `CONTEXT` and `RELAY_CONTEXT`.
fn two_context_responder() -> Responder<Mcu> {
    Responder::new(identity(RESPONDER), &[CONTEXT, RELAY_CONTEXT]).unwrap()
}

/// A first contact of type `kind` to the responder in `context`, whose Noise
/// payload is the freshness and then `extra` bytes, under a valid `mac1`: what
/// version 1 sent as type `0x05`, written as version 2.
fn first_contact_with_payload(kind: u8, context: &[u8], extra: usize) -> Vec<u8> {
    let initiator = identity(INITIATOR);
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = Context::new(context)
        .unwrap()
        .prologue(kind, &mut prologue)
        .to_vec();
    let payload = vec![0x5a; extra];
    let mut noise_out = vec![0u8; INITIATION_NOISE_LEN + extra];
    let (_, len) = noise::write_initiation_with_head(
        initiator.secret(),
        responder_address().peer_id().as_bytes(),
        StaticSecret::from([0x42; 32]),
        &prologue,
        &[0x11; crate::handshake::FRESHNESS_LEN],
        &payload,
        &mut noise_out,
    )
    .unwrap();
    let mut packet = vec![0x02, kind];
    packet.extend_from_slice(&7u64.to_le_bytes());
    packet.extend_from_slice(&noise_out[..len]);
    let mac1 = Mac1Key::for_address(responder_address().as_bytes()).compute(&packet);
    packet.extend_from_slice(&mac1);
    packet.extend_from_slice(&[0; 16]);
    packet
}

/// Scenarios: the former payload type is dropped; a first contact of type
/// `0x01`, or a renewal, with a payload is dropped. Each meets silence before
/// any Diffie-Hellman, and admission is not asked.
#[test]
fn a_first_contact_with_a_payload_meets_silence() {
    let mut entropy = TestEntropy(5800);
    let mut responder = two_context_responder();
    let mut admission = Fixed::accept();
    for (kind, extra) in [(0x05, 1), (0x05, 168), (0x01, 1), (0x01, 168), (0x06, 8)] {
        for context in [CONTEXT, RELAY_CONTEXT] {
            let packet = first_contact_with_payload(kind, context, extra);
            assert_eq!(packet.len(), FIRST_CONTACT_LEN + extra);
            assert!(
                answer(&mut responder, &packet, t(0), &mut admission, &mut entropy).is_none(),
                "type {kind:#04x} with {extra} bytes"
            );
        }
    }
    // Of the first contact's length, type `0x05` is no first contact either.
    let mut packet = first_contact_with_payload(0x01, CONTEXT, 0);
    packet[1] = 0x05;
    assert!(answer(&mut responder, &packet, t(0), &mut admission, &mut entropy).is_none());
    assert_eq!(responder.diffie_hellmans, 0);
    assert_eq!(admission.asked, 0);
    assert_eq!(responder.pending_count(), 0);
    assert!(!messages::is_first_contact_type(0x05));
}

// --- contexts bound to one peer --------------------------------------------------------

/// Scenario: the bound peer is admitted.
#[test]
fn the_bound_peer_is_admitted() {
    let mut entropy = TestEntropy(5900);
    let mut responder = two_context_responder();
    responder
        .set_access(
            &Context::new(RELAY_CONTEXT).unwrap(),
            Access::Bound {
                peer: identity(INITIATOR).peer_id(),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
        )
        .unwrap();
    let (mut dial, first) = dial_from(&identity(INITIATOR), RELAY_CONTEXT, t(0), &mut entropy);
    let mut admission = Fixed::accept();
    let response = answer(&mut responder, &first, t(0), &mut admission, &mut entropy).unwrap();
    assert_eq!(admission.asked, 1);
    established(dial.handle(&identity(INITIATOR), &response, t(1)));
}

/// Scenario: any other peer meets silence, whatever admission would say, and
/// never with a refusal. The other contexts are not affected.
#[test]
fn any_other_peer_meets_silence_in_a_bound_context() {
    let mut entropy = TestEntropy(6000);
    let mut responder = two_context_responder();
    responder
        .set_access(
            &Context::new(RELAY_CONTEXT).unwrap(),
            Access::Bound {
                peer: identity(2).peer_id(),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
        )
        .unwrap();
    let code = RefusalCode::application(0x0100).unwrap();
    for decision in [
        Decision::Accept {
            psk: None,
            pq: crate::pq::BoundPq::EphemeralUnauthenticated,
        },
        Decision::Refuse { code, psk: None },
    ] {
        let mut admission = Fixed::with(decision);
        let (_, first) = dial_from(&identity(INITIATOR), RELAY_CONTEXT, t(0), &mut entropy);
        assert_eq!(
            answer(&mut responder, &first, t(0), &mut admission, &mut entropy),
            None
        );
        assert_eq!(admission.asked, 0);
        assert_eq!(responder.pending_count(), 0);
    }
    let (_, first) = dial(&mut entropy, None);
    assert!(
        answer(
            &mut responder,
            &first,
            t(0),
            &mut Fixed::accept(),
            &mut entropy
        )
        .is_some()
    );
}

/// Binding a context not served is an error; serving one twice, or one more
/// than the profile holds, is refused.
#[test]
fn only_served_contexts_can_be_bound() {
    let mut served = responder();
    let relay = Context::new(RELAY_CONTEXT).unwrap();
    assert_eq!(
        served.set_access(
            &relay,
            Access::Bound {
                peer: identity(2).peer_id(),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated
            }
        ),
        Err(ResponderError::NotServed)
    );
    served.serve(RELAY_CONTEXT, Access::Policy).unwrap();
    assert_eq!(
        served.serve(RELAY_CONTEXT, Access::Policy),
        Err(ResponderError::AlreadyServed)
    );
    for extra in [&b"a"[..], b"b"] {
        served.serve(extra, Access::Policy).unwrap();
    }
    assert_eq!(
        served.serve(b"c", Access::Policy),
        Err(ResponderError::TooManyContexts { capacity: 4 })
    );
    assert!(served.stop_serving(&relay));
    assert!(!served.serves(&relay));
    served.serve(b"c", Access::Policy).unwrap();
}

/// A renewal is the 154 bytes of a first contact with byte 1 `0x06`: it
/// parses as a renewal, refuses any other length, and `mac1` fails when byte
/// 1 is changed in transit.
#[test]
fn a_renewal_is_a_first_contact_of_its_own_type() {
    let mut entropy = TestEntropy(0);
    let (_, opening) = dial(&mut entropy, None);
    let noise: &[u8; messages::INITIATION_NOISE_LEN] = opening
        [10..10 + messages::INITIATION_NOISE_LEN]
        .try_into()
        .unwrap();
    let key = Mac1Key::for_address(identity(0).address().as_bytes());
    let mut renewal = vec![0u8; FIRST_CONTACT_LEN];
    let len = messages::write_first_contact_into(&mut renewal, 7, noise, true, &key, None).unwrap();
    assert_eq!(len, FIRST_CONTACT_LEN);
    assert_eq!(&renewal[..2], &[0x02, 0x06]);
    let parsed = messages::parse_first_contact(&renewal).unwrap();
    assert!(parsed.renewal);
    assert!(!messages::parse_first_contact(&opening).unwrap().renewal);
    // No other length.
    let mut longer = renewal.clone();
    longer.push(0);
    assert!(messages::parse_first_contact(&longer).is_err());
    // mac1 covers byte 1: an opening turned into a renewal fails it.
    let mut turned = opening.clone();
    turned[1] = 0x06;
    assert!(key.verify(&opening));
    assert!(!key.verify(&turned));
}

// --- opening or renewal ----------------------------------------------------------------

/// The resumption secret of the session the renewals below renew.
const RESUMPTION: [u8; 32] = [0x5e; 32];

/// Where a responder holding live keys, and [`RESUMPTION`], stands.
fn live() -> Standing {
    Standing::LiveKeys(crate::upgrade::Resumption::new(RESUMPTION))
}

/// The pre-shared key of a renewal chained to [`RESUMPTION`], with no
/// application key.
fn chained() -> Psk {
    crate::upgrade::Resumption::new(RESUMPTION).psk(&NO_PSK)
}

/// A response to `first`, a renewal from `INITIATOR`, with `decision` under
/// `psk`, as anyone holding the responder's X25519 key can write it.
fn forged_response(first: &[u8], psk: &Psk, decision: [u8; 3]) -> Vec<u8> {
    let scalar = bytes32(&vectors()["keys"][RESPONDER]["x25519_scalar"]);
    let context = Context::new(CONTEXT).unwrap();
    super::forged_response(first, &scalar, &context, psk, decision)
}

/// A renewal reads its response under the key chained to the session, then
/// under the application's alone. It takes `00 00 00` under the first only,
/// and `02 00 00` under the second only: whoever computes X25519 can answer
/// under the application's key, which may be public, and never renews a
/// session with it. A response under any other key is none.
#[test]
fn a_renewal_takes_each_decision_under_its_own_key() {
    let refusal = [1, 0x00, 0x01];
    let other = crate::upgrade::Resumption::new([0x11; 32]).psk(&NO_PSK);
    for (psk, decision, expected) in [
        (chained(), [0, 0, 0], Some(Some(false))),
        (NO_PSK, [2, 0, 0], Some(Some(true))),
        (chained(), [2, 0, 0], None),
        (NO_PSK, [0, 0, 0], None),
        (other, [0, 0, 0], None),
        (chained(), refusal, Some(None)),
        (NO_PSK, refusal, Some(None)),
    ] {
        let mut entropy = TestEntropy(77);
        let mut out = [0u8; 256];
        let (mut dial, len) = Dial::renew(
            &identity(INITIATOR),
            &responder_address(),
            CONTEXT,
            chained(),
            None,
            t(0),
            &mut entropy,
            &mut out,
        )
        .unwrap();
        let response = forged_response(&out[..len], &psk, decision);
        let outcome = match dial.handle(&identity(INITIATOR), &response, t(1)) {
            DialEvent::Established(e) => Some(Some(e.opens())),
            DialEvent::Failed(DialError::Refused(_)) => Some(None),
            DialEvent::Ignored => None,
            DialEvent::Failed(_) => panic!("{decision:?}: failed otherwise"),
        };
        assert_eq!(outcome, expected, "{decision:?}");
    }
}

/// Scenario: a forged BUSY keeps the floor, and a chain of BUSY stops at
/// the dial's end. Anyone who computes the responder's X25519 key answers
/// each of A's first contacts BUSY, asking to come back after 1 ms: each
/// next attempt waits at least 250 ms and at most 100 ms more, nothing goes
/// before it, and the dial gives up at 15 s, saying BUSY.
#[test]
fn a_forged_busy_keeps_the_floor_and_a_chain_of_busy_ends_with_the_dial() {
    let mut entropy = TestEntropy(31);
    let (mut dial, mut first) = dial(&mut entropy, None);
    let id = identity(INITIATOR);
    let mut out = [0u8; 256];
    let mut now = 1;
    let mut attempts = 1;
    loop {
        let response = forged_response(&first, &NO_PSK, [3, 1, 0]);
        assert!(matches!(
            dial.handle(&id, &response, t(now)),
            DialEvent::Ignored
        ));
        let due = dial.next_due().unwrap().as_millis();
        let give_up = u64::try_from(GIVE_UP_AFTER.as_millis()).unwrap();
        assert!(
            due == give_up || (now + 250..=now + 350).contains(&due),
            "{now} -> {due}"
        );
        assert!(matches!(
            dial.poll(&id, t(due - 1), &mut entropy, &mut out),
            DialPoll::Wait(_)
        ));
        match dial.poll(&id, t(due), &mut entropy, &mut out) {
            DialPoll::Send(len) => {
                first = out[..len].to_vec();
                attempts += 1;
                now = due + 1;
            }
            DialPoll::Failed(error) => {
                assert_eq!(due, give_up);
                assert_eq!(error, DialError::Refused(RefusalCode::BUSY));
                break;
            }
            DialPoll::Wait(_) => panic!("due at {due}"),
        }
    }
    assert!(
        (15_000 / 351..=15_000 / 250).contains(&attempts),
        "{attempts}"
    );
}

/// Scenario: two initiators told the same BUSY at the same instant do not
/// come back together: each adds its own jitter.
#[test]
fn two_initiators_told_busy_come_back_apart() {
    let comes_back = |seed| {
        let mut entropy = TestEntropy(seed);
        let (mut dial, first) = dial(&mut entropy, None);
        let response = forged_response(&first, &NO_PSK, [3, 0xE8, 0x03]);
        assert!(matches!(
            dial.handle(&identity(INITIATOR), &response, t(10)),
            DialEvent::Ignored
        ));
        dial.next_due().unwrap().as_millis()
    };
    let (one, two) = (comes_back(1), comes_back(2));
    for at in [one, two] {
        assert!((1010..=1110).contains(&at), "{at}");
    }
    assert_ne!(one, two);
}

/// Scenario: a dial told BUSY 10 seconds into its 15 draws its jitter on a
/// third of the 100 ms, whatever its draw: a dial that waited longer is
/// likelier to come back first.
#[test]
fn a_jitter_shrinks_as_the_dial_runs() {
    for seed in 0..32 {
        let mut entropy = TestEntropy(seed);
        let (mut dial, first) = dial(&mut entropy, None);
        let response = forged_response(&first, &NO_PSK, [3, 0xE8, 0x03]);
        assert!(matches!(
            dial.handle(&identity(INITIATOR), &response, t(10_000)),
            DialEvent::Ignored
        ));
        let at = dial.next_due().unwrap().as_millis();
        assert!((11_000..=11_033).contains(&at), "seed {seed}: {at}");
    }
}

/// A dial from `INITIATOR`, a renewal or an opening, answered by a responder
/// standing as `stands`; returns the response's decision bytes, what the
/// initiator concluded, and whether the responder's pending handshake opens.
fn renewal_round(renewal: bool, stands: Standing) -> (Option<[u8; 3]>, DialEvent, Option<bool>) {
    let mut entropy = TestEntropy(4242);
    let mut out = [0u8; 256];
    let (mut dial, len) = if renewal {
        Dial::renew(
            &identity(INITIATOR),
            &responder_address(),
            CONTEXT,
            chained(),
            None,
            t(0),
            &mut entropy,
            &mut out,
        )
    } else {
        Dial::start(
            &identity(INITIATOR),
            &responder_address(),
            CONTEXT,
            None,
            t(0),
            &mut entropy,
            &mut out,
        )
    }
    .unwrap();
    assert_eq!(out[1], if renewal { 0x06 } else { 0x01 });
    let first = out[..len].to_vec();
    let mut responder = responder();
    let mut answer = [0u8; 256];
    let answered = responder.handle_with(
        &first,
        SOURCE,
        t(1),
        &mut Fixed::accept(),
        |_, _, _, _| stands.clone(),
        &mut entropy,
        &mut answer,
    );
    let ResponderOutput::Send(len) = answered else {
        return (None, DialEvent::Ignored, None);
    };
    let response = answer[..len].to_vec();
    let opens = responder
        .pending(u64::from_le_bytes(response[2..10].try_into().unwrap()))
        .map(Pending::opens);
    let event = dial.handle(&identity(INITIATOR), &response, t(2));
    // The decision as sent: read back through the initiator's own keys is not
    // possible here, so it is inferred from the outcome and the pending state.
    let decision = match (&event, opens) {
        (DialEvent::Established(e), Some(true)) if renewal && e.opens() => Some([2, 0, 0]),
        (DialEvent::Established(_), _) => Some([0, 0, 0]),
        _ => None,
    };
    (decision, event, opens)
}

/// An opening opens a session, whatever keys the responder holds; a renewal
/// renews live keys; a renewal of keys the responder does not hold is
/// answered `02 00 00`, and both sides take it as opening a session.
#[test]
fn each_handshake_says_whether_it_opens() {
    for stands in [Standing::NoKeys, live()] {
        let (decision, event, opens) = renewal_round(false, stands.clone());
        let DialEvent::Established(e) = event else {
            panic!("an opening completes, standing {stands:?}");
        };
        assert!(e.opens() && opens == Some(true), "{stands:?}");
        assert_eq!(decision, Some([0, 0, 0]));
    }
    let (_, event, opens) = renewal_round(true, live());
    let DialEvent::Established(e) = event else {
        panic!("a renewal of live keys completes");
    };
    assert!(!e.opens() && opens == Some(false));
    let (decision, event, opens) = renewal_round(true, Standing::NoKeys);
    let DialEvent::Established(e) = event else {
        panic!("a renewal without keys completes, as an opening");
    };
    assert!(e.opens() && opens == Some(true));
    assert_eq!(decision, Some([2, 0, 0]));
}

/// A first contact this side's own crossing opening wins against meets
/// silence, and keeps no state.
#[test]
fn a_crossing_opening_that_loses_meets_silence() {
    let (decision, event, opens) = renewal_round(false, Standing::Ignore);
    assert_eq!((decision, opens), (None, None));
    assert!(matches!(event, DialEvent::Ignored));
}

/// Scenario: the relay wakes a board whose pending table is full. A first
/// contact in a context bound to one peer, the pinned relay's, takes the
/// place of the oldest pending handshake of another context.
#[test]
fn a_bound_context_is_never_refused_for_room() {
    const BOUND: &[u8] = b"bound";
    let relay = identity(4);
    let mut entropy = TestEntropy(1450);
    let mut responder = responder();
    responder
        .serve(
            BOUND,
            Access::Bound {
                peer: relay.peer_id(),
                pq: crate::pq::BoundPq::EphemeralUnauthenticated,
            },
        )
        .unwrap();
    let mut admission = Fixed::accept();
    // Two initiators, two pending each: the four slots.
    for key in [1, 1, 2, 2] {
        let mut out = [0u8; 256];
        let (_, len) = Dial::start(
            &identity(key),
            &responder_address(),
            CONTEXT,
            None,
            t(0),
            &mut entropy,
            &mut out,
        )
        .unwrap();
        answer(
            &mut responder,
            &out[..len],
            t(0),
            &mut admission,
            &mut entropy,
        )
        .unwrap();
    }
    assert_eq!(responder.pending_count(), 4);
    let mut out = [0u8; 256];
    let (mut dial, len) = Dial::start(
        &relay,
        &responder_address(),
        BOUND,
        None,
        t(1),
        &mut entropy,
        &mut out,
    )
    .unwrap();
    let response = answer(
        &mut responder,
        &out[..len],
        t(1),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    established(dial.handle(&relay, &response, t(2)));
    assert_eq!(responder.pending_count(), 4, "one peer's place was taken");
    assert_eq!(responder.pending_for(&relay.peer_id()), 1);
    assert_eq!(
        responder.pending_for(&identity(1).peer_id())
            + responder.pending_for(&identity(2).peer_id()),
        3
    );
}

/// Scenarios: an index issued before a restart is recognised, and a
/// stranger's index is not (`PROTOCOL.md §3`). The same identity built again
/// stands for the endpoint after a restart.
#[test]
fn an_endpoint_recognises_the_indices_it_issued() {
    let mut entropy = TestEntropy(7700);
    let before = identity(INITIATOR);
    let issued: Vec<Index> = (0..1000)
        .map(|_| before.issue_index(&mut entropy))
        .collect();
    let after = identity(INITIATOR);
    assert!(issued.iter().all(|&index| after.issued(index)));
    let other = identity(2);
    assert!(issued.iter().all(|&index| !other.issued(index)));
    let mut random = TestEntropy(7800);
    let mut bytes = [0u8; 8];
    let recognised = (0..100_000)
        .filter(|_| {
            random.fill(&mut bytes);
            after.issued(Index::from_le_bytes(bytes))
        })
        .count();
    assert_eq!(recognised, 0, "a random index passes once in 2^32");
}

// --- freshness -----------------------------------------------------------------------

/// A dial from `initiator` in `context`, at `now`.
fn dial_from(
    initiator: &Identity,
    context: &[u8],
    now: Instant,
    entropy: &mut TestEntropy,
) -> (Dial, Vec<u8>) {
    let mut out = [0u8; FIRST_CONTACT_LEN];
    let (dial, len) = Dial::start(
        initiator,
        &responder_address(),
        context,
        None,
        now,
        entropy,
        &mut out,
    )
    .unwrap();
    (dial, out[..len].to_vec())
}

/// The pending handshake a response names, and whether it is fresh.
fn pending_fresh(responder: &Responder<Mcu>, response: &[u8]) -> Option<bool> {
    let index = messages::parse_response(response).ok()?.responder_index;
    responder.pending(index).map(Pending::is_fresh)
}

/// Scenario: a stamp only grows. Two first contacts in the same millisecond,
/// to the same peer in two contexts, carry growing stamps, and both are
/// fresh there.
#[test]
fn a_stamp_only_grows() {
    let mut entropy = TestEntropy(6100);
    let initiator = identity(INITIATOR);
    let first = initiator.freshness(t(5), &mut entropy);
    let second = initiator.freshness(t(5), &mut entropy);
    assert_eq!(first[..8], second[..8], "one boot");
    let stamp = |f: &[u8]| u64::from_le_bytes(f[8..16].try_into().unwrap());
    assert!(stamp(&second) > stamp(&first));
    let mut responder = two_context_responder();
    let mut admission = Fixed::accept();
    let (_, a) = dial_from(&initiator, CONTEXT, t(5), &mut entropy);
    let (_, b) = dial_from(&initiator, RELAY_CONTEXT, t(5), &mut entropy);
    let ra = answer(&mut responder, &a, t(5), &mut admission, &mut entropy).unwrap();
    let rb = answer(&mut responder, &b, t(5), &mut admission, &mut entropy).unwrap();
    assert_eq!(pending_fresh(&responder, &ra), Some(true));
    assert_eq!(pending_fresh(&responder, &rb), Some(true));
}

/// Scenario: an exact replay later than 5 seconds is stale. It is answered,
/// leaves a stale pending handshake that never becomes a session, and the
/// initiator's genuine next first contact is fresh again.
#[test]
fn an_exact_replay_later_than_5_seconds_is_stale() {
    let mut entropy = TestEntropy(6200);
    let initiator = identity(INITIATOR);
    let mut responder = responder();
    let mut admission = Fixed::accept();
    let (_, first) = dial_from(&initiator, CONTEXT, t(0), &mut entropy);
    let response = answer(&mut responder, &first, t(0), &mut admission, &mut entropy).unwrap();
    assert_eq!(pending_fresh(&responder, &response), Some(true));
    let again = answer(
        &mut responder,
        &first,
        t(10_000),
        &mut admission,
        &mut entropy,
    )
    .expect("a stale first contact is answered");
    assert_eq!(pending_fresh(&responder, &again), Some(false));
    let (_, next) = dial_from(&initiator, CONTEXT, t(11_000), &mut entropy);
    let fresh = answer(
        &mut responder,
        &next,
        t(11_000),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(pending_fresh(&responder, &fresh), Some(true));
}

/// Scenario: a restarted initiator with a random boot is fresh at once. A new
/// identity of the same key draws another boot id: its first contact is
/// fresh, though the responder remembers newer stamps of the old boot.
#[test]
fn a_restarted_initiator_with_a_random_boot_is_fresh_at_once() {
    let mut entropy = TestEntropy(6300);
    let mut responder = two_context_responder();
    let mut admission = Fixed::accept();
    let before = identity(INITIATOR);
    let (_, old) = dial_from(&before, RELAY_CONTEXT, t(50_000), &mut entropy);
    let response = answer(
        &mut responder,
        &old,
        t(50_000),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(pending_fresh(&responder, &response), Some(true));
    // The restart: a new identity, whose clock starts again at 0.
    let after = identity(INITIATOR);
    let (_, new) = dial_from(&after, RELAY_CONTEXT, t(100), &mut entropy);
    let response = answer(
        &mut responder,
        &new,
        t(50_100),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(
        pending_fresh(&responder, &response),
        Some(true),
        "fresh: another boot"
    );
}

/// Scenario: an epoch that goes back never costs a connection. The responder
/// answers `00 00 00`, its pending handshake stale until the initiator's
/// first packet under the keys confirms it, and the initiator completes.
#[test]
fn an_epoch_that_goes_back_never_costs_a_connection() {
    let mut entropy = TestEntropy(6400);
    let mut responder = two_context_responder();
    let mut admission = Fixed::accept();
    let before = identity(INITIATOR);
    before.set_boot_epoch(2_000).unwrap();
    let (_, old) = dial_from(&before, RELAY_CONTEXT, t(0), &mut entropy);
    let response = answer(&mut responder, &old, t(0), &mut admission, &mut entropy).unwrap();
    assert_eq!(pending_fresh(&responder, &response), Some(true));
    let after = identity(INITIATOR);
    after.set_boot_epoch(1_000).unwrap();
    let (mut dial, new) = dial_from(&after, RELAY_CONTEXT, t(0), &mut entropy);
    let response = answer(&mut responder, &new, t(1), &mut admission, &mut entropy)
        .expect("a stale first contact is answered");
    assert_eq!(pending_fresh(&responder, &response), Some(false));
    match dial.handle(&after, &response, t(2)) {
        DialEvent::Established(established) => assert!(established.opens()),
        _ => panic!("the handshake completes"),
    }
}

/// Scenario: the former acceptance without a payload is malformed. Version
/// 1's `00 01 00`, under the right keys, is ignored, and the dial goes on.
#[test]
fn the_former_not_taken_decision_is_malformed() {
    let mut entropy = TestEntropy(6450);
    let initiator = identity(INITIATOR);
    let (mut dial, first) = dial_from(&initiator, CONTEXT, t(0), &mut entropy);
    let responder_identity = identity(RESPONDER);
    let parsed = messages::parse_first_contact(&first).unwrap();
    let (re, es) = noise::initiation_es(responder_identity.secret(), parsed.noise).unwrap();
    let mut prologue = [0u8; PROLOGUE_MAX];
    let prologue = Context::new(CONTEXT)
        .unwrap()
        .prologue(messages::TYPE_INITIATION, &mut prologue)
        .to_vec();
    let mut buffer = *parsed.noise;
    let (read, _) = noise::read_initiation(
        responder_identity.secret(),
        &prologue,
        &re,
        &es,
        &mut buffer,
    )
    .unwrap();
    let mut noise_out = [0u8; messages::RESPONSE_NOISE_LEN];
    noise::write_response(
        read,
        &StaticSecret::from([9u8; 32]),
        &NO_PSK,
        &[0x00, 0x01, 0x00],
        &mut noise_out,
    )
    .unwrap();
    let response = messages::write_response(7, parsed.initiator_index, &noise_out);
    assert!(matches!(
        dial.handle(&initiator, &response, t(1)),
        DialEvent::Ignored
    ));
}

/// Scenario: a responder that forgot the peer takes it as fresh. An `Mcu`
/// responder remembers 16 peers; after 16 others, a first contact of the
/// first one recorded earlier is fresh again, as after a restart.
#[test]
fn a_responder_that_forgot_the_peer_takes_it_as_fresh() {
    let mut entropy = TestEntropy(6500);
    let mut responder = two_context_responder();
    let mut admission = Fixed::accept();
    let first_peer = identity(INITIATOR);
    let (_, recorded) = dial_from(&first_peer, RELAY_CONTEXT, t(0), &mut entropy);
    let response = answer(
        &mut responder,
        &recorded,
        t(0),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(pending_fresh(&responder, &response), Some(true));
    for i in 0..16u8 {
        let now = t(6_000 * (u64::from(i) + 1));
        responder.expire(now);
        let other = Identity::from_ed25519_seed(&[i + 1; 32]).unwrap();
        let (_, first) = dial_from(&other, CONTEXT, now, &mut entropy);
        assert!(answer(&mut responder, &first, now, &mut admission, &mut entropy).is_some());
    }
    let again = answer(
        &mut responder,
        &recorded,
        t(200_000),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(
        pending_fresh(&responder, &again),
        Some(true),
        "forgotten, so taken as fresh"
    );
}

/// Scenario: replays cannot crowd out a fresh handshake. An `Mcu` responder
/// holds 4 pending handshakes; filled with replays of two peers' recorded
/// first contacts, it still takes a third peer's fresh one, which completes.
#[test]
fn replays_cannot_crowd_out_a_fresh_handshake() {
    let mut entropy = TestEntropy(6600);
    let mut responder = responder();
    let mut admission = Fixed::accept();
    let mut recorded = Vec::new();
    for seed in [41u8, 42] {
        let peer = Identity::from_ed25519_seed(&[seed; 32]).unwrap();
        for attempt in 0..2u64 {
            let (_, first) = dial_from(&peer, CONTEXT, t(attempt * 10), &mut entropy);
            assert!(
                answer(
                    &mut responder,
                    &first,
                    t(attempt * 10),
                    &mut admission,
                    &mut entropy
                )
                .is_some()
            );
            recorded.push(first);
        }
    }
    responder.expire(t(10_000));
    for first in &recorded {
        let again = answer(
            &mut responder,
            first,
            t(10_000),
            &mut admission,
            &mut entropy,
        )
        .unwrap();
        assert_eq!(pending_fresh(&responder, &again), Some(false));
    }
    assert_eq!(responder.pending_count(), 4, "full of replays");
    let honest = Identity::from_ed25519_seed(&[43; 32]).unwrap();
    let (mut dial, first) = dial_from(&honest, CONTEXT, t(10_000), &mut entropy);
    let response = answer(
        &mut responder,
        &first,
        t(10_000),
        &mut admission,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(pending_fresh(&responder, &response), Some(true));
    assert!(matches!(
        dial.handle(&honest, &response, t(10_001)),
        DialEvent::Established(_)
    ));
}

/// Scenario: a late attempt never ends its own dial. Its attempts at 1 and 3
/// seconds are pending, fresh; its attempt at 0 arrives after them, stale,
/// and is dropped without a response: no refusal reaches the dial.
#[test]
fn a_late_attempt_never_ends_its_own_dial() {
    let mut entropy = TestEntropy(6700);
    let initiator = identity(INITIATOR);
    let mut responder = responder();
    let mut admission = Fixed::accept();
    let (mut dial, at_0) = dial_from(&initiator, CONTEXT, t(0), &mut entropy);
    let mut out = [0u8; 256];
    let mut attempts = Vec::new();
    for now in [1_000, 3_000] {
        let DialPoll::Send(len) = dial.poll(&initiator, t(now), &mut entropy, &mut out) else {
            panic!("an attempt at {now} ms");
        };
        attempts.push(out[..len].to_vec());
    }
    for attempt in &attempts {
        assert!(
            answer(
                &mut responder,
                attempt,
                t(3_100),
                &mut admission,
                &mut entropy
            )
            .is_some()
        );
    }
    assert_eq!(
        answer(
            &mut responder,
            &at_0,
            t(3_200),
            &mut admission,
            &mut entropy
        ),
        None,
        "the late attempt is dropped in silence"
    );
    assert_eq!(responder.pending_count(), 2);
}
