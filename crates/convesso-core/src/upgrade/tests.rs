//! The upgrade's machine against the committed transcripts of
//! `vectors/pq-v2.json`, which `generate_pq.py` computed with an ML-KEM of its
//! own: each side's packets, keys and binding are rebuilt byte for byte, the
//! KEM operations answered from the vectors.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

use serde_json::Value;

use super::*;
use crate::dos::Source;
use crate::handshake::{
    Admission, Decision, Dial, DialEvent, Entropy, Responder, ResponderOutput, Standing,
};
use crate::identity::{Address, Identity};
use crate::storage::Mcu;
use crate::transport::Window;

type Pair = KeyPair<Window<5>>;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex32(value: &Value) -> [u8; 32] {
    hex(value.as_str().unwrap()).try_into().unwrap()
}

fn pq_vectors() -> Value {
    serde_json::from_str(include_str!("../../vectors/pq-v2.json")).unwrap()
}

fn identity(i: u64) -> Identity {
    let keys: Value = serde_json::from_str(include_str!("../../vectors/identity.json")).unwrap();
    let key = &keys["keys"][usize::try_from(i).unwrap()];
    Identity::from_parts(
        hex32(&key["x25519_scalar"]),
        Address::parse(hex32(&key["address"])).unwrap(),
    )
    .unwrap()
}

/// Entropy that gives the bytes of a script, in order.
struct Scripted(Vec<u8>);

impl Entropy for Scripted {
    fn fill(&mut self, dest: &mut [u8]) {
        assert!(self.0.len() >= dest.len(), "script exhausted");
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
    }
}

struct Fixed(Decision);

impl Admission for Fixed {
    fn admit(&mut self, _peer: &PeerId, _context: &[u8]) -> Decision {
        self.0
    }
    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        match self.0 {
            Decision::Accept { pq, .. } => pq,
            Decision::Refuse { .. } => BoundPq::EphemeralUnauthenticated,
        }
    }
}

const SOURCE: Source<'static> = Source::Direct(&[192, 0, 2, 1, 0xCA, 0x6C]);
const EPOCH: u64 = 1_763_942_400_000;

fn t(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

/// A KEM that answers from a transcript: the objects its packets carry, and
/// its shared secrets. It checks each input against the object it expects.
struct TableKem {
    objects: BTreeMap<u8, Vec<u8>>,
    shared: Value,
    hashes: Vec<[u8; 32]>,
    static_r: bool,
    static_i: bool,
    cold: bool,
}

impl TableKem {
    fn write(&self, kind: u8, frame: &mut [u8]) {
        let object = &self.objects[&kind];
        frame[OBJECT_AT..OBJECT_AT + object.len()].copy_from_slice(object);
    }

    fn secret(&self, name: &str) -> [u8; 32] {
        hex32(&self.shared[name])
    }

    fn answer(
        &self,
        request: &KemRequest,
        input: Option<&[u8]>,
        responder: bool,
        frame: &mut [u8],
    ) -> KemResult {
        let expect = |kind: u8| {
            assert_eq!(
                input,
                Some(&self.objects[&kind][..]),
                "input of {kind:#04x}"
            )
        };
        match (request.op, responder) {
            (KemOp::Keygen { .. }, false) => {
                assert_eq!(input, None);
                self.write(kind::EPHEMERAL_KEY, frame);
                KemResult::Written
            }
            (
                KemOp::Encaps {
                    to: KemKey::Given, ..
                },
                true,
            ) if input.map(<[u8]>::len) == Some(EK_LEN)
                && input == self.objects.get(&kind::EPHEMERAL_KEY).map(Vec::as_slice) =>
            {
                self.write(kind::TO_EPHEMERAL, frame);
                KemResult::Encapsulated {
                    shared: self.secret("ephemeral"),
                    key_hash: [0; 32],
                }
            }
            (KemOp::Encaps { to, .. }, false) => {
                match to {
                    KemKey::Held { hash, .. } => {
                        assert_eq!(hash, Some(self.hashes[0]));
                        if self.cold {
                            return KemResult::NotHeld;
                        }
                    }
                    KemKey::Given => expect(kind::RESPONDER_STATIC_KEY),
                }
                assert!(self.static_r);
                self.write(kind::TO_RESPONDER_STATIC, frame);
                KemResult::Encapsulated {
                    shared: self.secret("to_responder_static"),
                    key_hash: self.hashes[0],
                }
            }
            (KemOp::Encaps { to, .. }, true) => {
                if to == KemKey::Given {
                    expect(kind::INITIATOR_STATIC_KEY);
                }
                assert!(self.static_i);
                self.write(kind::TO_INITIATOR_STATIC, frame);
                KemResult::Encapsulated {
                    shared: self.secret("to_initiator_static"),
                    key_hash: *self.hashes.last().unwrap(),
                }
            }
            (
                KemOp::Decaps {
                    with: KemSecret::Ephemeral { .. },
                },
                false,
            ) => {
                expect(kind::TO_EPHEMERAL);
                KemResult::Decapsulated {
                    shared: self.secret("ephemeral"),
                }
            }
            (
                KemOp::Decaps {
                    with: KemSecret::Static,
                },
                false,
            ) => {
                expect(kind::TO_INITIATOR_STATIC);
                KemResult::Decapsulated {
                    shared: self.secret("to_initiator_static"),
                }
            }
            (
                KemOp::Decaps {
                    with: KemSecret::Static,
                },
                true,
            ) => {
                expect(kind::TO_RESPONDER_STATIC);
                KemResult::Decapsulated {
                    shared: self.secret("to_responder_static"),
                }
            }
            (KemOp::OwnKey, true) => {
                self.write(kind::RESPONDER_STATIC_KEY, frame);
                KemResult::Written
            }
            (op, responder) => panic!("unexpected {op:?}, responder {responder}"),
        }
    }
}

/// Runs a side until it waits: each operation answered, each packet logged.
/// Returns whether it completed.
fn drain(
    side: &mut Upgrade<Window<5>>,
    kem: &TableKem,
    now: Instant,
    log: &mut Vec<(bool, Vec<u8>)>,
) -> bool {
    loop {
        let mut out = vec![0u8; 1500];
        match side.next(now, false, &mut || Ok(()), &mut out) {
            Next::Kem(request) => {
                let input = side.kem_input(request.handle.op).map(<[u8]>::to_vec);
                let mut frame = vec![0u8; 1500];
                let result =
                    kem.answer(&request, input.as_deref(), side.is_responder(), &mut frame);
                if let Some(len) = side
                    .kem_done(request.handle.op, &result, &mut frame)
                    .unwrap()
                {
                    log.push((side.is_responder(), frame[..len].to_vec()));
                }
            }
            Next::Send(len) => log.push((side.is_responder(), out[..len].to_vec())),
            Next::Complete => return true,
            Next::Wait => return false,
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Opens `packet` under `side`'s classical keys and hands it over.
fn deliver(packet: &[u8], side: &mut Upgrade<Window<5>>) {
    let mut packet = packet.to_vec();
    let opened = transport::open(&side.classical.recv, &mut packet).unwrap();
    assert_eq!(
        side.receive(opened.inner_type, opened.data, t(0), &mut || true),
        Received::Nothing
    );
}

/// What a transcript's handshake leaves each side, run through the real
/// `Dial` and `Responder`.
struct Handshake {
    initiator: Start<Window<5>>,
    responder: Start<Window<5>>,
    initiator_address: Address,
}

fn handshake(case: &Value) -> Handshake {
    let initiator = identity(case["initiator_key"].as_u64().unwrap());
    let responder_identity = identity(case["responder_key"].as_u64().unwrap());
    let address = *responder_identity.address();
    let initiator_address = *initiator.address();
    initiator.set_boot_epoch(EPOCH).unwrap();
    let context = hex(case["context"].as_str().unwrap());
    let app_psk = case["psk"].as_str().map(|p| hex32(&Value::from(p)));
    let renewal = case["renewal"].as_bool().unwrap_or(false);
    let fallback = case["decision"].as_str() == Some("020000");
    // A renewal is chained to the session by its resumption secret; a
    // responder without the session answers under the application's key
    // alone, as IKpsk2 mixes the key into the response only.
    let resumption = case["resumption"]
        .as_str()
        .map(|resumption| Resumption::new(hex32(&Value::from(resumption))));
    let initiator_index = case["initiator_index"].as_u64().unwrap();
    let responder_index = case["responder_index"].as_u64().unwrap();

    // An index draws its 4 random bytes; the other 4 are its tag.
    let mut script = initiator_index.to_le_bytes()[..4].to_vec();
    script.extend_from_slice(&hex(case["initiator_ephemeral"].as_str().unwrap()));
    let mut out = [0u8; crate::handshake::FIRST_CONTACT_LEN];
    let (mut dial, len) = match resumption.as_ref().filter(|_| renewal) {
        Some(resumption) => Dial::renew(
            &initiator,
            &address,
            &context,
            resumption.psk(&app_psk.unwrap_or([0; 32])),
            app_psk,
            t(0),
            &mut Scripted(script),
            &mut out,
        ),
        None => Dial::start(
            &initiator,
            &address,
            &context,
            app_psk,
            t(0),
            &mut Scripted(script),
            &mut out,
        ),
    }
    .unwrap();
    assert_eq!(hex(case["first_contact"].as_str().unwrap()), out[..len]);

    // An index for the response, drawn again once room is made for it.
    let mut script = responder_index.to_le_bytes()[..4].to_vec();
    script.extend_from_slice(&responder_index.to_le_bytes()[..4]);
    script.extend_from_slice(&hex(case["responder_ephemeral"].as_str().unwrap()));
    let mut responder: Responder<Mcu> = Responder::new(responder_identity, &[&context]).unwrap();
    let stands = match resumption {
        Some(resumption) if renewal && !fallback => Standing::LiveKeys(resumption),
        _ => Standing::NoKeys,
    };
    let mut response = [0u8; crate::handshake::RESPONSE_LEN];
    let ResponderOutput::Send(n) = responder.handle_with(
        &out[..len],
        SOURCE,
        t(1),
        &mut Fixed(Decision::Accept {
            psk: app_psk,
            pq: BoundPq::EphemeralUnauthenticated,
        }),
        |_, _, _, _| stands.clone(),
        &mut Scripted(script),
        &mut response,
    ) else {
        panic!("the responder stayed silent");
    };
    assert_eq!(hex(case["response"].as_str().unwrap()), response[..n]);
    let DialEvent::Established(established) = dial.handle(&initiator, &response[..n], t(2)) else {
        panic!("the dial did not complete");
    };
    let pending = responder.take_pending(responder_index).unwrap();
    assert_eq!(
        hex(case["noise_handshake_hash"].as_str().unwrap()),
        established.handshake_hash()
    );
    assert_eq!(established.opens(), !renewal || fallback);

    let hashes: Vec<[u8; 32]> = case["static_hashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(hex32)
        .collect();
    let (static_r, static_i) = (case["static_r"] == true, case["static_i"] == true);
    // Different policies on the two sides: the initiator pins the responder's
    // key, the responder leaves the initiator's to the application.
    let initiator_pq = if static_r {
        BoundPq::ExpectedHash(hashes[0])
    } else {
        BoundPq::EphemeralUnauthenticated
    };
    let responder_pq = if static_i {
        BoundPq::VerifyUpperLayer
    } else {
        BoundPq::EphemeralUnauthenticated
    };
    Handshake {
        initiator: Start {
            classical: Pair::new(
                established.keys().unwrap(),
                established.local_index(),
                established.remote_index(),
                t(2),
                true,
            ),
            responder: false,
            peer: *established.peer(),
            opens: established.opens(),
            keeps: false,
            pq: initiator_pq,
            own_key: static_i.then(|| *hashes.last().unwrap()),
            chaining_key: *established.chaining_key(),
            handshake_hash: *established.handshake_hash(),
            deadline: t(15_000),
            round_trip: core::time::Duration::ZERO,
        },
        responder: Start {
            classical: Pair::new(
                pending.keys().unwrap(),
                pending.responder_index(),
                pending.initiator_index(),
                t(1),
                false,
            ),
            responder: true,
            peer: *pending.peer(),
            opens: pending.opens(),
            keeps: false,
            pq: responder_pq,
            own_key: static_r.then(|| hashes[0]),
            chaining_key: *pending.chaining_key(),
            handshake_hash: *pending.handshake_hash(),
            deadline: t(15_000),
            round_trip: core::time::Duration::ZERO,
        },
        initiator_address,
    }
}

/// Each committed transcript: the handshake, then the upgrade, every packet,
/// key and binding equal to the transcript's.
#[test]
fn every_transcript_rebuilds_byte_for_byte() {
    let vectors = pq_vectors();
    let transcripts = vectors["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 6);
    for case in transcripts {
        let name = case["name"].as_str().unwrap();
        let Handshake {
            initiator,
            responder,
            initiator_address,
        } = handshake(case);

        // The objects the transcript's packets carry, opened under the
        // classical keys.
        let mut objects = BTreeMap::new();
        for packet in case["upgrade"].as_array().unwrap() {
            let from_responder = packet["from"] == "responder";
            let key = if from_responder {
                initiator.classical.recv
            } else {
                responder.classical.recv
            };
            let mut bytes = hex(packet["packet"].as_str().unwrap());
            let opened = transport::open(&key, &mut bytes).unwrap();
            if opened.inner_type == inner::UPGRADE_OBJECT {
                let (kind, object) = decode_object(opened.data).unwrap();
                objects.insert(kind, object.to_vec());
            } else {
                assert_eq!(opened.inner_type, inner::UPGRADE_STATE);
                State::decode(opened.data).unwrap();
            }
        }
        let kem = TableKem {
            objects,
            shared: case["shared_secrets"].clone(),
            hashes: case["static_hashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(hex32)
                .collect(),
            static_r: case["static_r"] == true,
            static_i: case["static_i"] == true,
            cold: case["cold_cache"] == true,
        };
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&hex(case["kem_ephemeral_seed"].as_str().unwrap()));
        let coins = |name: &str| -> [u8; COINS_LEN] { hex32(&case[name]) };
        let mut responder_seed = [0u8; SEED_LEN];
        responder_seed[..COINS_LEN].copy_from_slice(&coins("coins_eph"));
        let mut i = Upgrade::new(initiator, seed, coins("coins_static_r"));
        let mut r = Upgrade::new(responder, responder_seed, coins("coins_static_i"));

        // The initiator's burst; the responder handles each packet as it
        // arrives, then the initiator the responder's.
        let mut log = Vec::new();
        let now = t(3);
        assert!(!drain(&mut i, &kem, now, &mut log));
        let mut done_r = false;
        let mut done_i = false;
        let mut delivered = 0;
        while !(done_r && done_i) {
            let pending: Vec<(bool, Vec<u8>)> = log[delivered..].to_vec();
            assert!(!pending.is_empty(), "{name}: stuck");
            delivered = log.len();
            for (from_responder, packet) in pending {
                if from_responder {
                    deliver(&packet, &mut i);
                    done_i |= drain(&mut i, &kem, now, &mut log);
                } else {
                    deliver(&packet, &mut r);
                    done_r |= drain(&mut r, &kem, now, &mut log);
                }
            }
        }
        let expected: Vec<(bool, Vec<u8>)> = case["upgrade"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["from"] == "responder", hex(p["packet"].as_str().unwrap())))
            .collect();
        assert_eq!(log, expected, "{name}: the upgrade's packets");

        assert_eq!(
            i.transcript_hash(),
            hex32(&case["transcript_hash"]),
            "{name}: T"
        );
        assert_eq!(r.transcript_hash(), i.transcript_hash(), "{name}: T");
        let fi = i.finish(now);
        let fr = r.finish(now);
        assert_eq!(
            fi.keys.send,
            hex32(&case["session_send_initiator"]),
            "{name}"
        );
        assert_eq!(
            fi.keys.recv,
            hex32(&case["session_send_responder"]),
            "{name}"
        );
        assert_eq!((fr.keys.send, fr.keys.recv), (fi.keys.recv, fi.keys.send));
        assert_eq!(
            fi.resumption.secret(),
            &hex32(&case["resumption_secret"]),
            "{name}"
        );
        assert_eq!(fr.resumption.secret(), fi.resumption.secret());
        assert_eq!(fi.binding, hex32(&case["channel_binding"]), "{name}");
        assert_eq!(fr.binding, fi.binding);
        let mut first = vec![0u8; 128];
        let len = transport::seal(
            &fi.keys.send,
            fi.keys.remote_index,
            0,
            inner::ADDRESS,
            initiator_address.as_bytes(),
            &mut first,
        )
        .unwrap();
        assert_eq!(
            first[..len],
            hex(case["first_session_packet"].as_str().unwrap()),
            "{name}"
        );
        // What each side learnt of the other's static key.
        let hashes = &kem.hashes;
        assert_eq!(fi.peer_pq_hash, kem.static_r.then(|| hashes[0]), "{name}");
        assert_eq!(
            fr.peer_pq_hash,
            kem.static_i.then(|| *hashes.last().unwrap()),
            "{name}"
        );
        if let Some(expected) = case["renewal_psk"].as_str() {
            let app = case["psk"]
                .as_str()
                .map_or([0; 32], |p| hex32(&Value::from(p)));
            assert_eq!(
                renewal_psk(&hex32(&case["resumption"]), &app),
                hex32(&Value::from(expected)),
                "{name}"
            );
        }
    }
}

/// The state an upgrade keeps is bounded: the slot where an object waits for
/// its operation, and the rest (two key pairs, the transcript's hashes, the
/// secrets, the seeds and coins, the resumption secret until the
/// confirmation, a confirmation kept early), so that the
/// microcontroller profile's upgrades in flight stay under 5 KB.
#[test]
fn the_upgrade_state_is_bounded() {
    use crate::storage::{Config, Maybe};
    type W = <Mcu as Config>::ReplayWindow;
    let whole = core::mem::size_of::<Upgrade<W>>();
    let slot = core::mem::size_of::<KemSlot>();
    assert!(slot <= EK_LEN + 16, "the slot: {slot} bytes");
    assert!(whole - slot <= 1200, "the rest: {} bytes", whole - slot);
    let in_flight = Mcu::SIZES.upgrades * core::mem::size_of::<Maybe<Upgrade<W>>>();
    assert!(in_flight <= 5 * 1024, "{in_flight} bytes in flight");
}
