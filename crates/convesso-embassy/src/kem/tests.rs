//! The board's KEM against the vectors, and its key slots.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::string::String;
use std::vec::Vec;

use convesso_core::identity::Identity;
use serde_json::Value;

use super::*;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}

/// The seed `d ‖ z` of a vector's case.
fn seed(case: &Value) -> [u8; PQ_SEED_LEN] {
    [bytes(&case["d"]), bytes(&case["z"])]
        .concat()
        .try_into()
        .unwrap()
}

/// convesso's ML-KEM cases, with a seed, coins, a ciphertext and its secret.
fn cases() -> Vec<Value> {
    let pq = json(include_str!("../../../convesso-core/vectors/pq-v2.json"));
    pq["mlkem768"].as_array().unwrap().clone()
}

fn peer(i: u8) -> PeerId {
    Identity::from_ed25519_seed(&[i; 32]).unwrap().peer_id()
}

fn frame() -> Vec<u8> {
    std::vec![0u8; 2048]
}

fn ek_of(frame: &[u8]) -> &[u8] {
    &frame[OBJECT_AT..OBJECT_AT + EK_LEN]
}

fn ct_of(frame: &[u8]) -> &[u8] {
    &frame[OBJECT_AT..OBJECT_AT + CT_LEN]
}

/// Every operation of a vector's case gives the vector's key, ciphertext and
/// secret: a key generated and this node's key written into the frame, an
/// encapsulation to a key given, and both decapsulations.
#[test]
fn each_operation_gives_the_vectors() {
    let cases = cases();
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let seed = seed(case);
        let ek: [u8; EK_LEN] = array(&case["ek"]);
        let own = PqKey::new(&seed, &ek);
        let relay = RelayKey::EMPTY;
        let mut slots: [PeerKey; 0] = [];
        let mut peers = PeerKeys::new(&mut slots);
        let mut out = frame();

        let result = answer(
            &KemOp::Keygen { seed },
            None,
            &own,
            &relay,
            &mut peers,
            &mut out,
        );
        assert_eq!(result, KemResult::Written);
        assert_eq!(ek_of(&out), &ek[..]);

        let mut out = frame();
        let result = answer(&KemOp::OwnKey, None, &own, &relay, &mut peers, &mut out);
        assert_eq!(result, KemResult::Written);
        assert_eq!(ek_of(&out), &ek[..]);

        let mut out = frame();
        let encaps = KemOp::Encaps {
            to: KemKey::Given,
            coins: array(&case["coins"]),
        };
        let result = answer(&encaps, Some(&ek), &own, &relay, &mut peers, &mut out);
        assert_eq!(
            result,
            KemResult::Encapsulated {
                shared: array(&case["shared_secret"]),
                key_hash: own.pq_key_hash(),
            }
        );
        assert_eq!(ct_of(&out), &bytes(&case["ct"])[..]);

        let ct = bytes(&case["ct"]);
        for with in [KemSecret::Static, KemSecret::Ephemeral { seed }] {
            let mut out = frame();
            let decaps = KemOp::Decaps { with };
            let result = answer(&decaps, Some(&ct), &own, &relay, &mut peers, &mut out);
            assert_eq!(
                result,
                KemResult::Decapsulated {
                    shared: array(&case["shared_secret"]),
                }
            );
        }
    }
}

/// Scenario: an encapsulation key that is not the seed's is caught at the
/// first decapsulation with the static key, which fails rather than give a
/// secret no peer shares.
#[test]
fn a_key_that_is_not_the_seeds_fails_its_decapsulation() {
    let cases = cases();
    let seed = seed(&cases[0]);
    let other: [u8; EK_LEN] = array(&cases[1]["ek"]);
    let own = PqKey::new(&seed, &other);
    let mut slots: [PeerKey; 0] = [];
    let mut peers = PeerKeys::new(&mut slots);
    let ct = bytes(&cases[0]["ct"]);
    let decaps = KemOp::Decaps {
        with: KemSecret::Static,
    };
    let result = answer(
        &decaps,
        Some(&ct),
        &own,
        &RelayKey::EMPTY,
        &mut peers,
        &mut frame(),
    );
    assert_eq!(result, KemResult::Failed);
}

/// A seed of zero bytes or of `0xff` was never provisioned; any other is.
#[test]
fn a_blank_seed_is_not_provisioned() {
    let ek = [0u8; EK_LEN];
    assert!(!PqKey::new(&[0; PQ_SEED_LEN], &ek).provisioned());
    assert!(!PqKey::new(&[0xff; PQ_SEED_LEN], &ek).provisioned());
    let mut seed = [0u8; PQ_SEED_LEN];
    seed[63] = 1;
    assert!(PqKey::new(&seed, &ek).provisioned());
    assert!(PqKey::new(&[7; PQ_SEED_LEN], &ek).provisioned());
}

/// The Debug of a key prints nothing of its seed.
#[test]
fn a_key_prints_nothing_of_its_seed() {
    let seed = [0xab; PQ_SEED_LEN];
    let printed: String = std::format!("{:?}", PqKey::new(&seed, &[0; EK_LEN]));
    assert!(!printed.contains("ab"), "{printed}");
}

/// A peer's key given in an upgrade is held, then found by its hash, and by
/// its peer once a session proved it; the slots keep their bound, the least
/// recently used key going first and the peer's binding with it. Without a
/// slot, nothing is held.
#[test]
fn the_peer_slots_keep_the_keys_last_used() {
    let cases = cases();
    let keys: Vec<[u8; EK_LEN]> = cases.iter().map(|case| array(&case["ek"])).collect();
    let hashes: Vec<[u8; 32]> = keys
        .iter()
        .map(|ek| pq_key_hash(ALG_ML_KEM_768, ek))
        .collect();
    let (a, b) = (peer(1), peer(2));
    let mut slots = [PeerKey::EMPTY, PeerKey::EMPTY];
    let mut peers = PeerKeys::new(&mut slots);
    peers.hold(&keys[0]);
    peers.hold(&keys[1]);
    assert!(peers.find(&a, Some(&hashes[0])).is_some());
    assert!(peers.find(&a, None).is_none(), "not bound yet");
    peers.bind(a, hashes[0]);
    assert_eq!(peers.find(&a, None).unwrap(), &keys[0]);
    assert!(peers.find(&b, None).is_none());
    // The key of `a` used last: the second goes.
    peers.hold(&keys[2]);
    assert!(peers.find(&b, Some(&hashes[1])).is_none());
    assert!(peers.find(&b, Some(&hashes[2])).is_some());
    // Now `a`'s is the oldest: it goes, and its binding with it.
    peers.hold(&keys[1]);
    assert!(peers.find(&a, None).is_none());
    assert!(peers.find(&a, Some(&hashes[0])).is_none());

    let mut none: [PeerKey; 0] = [];
    let mut peers = PeerKeys::new(&mut none);
    peers.hold(&keys[0]);
    assert!(peers.find(&a, Some(&hashes[0])).is_none());
}

/// An encapsulation to a key held answers `NotHeld` until the key is given,
/// then goes to it; the relay's key, held by the hash its location names,
/// needs no peer slot.
#[test]
fn an_encapsulation_finds_the_key_held() {
    let cases = cases();
    let seed = seed(&cases[0]);
    let own_ek: [u8; EK_LEN] = array(&cases[0]["ek"]);
    let own = PqKey::new(&seed, &own_ek);
    let ek: [u8; EK_LEN] = array(&cases[1]["ek"]);
    let hash = pq_key_hash(ALG_ML_KEM_768, &ek);
    let coins = [3u8; 32];
    let held = KemOp::Encaps {
        to: KemKey::Held {
            peer: peer(1),
            hash: Some(hash),
        },
        coins,
    };
    let mut slots = [PeerKey::EMPTY];
    let mut peers = PeerKeys::new(&mut slots);
    let mut relay = RelayKey::EMPTY;
    let mut out = frame();
    assert_eq!(
        answer(&held, None, &own, &relay, &mut peers, &mut out),
        KemResult::NotHeld
    );
    // The relay's key, the one its location names.
    assert!(!relay.receive(&ek, Some([0; 32])), "another relay's");
    assert!(relay.receive(&ek, Some(hash)), "new: to be stored");
    assert!(!relay.receive(&ek, Some(hash)), "held already");
    let to_relay = answer(&held, None, &own, &relay, &mut peers, &mut out);
    assert!(matches!(to_relay, KemResult::Encapsulated { key_hash, .. } if key_hash == hash));
    let ct = ct_of(&out).to_vec();
    // A peer's, given once.
    let relay = RelayKey::EMPTY;
    let given = KemOp::Encaps {
        to: KemKey::Given,
        coins,
    };
    let mut out = frame();
    assert!(matches!(
        answer(&given, Some(&ek), &own, &relay, &mut peers, &mut out),
        KemResult::Encapsulated { .. }
    ));
    let mut out = frame();
    let again = answer(&held, None, &own, &relay, &mut peers, &mut out);
    assert_eq!(again, to_relay);
    assert_eq!(ct_of(&out), &ct[..], "the same key and coins");
}

/// The seeds and coins of an operation are zeroed once it is answered.
#[test]
fn an_answered_operation_is_erased() {
    let mut keygen = KemOp::Keygen { seed: [5; 64] };
    erase(&mut keygen);
    assert_eq!(keygen, KemOp::Keygen { seed: [0; 64] });
    let mut decaps = KemOp::Decaps {
        with: KemSecret::Ephemeral { seed: [5; 64] },
    };
    erase(&mut decaps);
    assert_eq!(
        decaps,
        KemOp::Decaps {
            with: KemSecret::Ephemeral { seed: [0; 64] }
        }
    );
    let mut encaps = KemOp::Encaps {
        to: KemKey::Given,
        coins: [5; 32],
    };
    erase(&mut encaps);
    assert_eq!(
        encaps,
        KemOp::Encaps {
            to: KemKey::Given,
            coins: [0; 32],
        }
    );
}
