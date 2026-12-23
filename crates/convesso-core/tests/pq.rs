//! The names of the upgrade (`PROTOCOL.md §3`): `pq_key_hash` against the
//! vectors in `vectors/pq-v2.json`, which `generate_pq.py` computed with
//! Python's own BLAKE2s, and the rule that a binding names its `BoundPq`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use convesso_core::pq::{ALG_ML_KEM_768, BoundPq, pq_key_hash};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/pq-v2.json")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Scenario: the hash matches the vectors, for each key and both algorithm
/// ids; and the algorithm id and the context are the ones committed.
#[test]
fn the_hash_matches_the_vectors() {
    let vectors = vectors();
    assert_eq!(
        vectors["alg_mlkem768"].as_u64(),
        Some(u64::from(ALG_ML_KEM_768))
    );
    assert_eq!(
        bytes(&vectors["static_hash_context"]),
        b"convesso pq static v2"
    );
    let cases = vectors["pq_key_hash"].as_array().unwrap();
    assert!(cases.len() >= 2);
    for case in cases {
        let alg_id = u8::try_from(case["alg_id"].as_u64().unwrap()).unwrap();
        let ek = bytes(&case["ek"]);
        assert_eq!(pq_key_hash(alg_id, &ek).to_vec(), bytes(&case["hash"]));
    }
}

/// Scenario: another algorithm id gives another hash.
#[test]
fn another_algorithm_id_gives_another_hash() {
    let ek = [0x5a; 1184];
    assert_ne!(pq_key_hash(ALG_ML_KEM_768, &ek), pq_key_hash(0x02, &ek));
}

/// Only the explicit opt-out authenticates no one.
#[test]
fn only_the_opt_out_authenticates_no_one() {
    assert!(BoundPq::ExpectedHash([0; 32]).authenticates());
    assert!(BoundPq::VerifyUpperLayer.authenticates());
    assert!(!BoundPq::EphemeralUnauthenticated.authenticates());
}

/// Scenario: a binding cannot be built from a `PeerId` alone. Each program
/// under `tests/ui` tries, and fails to compile: no conversion into a
/// `BoundPq`, no default one, no binding without one, no acceptance without
/// one.
#[test]
fn a_binding_cannot_be_built_from_a_peer_id_alone() {
    trybuild::TestCases::new().compile_fail("tests/ui/*.rs");
}
