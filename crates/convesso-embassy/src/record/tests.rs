//! The provisioning record against `vectors/identity.json`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;

use std::vec::Vec;

use proptest::prelude::*;
use serde_json::Value;

use super::*;

fn hex32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    (0..32)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn keys() -> Vec<([u8; 32], [u8; 32])> {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../convesso-core/vectors/identity.json")).unwrap();
    vectors["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| (hex32(&key["x25519_scalar"]), hex32(&key["address"])))
        .collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The record of each key of `identity.json` is its scalar, then its
/// address, then the ML-KEM seed and its key, and gives that key's identity.
#[test]
fn each_key_of_the_vectors_gives_its_identity() {
    for (scalar, address) in keys() {
        let mut record = [0u8; RECORD_LEN];
        record[..32].copy_from_slice(&scalar);
        record[32..64].copy_from_slice(&address);
        let identity = identity(&record).unwrap();
        assert_eq!(identity.address().as_bytes(), &address);
        let written = write(&scalar, identity.address(), &[9; 64]).unwrap();
        assert_eq!(written[..64], record[..64]);
        assert_eq!(written[64..128], [9; 64]);
    }
}

/// The record's ML-KEM key is the vectors' for their seeds: the key the tool
/// derives is the one FIPS 203 gives, and the hash the device publishes is
/// the vectors'.
#[test]
fn the_records_kem_key_is_the_vectors() {
    let pq: Value =
        serde_json::from_str(include_str!("../../../convesso-core/vectors/pq-v2.json")).unwrap();
    let (scalar, address) = keys()[0];
    let address = Address::parse(address).unwrap();
    let mut hashed = 0;
    for case in pq["mlkem768"].as_array().unwrap() {
        let seed: [u8; 64] = [bytes(&case["d"]), bytes(&case["z"])]
            .concat()
            .try_into()
            .unwrap();
        let record = write(&scalar, &address, &seed).unwrap();
        assert_eq!(record[128..], bytes(&case["ek"])[..]);
        let key = pq_key(&record);
        assert_eq!(key.encapsulation_key()[..], bytes(&case["ek"])[..]);
        for vector in pq["pq_key_hash"].as_array().unwrap() {
            if vector["ek"] == case["ek"] && vector["alg_id"] == 1 {
                assert_eq!(key.pq_key_hash()[..], bytes(&vector["hash"])[..]);
                hashed += 1;
            }
        }
    }
    assert_eq!(hashed, 3);
}

/// Scenario: a record that does not match is refused.
#[test]
fn a_record_of_two_keys_is_refused() {
    let keys = keys();
    let mut record = [0u8; RECORD_LEN];
    record[..32].copy_from_slice(&keys[0].0);
    record[32..64].copy_from_slice(&keys[1].1);
    assert!(matches!(identity(&record), Err(InvalidRecord)));
}

proptest! {
    /// Any 64 bytes of identity are accepted or refused, never a panic.
    #[test]
    fn any_record_is_read_without_panic(bytes in proptest::collection::vec(any::<u8>(), 64)) {
        let mut record = [0u8; RECORD_LEN];
        record[..64].copy_from_slice(&bytes);
        let _ = identity(&record);
        let _ = pq_key(&record);
    }
}
