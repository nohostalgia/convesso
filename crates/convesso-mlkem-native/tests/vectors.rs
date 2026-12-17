//! ML-KEM-768 against its vectors, on the host: NIST's ACVP sample
//! (`fips203-acvp-768.json`) and convesso's own (`pq-v2.json`), both in
//! `convesso-core/vectors/`. The embedded targets run `pq-v2.json`'s under
//! QEMU (`firmware/src/bin/vectors.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use convesso_mlkem_native::{
    CIPHERTEXT_LEN, DECAPSULATION_KEY_LEN, ENCAPSULATION_KEY_LEN, Refused, SHARED_SECRET_LEN, dec,
    enc_derand, keygen_derand,
};
use serde_json::Value;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn acvp() -> Value {
    json(include_str!(
        "../../convesso-core/vectors/fips203-acvp-768.json"
    ))
}

fn pq() -> Value {
    json(include_str!("../../convesso-core/vectors/pq-v2.json"))
}

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    let text = value.as_str().unwrap();
    let all: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    all.try_into().unwrap()
}

fn keygen(d: &Value, z: &Value) -> ([u8; ENCAPSULATION_KEY_LEN], [u8; DECAPSULATION_KEY_LEN]) {
    let mut seed = [0; 64];
    seed[..32].copy_from_slice(&bytes::<32>(d));
    seed[32..].copy_from_slice(&bytes::<32>(z));
    keygen_from(&seed)
}

fn keygen_from(seed: &[u8; 64]) -> ([u8; ENCAPSULATION_KEY_LEN], [u8; DECAPSULATION_KEY_LEN]) {
    let mut ek = [0; ENCAPSULATION_KEY_LEN];
    let mut dk = [0; DECAPSULATION_KEY_LEN];
    keygen_derand(seed, &mut ek, &mut dk).unwrap();
    (ek, dk)
}

fn encaps(
    ek: &[u8; ENCAPSULATION_KEY_LEN],
    coins: &[u8; 32],
) -> Result<([u8; CIPHERTEXT_LEN], [u8; SHARED_SECRET_LEN]), Refused> {
    let mut ct = [0; CIPHERTEXT_LEN];
    let mut ss = [0; SHARED_SECRET_LEN];
    enc_derand(ek, coins, &mut ct, &mut ss).map(|()| (ct, ss))
}

fn decaps(
    dk: &[u8; DECAPSULATION_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
) -> Result<[u8; SHARED_SECRET_LEN], Refused> {
    let mut ss = [0; SHARED_SECRET_LEN];
    dec(dk, ct, &mut ss).map(|()| ss)
}

/// Scenario: every ACVP case: key generation, encapsulation, decapsulation
/// (the implicit rejection included), and the encapsulation key check, a key
/// that fails it refused by the encapsulation.
#[test]
fn the_acvp_sample_passes() {
    let acvp = acvp();
    let mut checked = 0;
    for case in acvp["keyGen"].as_array().unwrap() {
        let (ek, dk) = keygen(&case["d"], &case["z"]);
        assert_eq!(ek, bytes(&case["ek"]), "keyGen tcId {}", case["tcId"]);
        assert_eq!(dk, bytes(&case["dk"]), "keyGen tcId {}", case["tcId"]);
        checked += 1;
    }
    for case in acvp["encapsulation"].as_array().unwrap() {
        let (ct, ss) = encaps(&bytes(&case["ek"]), &bytes(&case["m"])).unwrap();
        assert_eq!(ct, bytes(&case["c"]), "encapsulation tcId {}", case["tcId"]);
        assert_eq!(ss, bytes(&case["k"]), "encapsulation tcId {}", case["tcId"]);
        checked += 1;
    }
    for case in acvp["decapsulation"].as_array().unwrap() {
        let ss = decaps(&bytes(&case["dk"]), &bytes(&case["c"])).unwrap();
        assert_eq!(ss, bytes(&case["k"]), "decapsulation tcId {}", case["tcId"]);
        checked += 1;
    }
    for case in acvp["encapsulationKeyCheck"].as_array().unwrap() {
        let passed = encaps(&bytes(&case["ek"]), &[0; 32]);
        if case["testPassed"].as_bool().unwrap() {
            assert!(
                passed.is_ok(),
                "encapsulationKeyCheck tcId {}",
                case["tcId"]
            );
        } else {
            assert_eq!(
                passed,
                Err(Refused),
                "encapsulationKeyCheck tcId {}",
                case["tcId"]
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 20);
}

/// Scenario: convesso's ML-KEM vectors: the keys of each seed, the
/// ciphertext and secret of each pair of coins, the decapsulation back to the
/// same secret, and the implicit rejection's secret for the ciphertext with
/// its first byte changed in one bit.
#[test]
fn the_pq_v2_vectors_pass() {
    let pq = pq();
    let cases = pq["mlkem768"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let (ek, dk) = keygen(&case["d"], &case["z"]);
        assert_eq!(ek, bytes(&case["ek"]), "case {}", case["case"]);
        assert_eq!(dk, bytes(&case["dk"]), "case {}", case["case"]);
        let (ct, ss) = encaps(&ek, &bytes(&case["coins"])).unwrap();
        assert_eq!(ct, bytes(&case["ct"]), "case {}", case["case"]);
        assert_eq!(ss, bytes(&case["shared_secret"]), "case {}", case["case"]);
        assert_eq!(decaps(&dk, &ct).unwrap(), ss, "case {}", case["case"]);
        let mut changed = ct;
        changed[0] ^= 1;
        assert_eq!(
            decaps(&dk, &changed).unwrap(),
            bytes(&case["rejected_shared_secret"]),
            "case {}",
            case["case"]
        );
    }
}

/// Scenario: the upgrade's secrets in every transcript of `pq-v2.json`: the
/// ephemeral one, and the one to each static key the transcript uses, from
/// the seeds and coins it names.
#[test]
fn the_transcripts_secrets_are_reproduced() {
    let pq = pq();
    for case in pq["transcripts"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let secrets = &case["shared_secrets"];
        let mut expected = vec![("ephemeral", "kem_ephemeral_seed", "coins_eph")];
        if case["static_r"].as_bool().unwrap() {
            expected.push(("to_responder_static", "kem_static_r_seed", "coins_static_r"));
        }
        if case["static_i"].as_bool().unwrap() {
            expected.push(("to_initiator_static", "kem_static_i_seed", "coins_static_i"));
        }
        for (secret, seed, coins) in expected {
            let (ek, dk) = keygen_from(&bytes(&case[seed]));
            let (ct, ss) = encaps(&ek, &bytes(&case[coins])).unwrap();
            assert_eq!(ss, bytes(&secrets[secret]), "{name}: {secret}");
            assert_eq!(decaps(&dk, &ct).unwrap(), ss, "{name}: {secret}");
        }
    }
}

/// Scenario: a ciphertext changed in one bit gives the implicit rejection's
/// secret, the same each time and not the sender's; a decapsulation key whose
/// hash of the encapsulation key is wrong is refused, with no secret.
#[test]
fn a_changed_ciphertext_is_rejected_implicitly_and_a_changed_key_refused() {
    let (ek, dk) = keygen_from(&[7; 64]);
    let (ct, ss) = encaps(&ek, &[9; 32]).unwrap();

    let mut changed = ct;
    changed[0] ^= 1;
    let rejected = decaps(&dk, &changed).unwrap();
    assert_ne!(rejected, ss);
    assert_eq!(decaps(&dk, &changed).unwrap(), rejected);

    // H(ek) sits at 1152 + 1184 in the decapsulation key.
    let mut wrong = dk;
    wrong[1152 + 1184] ^= 1;
    let mut out = [0xaa; SHARED_SECRET_LEN];
    assert_eq!(dec(&wrong, &ct, &mut out), Err(Refused));
    assert_eq!(out, [0; SHARED_SECRET_LEN]);
}

/// Scenario: an encapsulation key with a coefficient not below q is refused,
/// and the outputs are zero.
#[test]
fn a_key_out_of_range_is_refused() {
    let (mut ek, _) = keygen_from(&[3; 64]);
    // The first coefficient: the low 12 bits of the first two bytes, 4095.
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    let mut ct = [0xaa; CIPHERTEXT_LEN];
    let mut ss = [0xaa; SHARED_SECRET_LEN];
    assert_eq!(enc_derand(&ek, &[1; 32], &mut ct, &mut ss), Err(Refused));
    assert_eq!(ct, [0; CIPHERTEXT_LEN]);
    assert_eq!(ss, [0; SHARED_SECRET_LEN]);
}
