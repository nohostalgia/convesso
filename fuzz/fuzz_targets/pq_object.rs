//! Decoding an upgrade object (inner type `0x09`) on arbitrary input never
//! panics, and accepts exactly a known kind followed by an object of the
//! length that kind fixes: a key of 1,184 bytes, a ciphertext of 1,088.

#![no_main]

use convesso_core::upgrade::{self, CT_LEN, EK_LEN, kind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let decoded = upgrade::decode_object(data);
    let well_formed = match data.split_first() {
        Some((
            &(kind::EPHEMERAL_KEY | kind::INITIATOR_STATIC_KEY | kind::RESPONDER_STATIC_KEY),
            object,
        )) => object.len() == EK_LEN,
        Some((
            &(kind::TO_RESPONDER_STATIC | kind::TO_EPHEMERAL | kind::TO_INITIATOR_STATIC),
            object,
        )) => object.len() == CT_LEN,
        _ => false,
    };
    assert_eq!(decoded.is_ok(), well_formed);
    if let Ok((kind, object)) = decoded {
        assert_eq!(kind, data[0]);
        assert_eq!(object, &data[1..]);
    }
});
