//! Decoding an upgrade state (inner type `0x0A`) on arbitrary input never
//! panics, accepts exactly three bytes with no bit outside the kinds and the
//! two flags (`PROTOCOL.md §3`) and the ephemeral object among the kinds
//! sent, and encodes back to the bytes it was read from.

#![no_main]

use convesso_core::upgrade::{HAVE_STATE, NEED_STATIC, State};
use libfuzzer_sys::fuzz_target;

/// The bits of the three kinds a side sends.
const KINDS: u8 = 0b111;

fuzz_target!(|data: &[u8]| {
    let decoded = State::decode(data);
    let well_formed = match data {
        &[sent, received, flags] => {
            sent & !KINDS == 0
                && sent & 0b001 != 0
                && received & !KINDS == 0
                && flags & !(NEED_STATIC | HAVE_STATE) == 0
        }
        _ => false,
    };
    assert_eq!(decoded.is_ok(), well_formed);
    if let Ok(state) = decoded {
        assert_eq!(state.encode().as_slice(), data);
    }
});
