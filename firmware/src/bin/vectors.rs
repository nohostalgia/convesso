//! Runs the official vectors of convesso's primitives on an embedded target,
//! under QEMU, and exits with 0 when every vector passes and 1 otherwise. The
//! failure, or the count of vectors checked, is printed through semihosting.

#![no_std]
#![no_main]

use semihosting::{println, process};

#[cfg(target_arch = "arm")]
use cortex_m_rt::entry;
#[cfg(target_arch = "riscv32")]
use riscv_rt::entry;

#[path = "../exchange.rs"]
mod exchange;
#[path = "../handshake.rs"]
mod handshake;
#[path = "../mlkem_vectors.rs"]
#[rustfmt::skip]
mod mlkem_vectors;
#[path = "../relay.rs"]
mod relay;
#[path = "../relay_vectors.rs"]
#[rustfmt::skip]
mod relay_vectors;
#[path = "../stream_vectors.rs"]
#[rustfmt::skip]
mod stream_vectors;

/// The stream frame vectors (`stream-v1.json`): every frame decodes and
/// encodes back to its bytes, every malformed one is refused. Returns how
/// many were checked.
fn stream_vectors() -> Result<usize, &'static str> {
    use convesso_stream::frame::{Ack, Data, MAX_DATA_LEN};

    let mut checked = 0;
    let mut out = [0u8; MAX_DATA_LEN];
    for bytes in stream_vectors::DATA {
        let frame = Data::decode(bytes).map_err(|_| "a stream data vector did not decode")?;
        let len = frame
            .encode(&mut out)
            .map_err(|_| "a stream data frame did not encode")?;
        if out.get(..len) != Some(*bytes) {
            return Err("a stream data frame encoded to other bytes");
        }
        checked += 1;
    }
    for bytes in stream_vectors::ACKS {
        let frame = Ack::decode(bytes).map_err(|_| "a stream acknowledgement did not decode")?;
        let len = frame
            .encode(&mut out)
            .map_err(|_| "a stream acknowledgement did not encode")?;
        if out.get(..len) != Some(*bytes) {
            return Err("a stream acknowledgement encoded to other bytes");
        }
        checked += 1;
    }
    for bytes in stream_vectors::MALFORMED_DATA {
        if Data::decode(bytes).is_ok() {
            return Err("a malformed stream data frame decoded");
        }
        checked += 1;
    }
    for bytes in stream_vectors::MALFORMED_ACKS {
        if Ack::decode(bytes).is_ok() {
            return Err("a malformed stream acknowledgement decoded");
        }
        checked += 1;
    }
    Ok(checked)
}

/// The ML-KEM-768 vectors (`pq-v2.json`) through mlkem-native as built for
/// this target: the keys of each seed, the ciphertext and secret of each
/// pair of coins, the decapsulation back to that secret, the implicit
/// rejection's secret for a changed ciphertext; and a key out of range
/// refused. Returns how many were checked.
fn mlkem_vectors() -> Result<usize, &'static str> {
    use convesso_mlkem_native::{
        CIPHERTEXT_LEN, DECAPSULATION_KEY_LEN, ENCAPSULATION_KEY_LEN, Refused, SHARED_SECRET_LEN,
        dec, enc_derand, keygen_derand,
    };

    let mut checked = 0;
    let mut ek = [0u8; ENCAPSULATION_KEY_LEN];
    let mut dk = [0u8; DECAPSULATION_KEY_LEN];
    let mut ct = [0u8; CIPHERTEXT_LEN];
    let mut ss = [0u8; SHARED_SECRET_LEN];
    let mut back = [0u8; SHARED_SECRET_LEN];
    for case in mlkem_vectors::CASES {
        let seed = case
            .seed
            .try_into()
            .map_err(|_| "an ML-KEM seed of another length")?;
        let coins = case
            .coins
            .try_into()
            .map_err(|_| "ML-KEM coins of another length")?;
        keygen_derand(seed, &mut ek, &mut dk).map_err(|_| "ML-KEM key generation failed")?;
        if ek[..] != *case.ek || dk[..] != *case.dk {
            return Err("ML-KEM generated other keys");
        }
        enc_derand(&ek, coins, &mut ct, &mut ss).map_err(|_| "ML-KEM refused its own key")?;
        if ct[..] != *case.ct || ss[..] != *case.shared_secret {
            return Err("ML-KEM encapsulated to another ciphertext or secret");
        }
        dec(&dk, &ct, &mut back).map_err(|_| "ML-KEM refused its own decapsulation key")?;
        if back != ss {
            return Err("ML-KEM decapsulated another secret");
        }
        if let Some(first) = ct.first_mut() {
            *first ^= 1;
        }
        dec(&dk, &ct, &mut back).map_err(|_| "ML-KEM refused its own decapsulation key")?;
        if back[..] != *case.rejected_shared_secret {
            return Err("ML-KEM's implicit rejection gave another secret");
        }
        checked += 1;
    }
    // The first coefficient of the last key set to 4095, not below q.
    let [first, second, ..] = &mut ek;
    *first = 0xff;
    *second |= 0x0f;
    if enc_derand(&ek, &[1; 32], &mut ct, &mut ss) != Err(Refused) {
        return Err("ML-KEM encapsulated to a key out of range");
    }
    Ok(checked + 1)
}

/// The relay frame and TCP framing vectors (`relay-v1.json`): every frame
/// decodes and encodes back to its bytes, every malformed one is refused, and
/// every stream yields its packets. Returns how many were checked.
fn relay_vectors() -> Result<usize, &'static str> {
    use convesso_core::relay::framing::{Deframed, Deframer};
    use convesso_core::relay::{decode, encode};

    let mut checked = 0;
    for bytes in relay_vectors::FRAMES {
        let frame = decode(bytes).map_err(|_| "a relay frame vector did not decode")?;
        let mut out = [0u8; 1500];
        let len = encode(&frame, &mut out).map_err(|_| "a relay frame did not encode")?;
        if out.get(..len) != Some(*bytes) {
            return Err("a relay frame encoded to other bytes");
        }
        checked += 1;
    }
    for bytes in relay_vectors::MALFORMED {
        if decode(bytes).is_ok() {
            return Err("a malformed relay frame decoded");
        }
        checked += 1;
    }
    for stream in relay_vectors::STREAMS {
        let mut deframer = Deframer::default();
        let (mut at, mut packets, mut keepalives, mut closed) = (0, 0, 0, false);
        loop {
            let (used, result) = deframer.feed(stream.bytes.get(at..).unwrap_or_default());
            at += used;
            match result {
                Deframed::NeedMore => break,
                Deframed::KeepAlive => keepalives += 1,
                Deframed::Packet(packet) => {
                    if stream.packets.get(packets) != Some(&packet) {
                        return Err("a stream yielded another packet");
                    }
                    packets += 1;
                }
                Deframed::Closed(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if packets != stream.packets.len()
            || keepalives != stream.keepalives
            || closed != stream.closed
        {
            return Err("a stream did not frame as its vector says");
        }
        checked += 1;
    }
    Ok(checked)
}

#[entry]
fn main() -> ! {
    if let Err(failure) = relay_vectors()
        .and_then(|_| stream_vectors())
        .and_then(|_| mlkem_vectors())
    {
        println!("FAIL: {}", failure);
        process::exit(1)
    }
    match convesso_vectors::run_all() {
        Ok(checked)
            if handshake::run()
                && handshake::under_load()
                && handshake::endpoints()
                && relay::client() =>
        {
            println!(
                "ok: {} vectors, {} relay vectors, {} stream vectors, {} ML-KEM vectors, a complete handshake, a cookie under load, two endpoints upgraded, and a client upgraded through a relay pinned by its KEM key",
                checked,
                relay_vectors().unwrap_or(0),
                stream_vectors().unwrap_or(0),
                mlkem_vectors().unwrap_or(0)
            );
            process::exit(0)
        }
        Ok(_) => {
            println!(
                "FAIL: the handshake, the cookie under load, the endpoints, or the relay client"
            );
            process::exit(1)
        }
        Err(failure) => {
            println!("FAIL: {}", failure);
            process::exit(1)
        }
    }
}
