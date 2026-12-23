//! The driver's bridge to the core's admission: a context it does not hold is
//! refused, never served by default.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

extern crate std;

use core::sync::atomic::{AtomicUsize, Ordering};
use std::boxed::Box;

use convesso_core::handshake::RefusalCode;
use convesso_core::storage::{Empty, Mcu};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;

use super::*;

type Held = Contexts<'static, NoopRawMutex, Mcu>;

/// How many times the application's policy was asked.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// An application's policy that admits everyone, and counts each question.
struct Counting;

impl Admission for Counting {
    fn admit(&mut self, _peer: &PeerId, _context: &[u8]) -> Decision {
        ASKED.fetch_add(1, Ordering::Relaxed);
        Decision::Accept {
            psk: None,
            pq: BoundPq::EphemeralUnauthenticated,
        }
    }

    fn psk(&mut self, _peer: &PeerId, _context: &[u8]) -> Option<Psk> {
        ASKED.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn pq(&mut self, _peer: &PeerId, _context: &[u8]) -> BoundPq {
        ASKED.fetch_add(1, Ordering::Relaxed);
        BoundPq::EphemeralUnauthenticated
    }
}

fn peer() -> PeerId {
    let mut key = [0u8; 32];
    key[0] = 9;
    PeerId::from_static(key).unwrap()
}

fn name(context: &[u8]) -> Name {
    Name::new(context).unwrap()
}

/// Scenario: the driver's table holds a context with the application's
/// policy and one open to everyone; a first contact for a context it does not
/// hold, named or empty (the name of a free slot), is refused, given no
/// pre-shared key and no binding but a key no one holds, and the policy is
/// never asked. The contexts it holds are answered as their access says.
#[test]
fn a_context_the_driver_does_not_hold_is_refused() {
    let mut table: Held = <Held as Table<Name, Open<'static, NoopRawMutex>>>::EMPTY;
    let policy: &'static mut (dyn Admission + Send) = Box::leak(Box::new(Counting));
    let served = Open {
        policy: Some(policy),
        ..<Open<'static, NoopRawMutex> as Empty>::EMPTY
    };
    let everyone = Open {
        pq: Maybe::Some(BoundPq::EphemeralUnauthenticated),
        ..<Open<'static, NoopRawMutex> as Empty>::EMPTY
    };
    assert!(table.insert(name(b"served"), served).is_ok());
    assert!(table.insert(name(b"everyone"), everyone).is_ok());
    let mut policies = Policies::<NoopRawMutex, Mcu>(&mut table);
    let peer = peer();
    for context in [&b"unserved"[..], &b""[..]] {
        assert_eq!(
            policies.admit(&peer, context),
            Decision::Refuse {
                code: RefusalCode::CAPACITY_EXHAUSTED,
                psk: None
            },
            "{context:?}"
        );
        assert_eq!(policies.psk(&peer, context), None, "{context:?}");
        assert_eq!(policies.pq(&peer, context), NO_KEY, "{context:?}");
    }
    assert_eq!(
        ASKED.load(Ordering::Relaxed),
        0,
        "the policy is never asked"
    );
    let accept = Decision::Accept {
        psk: None,
        pq: BoundPq::EphemeralUnauthenticated,
    };
    assert_eq!(policies.admit(&peer, b"served"), accept);
    assert_eq!(ASKED.load(Ordering::Relaxed), 1);
    assert_eq!(policies.admit(&peer, b"everyone"), accept);
    assert_eq!(
        policies.pq(&peer, b"everyone"),
        BoundPq::EphemeralUnauthenticated
    );
}
