//! Trust on first use on two tiers (`PROTOCOL.md §6`), on the tiers
//! themselves, in virtual time: probation in memory, stable entries written,
//! the eviction order, and a flood that turns over the probation list alone.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use convesso_core::identity::PeerId;
use convesso_core::time::Instant;

use super::world::identity;
use crate::tofu::{PROBATION_FOR, PROMOTE_AFTER, Proof, STABLE_FOR, Tofu, Write};

fn peer(i: usize) -> PeerId {
    identity(1000 + i).peer_id()
}

fn at(duration: Duration) -> Instant {
    Instant::from_millis(u64::try_from(duration.as_millis()).unwrap())
}

fn ms(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn prefix(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))
}

fn writes(tofu: &mut Tofu) -> Vec<Write> {
    std::iter::from_fn(|| tofu.next_write()).collect()
}

/// A client proved at `first`, and again `PROMOTE_AFTER` later: stable.
fn stable(tofu: &mut Tofu, who: PeerId, hash: [u8; 32], first: Instant) -> Instant {
    assert_eq!(tofu.prove(who, hash, prefix(0), first), Proof::Kept);
    let again = first.saturating_add(PROMOTE_AFTER);
    assert_eq!(tofu.prove(who, hash, prefix(0), again), Proof::Kept);
    again
}

/// Scenario: a key first seen goes on probation, in memory only; proved again
/// 2 hours later it is stable, and written once.
#[test]
fn a_key_proved_two_hours_apart_becomes_stable() {
    let mut tofu = Tofu::new(100, 100, 16);
    let a = peer(1);
    assert_eq!(tofu.prove(a, [1; 32], prefix(1), ms(0)), Proof::Kept);
    assert_eq!(tofu.kept(&a, ms(0)), Some([1; 32]));
    assert_eq!(tofu.sizes(), (1, 0));
    let before = at(PROMOTE_AFTER).as_millis() - 1;
    assert_eq!(tofu.prove(a, [1; 32], prefix(1), ms(before)), Proof::Kept);
    assert!(writes(&mut tofu).is_empty(), "nothing written on probation");
    assert_eq!(
        tofu.prove(a, [1; 32], prefix(1), at(PROMOTE_AFTER)),
        Proof::Kept
    );
    assert_eq!(tofu.sizes(), (0, 1));
    assert_eq!(writes(&mut tofu), vec![Write::Remember(a, [1; 32])]);
    // Present again within the day: nothing written again.
    let later = at(PROMOTE_AFTER + Duration::from_secs(3600));
    assert_eq!(tofu.prove(a, [1; 32], prefix(1), later), Proof::Kept);
    assert!(writes(&mut tofu).is_empty());
    // A day on: its new expiry is written.
    let day = at(PROMOTE_AFTER + Duration::from_secs(24 * 3600));
    assert_eq!(tofu.prove(a, [1; 32], prefix(1), day), Proof::Kept);
    assert_eq!(writes(&mut tofu), vec![Write::Remember(a, [1; 32])]);
}

/// Scenario: an entry on probation expires and frees the `PeerId`: another
/// key is a conflict until then, and taken after.
#[test]
fn an_entry_on_probation_expires_and_frees_the_peer_id() {
    let mut tofu = Tofu::new(100, 100, 16);
    let a = peer(1);
    assert_eq!(tofu.prove(a, [1; 32], prefix(1), ms(0)), Proof::Kept);
    let before = at(PROBATION_FOR).as_millis() - 1;
    assert_eq!(
        tofu.prove(a, [2; 32], prefix(2), ms(before)),
        Proof::Conflict { kept: [1; 32] }
    );
    assert_eq!(tofu.kept(&a, ms(before)), Some([1; 32]), "the old key kept");
    tofu.sweep(at(PROBATION_FOR));
    assert_eq!(tofu.kept(&a, at(PROBATION_FOR)), None);
    assert_eq!(tofu.sizes(), (0, 0));
    assert_eq!(
        tofu.prove(a, [2; 32], prefix(2), at(PROBATION_FOR)),
        Proof::Kept
    );
    assert_eq!(tofu.kept(&a, at(PROBATION_FOR)), Some([2; 32]));
    assert!(writes(&mut tofu).is_empty());
}

/// Scenario: a conflict with a stable entry keeps the entry.
#[test]
fn a_conflict_keeps_the_stable_key() {
    let mut tofu = Tofu::new(100, 100, 16);
    let a = peer(1);
    let now = stable(&mut tofu, a, [1; 32], ms(0));
    writes(&mut tofu);
    assert_eq!(
        tofu.prove(a, [2; 32], prefix(9), now),
        Proof::Conflict { kept: [1; 32] }
    );
    assert_eq!(tofu.kept(&a, now), Some([1; 32]));
    assert!(writes(&mut tofu).is_empty());
}

/// Scenario: a flood of random keys evicts no stable entry and persists
/// nothing. Ten stable clients; then 600 keys first seen, from 60 prefixes,
/// into a probation list of 50: the list turns over, the stable entries
/// stay, and nothing is written.
#[test]
fn a_flood_of_random_keys_evicts_no_stable_entry_and_persists_nothing() {
    let mut tofu = Tofu::new(50, 10, 16);
    let members: Vec<PeerId> = (0..10).map(peer).collect();
    let mut now = ms(0);
    for (i, member) in members.iter().enumerate() {
        now = stable(&mut tofu, *member, [u8::try_from(i).unwrap(); 32], ms(0));
    }
    writes(&mut tofu);
    for i in 0..600u32 {
        let stranger = peer(100 + usize::try_from(i).unwrap());
        let mut hash = [0xAA; 32];
        hash[..4].copy_from_slice(&i.to_le_bytes());
        tofu.prove(stranger, hash, prefix(i % 60), now);
        now = now.saturating_add(Duration::from_millis(10));
        tofu.sweep(now);
    }
    assert_eq!(
        tofu.sizes(),
        (50, 10),
        "the probation list full, every member kept"
    );
    for (i, member) in members.iter().enumerate() {
        assert_eq!(tofu.kept(member, now), Some([u8::try_from(i).unwrap(); 32]));
    }
    assert!(writes(&mut tofu).is_empty(), "nothing written");
}

/// Scenario: one prefix puts 16 keys first seen on probation an hour; the
/// clients beyond are served unrecorded, and taken once it has room again.
#[test]
fn a_prefix_puts_sixteen_new_keys_an_hour_on_probation() {
    let mut tofu = Tofu::new(1000, 100, 16);
    let proofs: Vec<Proof> = (0..20)
        .map(|i| tofu.prove(peer(i), [7; 32], prefix(1), ms(0)))
        .collect();
    assert!(proofs[..16].iter().all(|proof| *proof == Proof::Kept));
    assert!(proofs[16..].iter().all(|proof| *proof == Proof::Unrecorded));
    assert_eq!(tofu.kept(&peer(16), ms(0)), None);
    // Another prefix is not held back.
    assert_eq!(tofu.prove(peer(30), [7; 32], prefix(2), ms(0)), Proof::Kept);
    // One more an hour / 16 later.
    assert_eq!(
        tofu.prove(peer(16), [7; 32], prefix(1), ms(224_999)),
        Proof::Unrecorded
    );
    assert_eq!(
        tofu.prove(peer(16), [7; 32], prefix(1), ms(225_000)),
        Proof::Kept
    );
    assert_eq!(
        tofu.prove(peer(17), [7; 32], prefix(1), ms(225_000)),
        Proof::Unrecorded
    );
}

/// Scenario: a stable entry is kept 30 days from the last presence, then
/// forgotten, and the driver told.
#[test]
fn a_stable_entry_expires_thirty_days_after_its_last_presence() {
    let mut tofu = Tofu::new(100, 100, 16);
    let a = peer(1);
    let last = stable(&mut tofu, a, [1; 32], ms(0));
    writes(&mut tofu);
    let end = last.saturating_add(STABLE_FOR);
    assert_eq!(tofu.kept(&a, ms(end.as_millis() - 1)), Some([1; 32]));
    tofu.sweep(end);
    assert_eq!(tofu.kept(&a, end), None);
    assert_eq!(writes(&mut tofu), vec![Write::Forget(a)]);
}

/// Scenario: the stable list full, an expired entry makes room first, then
/// the least recently present, each forgotten on the driver too.
#[test]
fn a_full_stable_list_drops_the_expired_then_the_least_recently_present() {
    let mut tofu = Tofu::new(100, 2, 16);
    let (a, b, c, d) = (peer(1), peer(2), peer(3), peer(4));
    stable(&mut tofu, a, [1; 32], ms(0));
    let b_at = stable(&mut tofu, b, [2; 32], at(STABLE_FOR / 2));
    writes(&mut tofu);
    // A's 30 days are over, B's are not: C takes A's place.
    let late = at(STABLE_FOR + PROMOTE_AFTER + Duration::from_secs(1));
    let c_first = at(STABLE_FOR + Duration::from_secs(1));
    assert_eq!(tofu.prove(c, [3; 32], prefix(3), c_first), Proof::Kept);
    assert_eq!(tofu.prove(c, [3; 32], prefix(3), late), Proof::Kept);
    assert_eq!(
        writes(&mut tofu),
        vec![Write::Forget(a), Write::Remember(c, [3; 32])]
    );
    assert_eq!(tofu.kept(&b, late), Some([2; 32]));
    // None expired: D takes the place of B, the least recently present.
    assert!(late < b_at.saturating_add(STABLE_FOR));
    let d_first = late.saturating_add(Duration::from_secs(1));
    let d_late = d_first.saturating_add(PROMOTE_AFTER);
    assert_eq!(tofu.prove(d, [4; 32], prefix(4), d_first), Proof::Kept);
    assert_eq!(tofu.prove(d, [4; 32], prefix(4), d_late), Proof::Kept);
    assert_eq!(
        writes(&mut tofu),
        vec![Write::Forget(b), Write::Remember(d, [4; 32])]
    );
    assert_eq!(tofu.kept(&c, d_late), Some([3; 32]));
}

/// Scenario: an entry given back at start keeps its age: kept until 30 days
/// after the presence written, and one older forgotten.
#[test]
fn a_restored_entry_keeps_its_age() {
    let mut tofu = Tofu::new(100, 100, 16);
    let (a, b) = (peer(1), peer(2));
    let ten_days = Duration::from_secs(10 * 24 * 3600);
    tofu.restore(a, [1; 32], ten_days, ms(0));
    tofu.restore(b, [2; 32], STABLE_FOR, ms(0));
    assert_eq!(writes(&mut tofu), vec![Write::Forget(b)]);
    assert_eq!(tofu.kept(&b, ms(0)), None);
    let end = at(STABLE_FOR - ten_days);
    assert_eq!(tofu.kept(&a, ms(end.as_millis() - 1)), Some([1; 32]));
    assert_eq!(tofu.kept(&a, end), None);
    assert_eq!(
        tofu.prove(a, [9; 32], prefix(1), ms(0)),
        Proof::Conflict { kept: [1; 32] }
    );
}
