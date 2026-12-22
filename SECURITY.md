# Security

## Reporting a vulnerability

Please report it privately, through GitHub's "Report a vulnerability" on this repository
(Security, then Advisories). Do not open a public issue for it.

Say what you found, how to reproduce it, and which commit you looked at. You will get an answer,
and credit in the advisory if you want it.

## What to expect from this code

- **It has not been audited.** An external audit is planned before version 1.0. Until then, do not
  rely on convesso where a failure would cause harm.
- **The cryptography is not ours.** The primitives come from the RustCrypto and dalek crates, and
  ML-KEM-768 from `mlkem-native` v2.1.0 (PQ Code Package), its portable C pinned by commit. The C
  is called only from `convesso-mlkem-native`, whose three `unsafe` calls are the whole boundary,
  behind a safe API; the core, the stream layer and the embedded driver forbid `unsafe`. The
  handshake is one Noise instance,
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, checked byte for byte against `snow`, followed by an
  upgrade with ML-KEM-768 whose bytes a second implementation fixes. See [DESIGN.md](DESIGN.md) §3.
  Its composition has not been checked by a formal model yet; one comes before version 2 is
  released, and no release is made without it.
- **The wire format is public,** in [PROTOCOL.md](PROTOCOL.md), with the test vectors that fix it.
- **What a session guarantees depends on how its peer is bound** (`BoundPq`, DESIGN.md §3). Against
  an attacker who cannot break X25519, every session authenticates its peer by its address, as
  the Noise handshake does. Against one who breaks X25519 or ML-KEM, but not both:
  - `ExpectedHash`: the session's data stays secret and comes from the peer whose static KEM key
    has the hash the application gave; nothing else is taken, and a renewal is authenticated by the
    session's own chain.
  - `VerifyUpperLayer`: the same, once the application has checked the hash the session reports
    and vouched for it. Until then the data is secret from the network, but the peer may be
    whoever holds the key reported: an application sends nothing it must keep from an impostor
    before it checks, and takes nothing it receives before then as the peer's data, only as
    material for its check. Datagrams and stream messages are delivered before the vouch as
    after. A session not vouched for within 5 seconds is closed. A renewal answered as
    an opening (`02 00 00`), which an attacker who breaks X25519 can force, must prove the static
    key the session authenticated: another key closes the session at once, at either end, before
    any of its data leaves under the new keys, and its queued datagrams are discarded rather than
    sent in a later opening. What a reliable channel still carries from that session waits, in the
    next one, for the application's vouch (PROTOCOL.md §8).
  - `EphemeralUnauthenticated`: without a secret pre-shared key of 256 bits, the data stays
    secret from a passive attacker only, recording now to break X25519 later included; an active
    attacker who breaks X25519 can sit in the middle, and nothing tells either side. While X25519
    holds, the Noise handshake still authenticates the peer by its static X25519 key.

  An attacker who breaks both X25519 and ML-KEM breaks every session.
- **What an attacker who breaks X25519 still sees.** A passive one opens what the handshake's
  keys protect: the initiator's static X25519 key in every first contact, its peer id, so who dials
  whom, and the same device recognised across sessions and networks, its caches warm or not; the
  boot and stamp of its first contacts; the decision; the upgrade's objects and states, among them a static KEM key
  when one is carried, which names its owner; and a close sent before the upgrade completes. The
  context is not sent, but a guess of it can be checked. Nothing a session carries after its
  upgrade, its data, addresses, candidates and relay frames included, is in this list. An active
  one can also forge what the handshake's keys carry: a refusal, a BUSY (honoured only between
  250 ms and 5 s, within a dial's 15 s), a close, or objects that make an upgrade fail. Each costs
  the peers a dial or a session, never a secret, and the KEM work it can cause is bounded per
  peer and in total (PROTOCOL.md §4). Packet sizes and timing are visible to anyone.
- **A vouched member holds a slot for its minimum stay.** On a profile with a fixed number of
  session slots, as a microcontroller's, a full table keeps a session the application vouched for
  against newcomers for 5 seconds from its first vouch, and a newcomer is told BUSY with when to
  come back (PROTOCOL.md §5). A member, once vouched for, can
  so delay a newcomer by up to 5 seconds a turn, counted from its first vouch: neither renewals,
  nor a renewal it forces to be answered as an opening, nor a vouch given again restart it; it gains no slot it could not otherwise have, and
  it may then be closed like any other. A BUSY is authenticated by the classical keys alone: whoever
  breaks X25519 can forge one, and an initiator honours its wait only between 250 ms and 5 s,
  within its dial's 15 s.
- **Openings can be held back by others' openings.** A responder admits a new opening only while
  its KEM budget covers the upgrades it already answers, and one source, an IPv4 address or an
  IPv6 /64, has at most an eighth of them (PROTOCOL.md §4). Beyond that, the newcomer is told BUSY
  and comes back. Whoever computes X25519 from many prefixes can so delay new openings for as long
  as it keeps opening; sessions already open, and their renewals, are not touched.
- **A relay trusts a client's key on first use.** The first static KEM key a client proves to a
  relay is the one it must prove from then on (PROTOCOL.md §6). Coming first for a `PeerId` takes
  that `PeerId`'s X25519 key, broken or stolen: on an open relay, for any `PeerId` the relay has
  never seen, or has forgotten for more than 30 days; with an allowlist, for a listed one only.
  Whoever comes first keeps it until its entry expires. An entry on probation holds the real
  client off for a few hours at most (6 after its first proof); an impostor that proves its key
  again at least 2 hours later makes its entry stable, kept 30 days after its last presence. A client beyond
  its prefix's 16 new keys an hour is served without its key kept, until a later session. A
  conflict is reported when the posing session presents its key; one that cannot open what the
  relay encapsulated to the key it holds fails silently, as a lost session does.
- **An open relay carries anyone's packets.** A relay starts only when its configuration names
  the client keys it serves, or says `open = true`. An open relay is reachable by anyone who knows
  its key, within its limits; that is the operator's choice, and not a vulnerability.

## What counts

Anything that lets someone without the right keys read, forge, replay or redirect traffic; make an
endpoint or a relay crash, hang or use memory without a bound from the network; make an endpoint
answer a stranger; or make an idle device send traffic.

A relay learns which keys use it and which pairs of keys talk. That is by design (DESIGN.md §6),
and is not a vulnerability. That a relay could read or alter what it carries would be.
