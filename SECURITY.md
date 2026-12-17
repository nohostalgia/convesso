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
  the handshake is one Noise instance, `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, checked byte for
  byte against `snow`. See [DESIGN.md](DESIGN.md) §3.
- **The wire format is public,** in [PROTOCOL.md](PROTOCOL.md), with the test vectors that fix it.
- **Early data is weaker than data in a session.** A datagram an application lets travel in a
  first contact is authenticated, and handed over only from a fresh first contact; but it can be
  replayed to a responder that no longer remembers its sender, and loses its secrecy if the
  responder's key is ever stolen. It arrives marked unconfirmed. A context carries none unless the
  application declares it (DESIGN.md §3).
- **A vouched member holds a slot for its minimum stay.** On a full session table, a session the
  application vouched for keeps its slot against newcomers for 5 seconds from its first vouch, and
  a newcomer is told BUSY with when to come back (PROTOCOL.md §5). A member, once vouched for, can
  so delay a newcomer by up to 5 seconds a turn; it gains no slot it could not otherwise have, and
  it may then be closed like any other. A BUSY is authenticated by the classical keys alone: whoever
  breaks X25519 can forge one, and an initiator honours its wait only between 250 ms and 5 s,
  within its dial's 15 s.
- **Openings can be held back by others' openings.** A responder admits a new opening only while
  its KEM budget covers the upgrades it already answers, and one source, an IPv4 address or an
  IPv6 /64, has at most an eighth of them (PROTOCOL.md §4). Beyond that, the newcomer is told BUSY
  and comes back. Whoever computes X25519 from many prefixes can so delay new openings for as long
  as it keeps opening; sessions already open, and their renewals, are not touched.
- **A relay trusts a client's key on first use.** The first static KEM key a client proves to a
  relay is the one it must prove from then on (PROTOCOL.md §6). Whoever comes first for a
  `PeerId` the relay has never seen, or has forgotten (6 hours after a single visit, 30 days
  after the last presence of a stable client), keeps it until its entry expires. A client beyond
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
