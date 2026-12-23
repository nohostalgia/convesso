# Protocol

The bytes convesso puts on the wire, in version 2. The code cites these sections as
`PROTOCOL.md §3`; the numbers stay stable because they are cited. The reasons behind the choices
are in [DESIGN.md](DESIGN.md).

Conventions:
- every multi-byte integer is little-endian;
- a table gives a packet from its first byte, with offsets and lengths in bytes;
- each section names the file of test vectors that fixes its bytes (§9). The vectors, not this
  text, are the reference: where they disagree, this document is wrong.

## 1. Every packet

**Byte 0 is the version**, in every packet of every version:

| Byte 0 | Meaning |
|---|---|
| `0x00` | the "version not supported" message, below |
| `0x01` to `0xFE` | a protocol version; this document describes `0x02` |
| `0xFF` | reserved, never sent |

An empty packet, or one that starts with `0xFF`, is dropped without an answer.

**A first contact** is the packet that opens a handshake. In every version it is at least 33 bytes
and ends with two 16-byte fields, `mac1` then `mac2`.

**`mac1` proves that the sender knows whom it is writing to.** With `A` the responder's 32-byte
address and `P` the packet of length `n`:

```text
key  = BLAKE2s-256("convesso-mac1" || A)
mac1 = BLAKE2s(key, 16 bytes)(P[0 .. n-32])
```

`"convesso-mac1"` is the 13 ASCII bytes `63 6f 6e 76 65 73 73 6f 2d 6d 61 63 31`. A responder
checks `mac1` first, in constant time. A packet whose `mac1` is wrong gets no answer and leaves no
state, so a sender that does not know an endpoint's address gets no answer from it.

**An unknown version is refused, not ignored.** A packet of a version the responder does not
speak, with a valid `mac1`, is answered with:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | `0x00` |
| 1 | 1 | `k`, how many versions follow, 1 to 15 |
| 2 | `k` | the versions spoken, strictly increasing |
| `2 + k` | 16 | the `mac1` of the packet being answered |

The answer is never longer than the packet it answers. An initiator acts on it only when the
echoed `mac1` is one it sent and is waiting on. Anyone who saw that packet can send such an answer,
so it ends nothing: the initiator records the peer's versions and goes on with its dial. An
authenticated response that comes completes the dial as usual; a dial that gives up without one
reports the peer's versions, instead of no response. It never retries with another version by
itself.

**Version 1 is retired.** An endpoint speaks version 2 alone. A version 1 first contact with a
valid `mac1` is answered with the message above, listing version 2, and any other packet of
version 1 is dropped without an answer: a version 1 peer learns why it cannot connect.

Vectors: `wire-format.json`.

## 2. Identities

- **An address** is a 32-byte Ed25519 public key. It is what an application is given to reach a
  peer.
- **A peer id** is the X25519 public key converted from the address: the Montgomery
  `u = (1 + y) / (1 − y) mod 2^255 − 19` of the point the address encodes, as 32 bytes. It is what
  the handshake authenticates, and what an application admits, refuses and compares.
- The secret key is the X25519 scalar of the same Ed25519 key (RFC 8032 §5.1.5). It never signs.

An address is refused when its encoding is not canonical, is not a point of the curve, has small
order, or lies outside the prime-order subgroup. A static key received in a handshake is accepted
only in its one canonical form, for the same reason: each private key has exactly one peer id.

Vectors: `identity.json`.

## 3. The handshake

Version 2 runs `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (Noise, revision 34), with the responder's
peer id as the pre-message, then an upgrade with ML-KEM-768 (below). Until the upgrade completes,
the keys of the handshake carry nothing but the upgrade.

**The prologue** binds the handshake to an application's *context*, a name of 0 to 32 bytes that
both sides must use, and to the first contact's type:

```text
"convesso" (8 bytes: 63 6f 6e 76 65 73 73 6f) || 0x02 || type (1 byte) || L (1 byte) || context (L bytes)
```

`type` is byte 1 of the first contact (`0x01` or `0x06`). A first contact whose type was
changed on the way does not decrypt: `mac1`, which anyone who knows the responder's address can
compute, does not protect it.

The pre-shared key is the one the application holds for the peer, or 32 zero bytes; a renewal's
is chained to the session's resumption secret (below).

**The first contact** is exactly 154 bytes:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | `0x02`, the version |
| 1 | 1 | `0x01`, an opening; `0x06`, a renewal |
| 2 | 8 | the initiator's index |
| 10 | 32 | the initiator's ephemeral public key |
| 42 | 48 | the initiator's static public key, encrypted |
| 90 | 32 | the freshness, encrypted, and its tag |
| 122 | 16 | `mac1` (§1) |
| 138 | 16 | `mac2` (§4), or zeros |

**Freshness.** The Noise payload of every first contact is these 16 bytes:

| Offset | Length | Content |
|---|---|---|
| 0 | 8 | the *boot*, little-endian: with its top bit set, an ordered epoch in its low 63 bits; with it clear, a random boot id |
| 8 | 8 | the *stamp*, little-endian: `max(now_ms × 1024, previous stamp + 1)`, rising at every first contact |

An endpoint takes its boot when it starts: an epoch greater at each start of the same identity,
such as the Unix time in milliseconds, or, when it has none to give, a random boot id. A responder
remembers, for each peer it admitted, the newest ordered `(epoch, stamp)` and the newest stamp of
the two random boots seen last, in a table bounded by its configuration. A first contact is
*fresh* when its boot and stamp are above what is remembered, when its random boot is not
remembered, or when nothing is remembered of the peer; it then updates the record. Freshness is
judged after admission, and a stale first contact is answered as a fresh one would be, so that no
clock or epoch ever refuses a connection. A stale first contact has no effect before its
handshake is confirmed: its pending result never displaces a fresh one, and through the relay it
wakes nobody (§6). A responder that restarted, or that forgot
the peer, takes its next first contact as fresh.

**Indices.** An index is 8 bytes, little-endian, chosen by the side that receives under it; its
peer only echoes it. Each side makes its indices so that it recognises them later, after a restart
too, without keeping anything: 4 random bytes, then the first 4 bytes of keyed BLAKE2s-256 of them
under a key derived once from its own X25519 scalar, as keyed BLAKE2s-256 of the 14 bytes
`convesso-index` under the scalar. That label never travels, and the tag tells nothing of the
identity or of other sessions. A random index passes as one's own once in 2^32 (§5).

**Opening or renewal.** The initiator says which: a renewal (`0x06`) renews keys it still holds
for the peer in the context, and every other first contact opens a session. The type byte is
outside the Noise message; `mac1` covers it, and the prologue binds it.

**A first contact carries no data.** Its Noise payload is the freshness alone: one whose payload
decrypts to anything else is dropped in silence, as is a packet of type `0x05` (version 1's first
contact with a payload). Under threat B (`DESIGN.md §3`) nothing travels under keys that X25519
alone protects. A datagram that starts a dial waits in the session's queue, and leaves under the
keys the upgrade derives (§5).

**The response** is exactly 69 bytes:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | `0x02`, the version |
| 1 | 1 | `0x02`, response |
| 2 | 8 | the responder's index |
| 10 | 8 | the initiator's index |
| 18 | 32 | the responder's ephemeral public key |
| 50 | 19 | the decision, encrypted: 3 bytes and a tag |

The decision is `00 00 00` to accept, or `01` and a 2-byte refusal code. To a renewal, a
responder that holds no live keys for that peer in that context answers `02 00 00`: accepted, as
opening a session. An initiator takes `02 00 00` in answer to anything but a renewal as
malformed, and so any value not listed here, `00 01 00` (version 1's acceptance of a first
contact whose payload was not taken) included. `03` and a 2-byte wait, little-endian, in
milliseconds, is BUSY: admitted, with no room for a session yet (§5), or for its upgrade in the
responder's KEM budget (§4); nothing is kept. The initiator keeps its dial and its queue, and
sends a new attempt after the wait, held between 250 ms and 5 s, plus up to
100 ms drawn from its attempt's random index and scaled by the share of its dial's 15 seconds
left: dials told the same wait come back apart, and one that has waited longer is likelier to come
first, so that none is outrun at every turn until it gives up. Each BUSY replaces the wait; once
the dial's 15 seconds pass, the dial fails as refused with `0x0002`. The bounds stand because the
decision is authenticated by the classical keys alone.
Accepting, refusing and BUSY are the same length. Codes `0x0001` (capacity exhausted) and
`0x0002` (busy) are the library's, `0x0100` to `0xFFFF` the application's.

**Rules:**
- **Silence towards strangers.** A first contact with a wrong `mac1`, that does not decrypt under a
  context the responder serves, or with an unusable key, gets no answer and leaves no state.
- **The application admits.** Once a first contact passes every check, the application is asked
  whether to admit that peer id in that context. A refusal travels encrypted and authenticated.
- **A context can be bound to one peer.** Everyone else is then treated as a stranger.
- **The responder's result is pending** for 5 seconds. It becomes a session when the initiator's
  first transport packet arrives (§5), so a replayed first contact never displaces a session. A
  stale first contact takes the place of no fresh pending result; where it would have to, it is
  dropped in silence, never refused, so that it cannot end a dial whose newer attempts wait.
- **Retries.** An initiator sends a new first contact, with a fresh ephemeral key, 1, 3, 5, 7, 9,
  11 and 13 seconds after the first, and gives up at 15 seconds: a peer that becomes reachable
  during a dial is tried within 2 seconds. It answers to its four newest attempts only; the
  responder keeps two per peer, so no answer to an older one comes. When the application gives
  the peer new address hints during a dial, or the relay says the peer arrived (§6), the next of
  these is sent at once; never more than eight, nor any after 15 seconds. Each attempt's index is
  drawn at most 8 times to differ from the attempts kept; when all 8 collide, as with a generator
  that repeats, that attempt is not sent.
- **Channel binding.** A 32-byte hash of the upgrade's transcript (below), which holds the Noise
  handshake hash: equal at both ends, different for every handshake, and chosen by neither. A side
  exposes it only once its upgrade is confirmed, by the first packet of the peer's that opens under
  the session keys (§5), never before. A session keeps the binding of the opening that gave it
  keys through its chained renewals; it takes a new one only with a new opening, a renewal
  answered `02 00 00` included, and the application is then told of a connection (§5), so that what
  it checks, and the vouch it names the binding in, is never an older binding.
- **Both ends agree on what a handshake does.** It opens a session when the first contact was an
  opening, or a renewal answered `02 00 00`; otherwise it renews one. The initiator learns it from
  the decision, so both ends always agree, whatever the delays.
- **Openings that cross.** When both sides open a session with each other in the same context at
  once, the opening started by the greater peer id wins: the winning side meets the losing first
  contact with silence, and the other side answers the winner's. It keeps its own dial in flight
  until the winner's handshake is confirmed, then ends it without an event, what it carried
  leaving under the session's keys. When the winner's pending result expires unconfirmed, as a
  replayed opening's does, the dial goes on as if the opening had never come. One handshake
  completes, and both ends hold its binding.

Vectors: `cacophony-ikpsk2.json` (the official Noise vectors), and `handshake-v2.json` with
`pq-v2.json` (below).

### The post-quantum upgrade

The handshake above is followed by an upgrade with ML-KEM-768 (FIPS 203). Until the upgrade
completes, the keys of the handshake (the *classical keys*) carry only the upgrade. Every other
packet waits for the keys the upgrade derives (the *session keys*).

**What the classical keys carry.** Under the classical keys a side accepts inner types `0x09`
(an object), `0x0A` (a state) and `0x02` (a close), and drops anything else that opens under them:
no candidates, no probes, no address. A forged close only ends the session, as dropping every
packet would. Each side erases the classical keys once a packet opens under the session keys:
that packet, of any inner type, confirms the upgrade.

**Objects.** Each upgrade object travels in a transport packet of its own (§5) under the classical
keys, as inner type `0x09`: one byte naming the object, then the object.

| Kind | Sender | Object | Length |
|---|---|---|---|
| `0x01` | initiator | its ephemeral encapsulation key, one per dial, from a 64-byte seed | 1,184 |
| `0x02` | initiator | its static encapsulation key, when the responder asks for it | 1,184 |
| `0x03` | initiator | its encapsulation to the responder's static key | 1,088 |
| `0x81` | responder | its encapsulation to the ephemeral key | 1,088 |
| `0x82` | responder | its static encapsulation key, when the initiator asks for it | 1,184 |
| `0x83` | responder | its encapsulation to the initiator's static key | 1,088 |

A packet carrying an encapsulation key is 1,220 bytes, and one carrying a ciphertext 1,124.

Each kind is written once in an upgrade. An object of a kind already received is a
retransmission when its bytes are the same, and is dropped; with different bytes it closes the
session at once. A retransmission is rebuilt from the same seed or the same coins, so its bytes
are always the same.

**State.** Inner type `0x0A` carries three bytes:
- the kinds the sender sends in this upgrade;
- the kinds it has received from the other side;
- flags, where bit 0 asks the other side for its static key, and bit 1 says the sender holds the
  other side's state.

In both kind bytes, bit 0 is the ephemeral object, bit 1 the static key and bit 2 the static
ciphertext. Each side's first burst ends with its state, which says what it sends; an object it
sends later, as the initiator's `0x03` to a key given late, goes without one.

**Retransmission.** The initiator drives it, and only the kinds the other side lacks are sent
again:
- The initiator sends its state again when nothing of the upgrade has come for a while: 250 ms
  plus the handshake's round trip the first time, then 500 ms, doubling up to 2 s, and 250 ms
  again whenever something comes. While `0x81` has not come, `0x01` goes before that state.
- The responder answers each state of the initiator's that comes after its own first burst: with
  its state, or with its confirmation once it has derived the session keys. It sends its
  confirmation only when that state has bit 1 set and lacks none of the responder's kinds, and
  while it is not asking for a key again; otherwise it sends its state. An initiator that lacks
  a kind sent after the responder's last state can then ask for it.
- A state with bit 1 set comes from a side that holds the other's state, and so had time to
  receive everything sent before it. Its receiver sends again each kind it sent before its own
  last state that this state says is missing.
- The responder sends `0x81` again only when `0x01` comes again with the same bytes: it
  encapsulates the same coins to the same key. A `0x01` with other bytes closes the session, so
  those coins never meet a key of someone else's choosing.
- Each object sent again is rebuilt, not stored: `0x01` from its seed, a ciphertext to a static
  key from its coins and the key the first one used, named by its hash. Its bytes are those first
  sent. A side that no longer holds that key asks for it again with bit 0 of its state, and
  rebuilds once the key comes.
- An object that arrives while its receiver still waits for the operation on another is dropped,
  and comes again by these rules.

**Pace.** A side outputs the objects of a burst one at a time, as the transport takes them. A
driver whose relay link holds one frame says when the link is busy, and an upgrade whose packets
ride that link waits for it: each object is computed only once the one before has left.

**The exchange.**
1. The initiator sends `0x01`, then `0x03` if it authenticates the responder and holds its static
   key, or the flag asking for it, then its state.
2. The responder sends `0x81` once `0x01` arrives; then, once the initiator's state is in, `0x82`
   if asked, `0x83` if it authenticates the initiator, holding its static key or asking for it,
   and its state. It sends where the upgrade's packets come from, as it answered the first
   contact.
3. Asked for nothing more, the initiator then holds every object. Given the responder's static key
   late, it sends `0x03` once the key comes: a cold cache costs a round trip.
4. The responder, once it holds every object, derives the session keys and sends a keepalive
   under them: its confirmation.

**Confirmation.** The initiator derives the session keys once it holds every object, but uses them
only once a packet opens under them, the responder's confirmation: keys that do not agree carry
nothing. It then sends its address under them, which confirms them to the responder. An upgrade
that fails closes the session with code `0x0003` under the classical keys, unless it failed on
the other side's close. An initiator not confirmed within the dial's 15 seconds from the first
contact fails, and its application is told the dial failed.

**Authentication.** A side *authenticates* the other by its static key under either policy that
names one: `ExpectedHash`, where the key's hash must equal the one the local policy holds, and
`VerifyUpperLayer`, where the hash is handed to the application, which checks it before trusting
the session. Under `EphemeralUnauthenticated` a side authenticates no one and asks for no static
key. Each side decides its policy alone, and a side whose policy needs a static exchange that does
not happen closes the session.

**The key's hash.** `pq_key_hash = BLAKE2s-256("convesso pq static v2" ‖ alg_id ‖ key)`, with
`alg_id` `0x01` for ML-KEM-768.

**Derivation.** With `ck` the Noise chaining key and `h` the Noise handshake hash, both after the
response:
- `T = BLAKE2s-256("convesso v2 transcript" ‖ h ‖ initiator index ‖ responder index ‖ objects ‖ hashes)`.
  `h` carries the prologue, so the version, the kind of first contact and the context. The
  indices are 8 bytes each, little-endian. The objects are the ephemeral key and the ciphertexts
  (`0x01`, `0x03`, `0x81`, `0x83`) present, each written as its kind and the BLAKE2s-256 of
  its bytes, in that order: a side reduces each object to those 32 bytes as it arrives, in any
  order, and keeps no object whole.
  The static keys (`0x02`, `0x82`) are only carried: whether a key came from a cache or in a
  packet never changes `T`. The hashes are the `pq_key_hash` of each static key encapsulated to,
  the responder's first, each side writing the hash of the key it holds;
- for each shared secret in order (the ephemeral one, then the one to the responder's static key,
  then the one to the initiator's): `ck = HKDF(ck, secret)[0]`;
- then `ck = HKDF(ck, T)[0]`, and
  `(initiator's key, responder's key, resumption secret) = HKDF(ck, "convesso v2 upgrade")`,
  three outputs;
- the channel binding is `BLAKE2s-256("convesso v2 binding" ‖ T)`.

**Renewals.** A renewal's pre-shared key is
`HKDF(resumption secret, application's key ‖ "convesso v2 resume")[0]`, and its upgrade is
ephemeral only. Its resumption secret replaces the old one. No resumption secret survives the
session's keys.

A responder that holds no live keys and resumption secret for the session answers `02 00 00`
under the application's key alone, and the same handshake then opens the session, with a full
opening's upgrade. The initiator tries a response under the chained
key first, then under the application's key, and takes:
- under the chained key, `00 00 00` or a refusal;
- under the application's key alone, `02 00 00` or a refusal, never `00 00 00`: that key may be
  known to all, and the classical keys alone authenticate nothing against an attacker who
  computes X25519.

Anything else is malformed. After `02 00 00`, a side that authenticated the peer in the session
being renewed requires a static key with the same `pq_key_hash`, at either end and whatever its
policy; under `VerifyUpperLayer`, where no local policy pins the hash, this is what keeps the peer
the application checked. A responder that answered `02 00 00` holds the session back from going
idle until that upgrade ends. A different hash fails the upgrade and closes the session at once,
without taking the new keys: an attacker who computes X25519 could answer `02 00 00` with a KEM
key of its own, and what the session was about to send would otherwise leave under keys it holds.
The session's queued datagrams are discarded, never sent in a later opening, and the application
is told the session's reopening failed, the upgrade's key mismatch the reason. It may then open a
new session, which starts as any other, and check its key again. With the same hash the vouch
stays as it was (§5).

Vectors: `pq-v2.json` and `handshake-v2.json`, generated by `generate_pq.py`. That generator
implements ML-KEM-768 checked against NIST's ACVP vectors, and a Noise that reproduces
`handshake-v1.json`.

## 4. Under load

A handshake costs the responder several Diffie-Hellman operations. Under a flood, it first makes
senders prove they can receive at the address they claim.

- **Load.** A responder counts the first contacts it processes in a token bucket. While the bucket
  is empty it is *under load*; otherwise `mac2` is ignored.
- **The cookie** is tied to where the packet came from:

  ```text
  cookie = BLAKE2s(secret, 16 bytes)(tag || source)
  ```

  `tag` is `0x01` for an IP address and port, `0x02` for a sender named by the relay. The secret
  is 32 random bytes, replaced every 120 seconds.
- **`mac2`** proves the sender received that cookie:
  `mac2 = BLAKE2s(cookie, 16 bytes)(P[0 .. n-16])`.
- Under load, a first contact with a valid `mac2` proceeds within its source's rate, and within a
  cap over all sources together. One without it is answered with a cookie reply, and costs no
  Diffie-Hellman.

  | Profile | Rate per source | Cap under load, over all sources |
  |---|---|---|
  | `Mcu` | 2 a second, burst 2 | 5 a second, burst 5 |
  | `Server` | 50 a second, burst 20 | 4,000 a second, burst 4,000 |

  For these rates a source is its IP prefix, the IPv4 address or the IPv6 /64, whatever its port;
  a sender named by the relay is its peer id. The cookie stays bound to the exact source, port
  included. A source first seen while the table of sources is full starts with one token, not its
  burst, so that sources rotating through it gain nothing.

**The cookie reply** is exactly 66 bytes, never more than the packet it answers:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | `0x02`, the version |
| 1 | 1 | `0x03`, cookie reply |
| 2 | 8 | the initiator's index |
| 10 | 24 | a random nonce |
| 34 | 32 | the cookie, encrypted, and its tag |

The cookie is encrypted with XChaCha20-Poly1305 under
`key = BLAKE2s-256("convesso-cookie" || A)`, with the first contact's `mac1` as associated data.
`"convesso-cookie"` is the 15 ASCII bytes `63 6f 6e 76 65 73 73 6f 2d 63 6f 6f 6b 69 65`. An
initiator uses a cookie only from the responder it dialled, for 120 seconds, and never sends
sooner because of one.

A responder also remembers the ephemeral key of each first contact it processed for 5 seconds, and
drops one it has seen.

**The rate of upgrades.** Whoever computes X25519 passes the handshake, and can then make a side
run KEM operations (§3), each about 7–9 ms on a 32-bit microcontroller. A side counts every KEM
operation it runs for an upgrade, each one rebuilt for a retransmission included, in two token
buckets: one per peer, over all its sessions, and one over all peers. Writing its own static key
is not a KEM operation; an encapsulation to a key the driver does not hold gives its token back.

| Profile | Per peer | Over all peers |
|---|---|---|
| `Mcu` | 8 at once, then one every 2 seconds | 10 a second, burst 32 |
| `Server` | 8 at once, then one a second | 2,000 a second, burst 2,000 |

An object received whose operation finds no token is dropped, the upgrade unchanged, as if lost:
the peer sends it again (§3). An operation of the side's own waits for its token, and nothing it
would send after it leaves before. On `Mcu`, a peer's 8 are an opening with static keys on both
sides, four operations, each done again once for a loss; one every 2 seconds lets a member
evicted to make room on a full board reopen every 10 seconds (§5); the 32 over all let 8 peers open so at
once; and a flood gets at most 42 operations in its first second and 632 in a minute. A peer first seen while the table of peers is
full takes the place, and the tokens, of the one with the most, so that peers rotating through it
gain nothing.

**Room for upgrades.** A side holds a bounded number of upgrades in flight (`Mcu` 2). A responder
with no room left drops the initiator's first upgrade packet and keeps the handshake pending,
unchanged: the initiator sends it again (§3), and gets in once an upgrade in flight ends.

**Upgrades within the budget.** A responder admits an opening only when its upgrade will find its
tokens. Each upgrade it answers costs it at most three operations: two encapsulations and a
decapsulation. It counts the upgrades it answers and the handshakes pending, which are about to
begin one:
- the bucket over all peers must hold three operations for each of them and three for the new
  opening. Otherwise the first contact is answered BUSY (§3), with the time until the bucket holds
  them, or 250 ms when the bucket can never hold that many;
- one source, an IPv4 address or an IPv6 /64, may have at most an eighth of the upgrades the
  bucket covers at once, and at least two: `Server` 83. Beyond that, BUSY with 250 ms. A profile
  without a table of indices counts only the upgrades of a source, not its pending handshakes,
  which are few.

A renewal of live keys costs one operation and comes from a session already authenticated: it is
counted, never refused. Without this rule a wave of openings drains the bucket, the objects of
the upgrades already admitted are dropped for want of a token, and their rebuilds drain the
initiators' buckets in turn.

Vectors: `dos-v2.json`.

## 5. Sessions

**A transport packet** carries everything after the handshake:

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | `0x02`, the version |
| 1 | 1 | `0x04`, transport |
| 2 | 8 | the receiver's index for the session |
| 10 | 8 | the counter |
| 18 | `1 + n + 16` | ChaCha20-Poly1305 of the inner type and `n` bytes of data, and its tag |

The key is the sender's: its classical key for the upgrade's packets, then its session key (§3).
The nonce is 4 zero bytes and the counter. The 18
header bytes are the associated data. There is no padding: a packet is 35 bytes longer than its
data.

**The inner type** is the first decrypted byte:

| Inner type | Carries |
|---|---|
| `0x00` | a keepalive, with no data |
| `0x01` | a datagram: the application's bytes |
| `0x02` | a close, with a 2-byte code |
| `0x03` | candidates (§7) |
| `0x04` | a probe (§7) |
| `0x05` | a probe's answer (§7) |
| `0x06` | stream data (§8) |
| `0x07` | a stream acknowledgement (§8) |
| `0x08` | the sender's 32-byte address |
| `0x09` | an upgrade object, under the classical keys only (§3) |
| `0x0A` | an upgrade state, under the classical keys only (§3) |

Other values are reserved: such a packet is counted against replay, and its content ignored.

**Rules:**
- **Each packet is accepted once.** A receiver keeps the highest counter seen and a window below
  it (256 counters on a microcontroller, 8,192 on a server). A packet that is older, or already
  seen, is dropped.
- **Confirmation, and the initiator's address.** The session keys of an upgrade are used once a
  packet opens under them: the responder's confirmation for the initiator, the initiator's first
  packet for the responder (§3). After every upgrade it completes, the initiator sends its own
  address (inner type `0x08`) at once, before anything queued: it confirms the upgrade, and tells a responder that knows it only by peer id the address it
  needs to renew and to reopen (§1, `mac1`). A responder keeps it only when it is the address of
  the identity the handshake authenticated. It costs 32 bytes a handshake, and nothing at rest.
- **Renewal, only while sending.** Sending under keys older than 120 seconds, when this side
  initiated their handshake, or 150 seconds, when it answered it, starts a new handshake: the
  initiator renews first while it sends, so the two never renew across each other and drop keys
  with packets in flight. Receiving never does. Keys are deleted 180 seconds after their
  handshake, or after 2^60 packets.
- **Unknown index.** A transport packet whose index this side issued (§3) but that no live keys
  and no pending handshake hold, after a restart, an eviction or an expiry, is answered with:

  | Offset | Length | Content |
  |---|---|---|
  | 0 | 1 | `0x02`, the version |
  | 1 | 1 | `0x07`, unknown index |
  | 2 | 8 | the index of the packet answered |

  at most 20 a second on a microcontroller, 1,000 on a server. An index it did not issue, a packet
  that live keys hold but that does not open, and a signal itself get nothing: a stranger hears
  nothing, and the 10 bytes are fewer than any packet they answer. A side told that the index of
  its current, live keys is unknown renews at once, if it knows the peer's address and is not
  dialling it; the signal changes no key by itself, so a forged one costs one renewal and nothing
  else. A renewal it started that is refused drops the session's keys, and the application is told
  of the refusal, without an idle. Vectors: `transport-v2.json`.
- **Two key pairs.** A session sends with its current keys, and still receives with the previous
  ones, so packets in flight across a renewal are not lost.
- **Dormancy.** A session with no keys left sends nothing and waits for nothing. The application
  is told it went *idle*, and, with nothing in progress (no dial, no queued datagram, no close),
  the session is forgotten: an endpoint holds the sessions in use, whatever the peers it met. The
  next datagram starts a handshake and waits in a bounded queue (1,024 bytes on a microcontroller,
  65,536 on a server) for the session keys of its upgrade (§3); a datagram that does not fit is
  refused. One sent while the handshake or its upgrade runs joins the queue and starts no other
  handshake; when either fails, the queue is discarded. When the upgrade completes, the
  application is told of a connection again: connection and idle alternate for each session, and
  a renewal raises neither. A session whose renewal is in flight is not told idle until the
  renewal ends without keys.
- **An opening against live keys.** A handshake that opens a session (§3) while the session still
  has keys replaces it: the application is told of a connection, without an idle before it, and
  the session takes the new binding. The old keys stay as the previous ones, for the packets in
  flight.
- **The passive keepalive.** A session may send one keepalive 10 seconds after receiving data, if
  it sent nothing since, so that a device that only receives keeps its NAT open. It is off unless
  the application turns it on: for a context, as the default of every session opening in it, or
  for one session, for that session's life.
- **A session reopens only from an address,** since `mac1` needs the address. Sending by peer id
  works only while the session has keys. A caller that knows where the peer is, as a relay knows
  its clients, may name that path for the reopening.
- **Close** is one authenticated packet with a code. It is not retransmitted. Codes `0x0001` to
  `0x00FF` are the library's, `0x0100` to `0xFFFF` the application's, as for refusals; `0x0000` is
  not sent. `0x0001` is a close without a code: one asked with `0x0000`, or a context closed by
  dropping its handle (`DESIGN.md §10`). `0x0002` (`02 00`) closes a session to make room for
  another. `0x0003` (`03 00`) closes an upgrade that failed (§3). `0x0004` (`04 00`) closes a
  session not vouched for in time (below).
- **Vouching.** The application vouches for a session once it has verified it, naming the
  session's channel binding; a vouch naming another binding, or for a session gone, is ignored. A
  session whose upgrade checked the peer's key against an expected hash is vouched for by itself.
  A vouch survives renewals. A renewal answered as an opening (`02 00 00`), which keeps the static
  key hash (§3), leaves the vouch as it was: vouched or not, the instant of the first vouch, and
  the 5 seconds below. The application is told of a connection, with the new binding; a vouch
  naming it is taken but changes nothing, so that a peer that forces `02 00 00` never lengthens
  its minimum stay, and a vouched session not vouched again is not closed for want of one. Any
  other new session starts without a vouch, an opening of the peer's that replaces a session with
  live keys included, whatever its key. Until a session under `VerifyUpperLayer` is vouched for,
  who sent what arrives on it is authenticated only classically, and under threat B may be an
  impostor: the application uses it only for its own verification, and takes none of it as the
  peer's data. A session opened under
  `VerifyUpperLayer` and not vouched for within 5 seconds of its upgrade is closed with code
  `0x0004`. One under `EphemeralUnauthenticated` and not vouched for is never closed so: it is the
  first to make room.
- **Room.** An endpoint with a bounded session table that needs a slot for a new session closes,
  with code `0x0002`, the least recently active session not vouched for; failing one, the least
  recently active vouched session that has stayed 5 seconds since its first vouch, neither traffic
  nor renewals restarting that count. It never closes the pinned relay's, one the application
  holds, nor one dialling, upgrading, with queued datagrams or closing. A peer whose close is lost
  learns of it from its next packet, answered with the unknown index. Several sessions may be
  closed between two polls, up to a bound (4 on a microcontroller); their closes and events follow
  in order. Each fresh opening already accepted, for a peer with no session, claims a slot of its
  own, so that two newcomers are never accepted for one slot. When no slot can be made, the
  responder answers the first contact with BUSY (§3), rather than accept a handshake whose session
  it could not keep: the wait is 250 ms while a session opening or closing, or an opening pending,
  may free a slot, else until the first vouched session's 5 seconds end, else 5 seconds. An upgrade
  whose first packet finds no room after all is answered with a close `0x0002`, under the
  classical keys, which fails the initiator's dial. The
  pinned relay's session, a pending handshake in the relay context and, while the relay session
  has no live keys, a dial are kept from the peers (§6).
- **Holding a session.** The application may hold a session, for its life: it is never closed to
  make room. It still goes dormant when its keys expire, and is forgotten then with its hold. A
  hold sends nothing.
- **A datagram too large for the path is refused,** never truncated.
- **The channel binding** of a session is that of the handshake that opened it, kept across
  renewals. It is forgotten, with what the session knew of its paths, when the session is told
  idle.

Vectors: `transport-v2.json`.

## 6. The relay

A client reaches a relay through an ordinary session (§3, §5) in the context `convesso-relay` (14
bytes: `63 6f 6e 76 65 73 73 6f 2d 72 65 6c 61 79`), towards the one relay whose address it was
given. That session is never shown to the application.

**The relay session upgrades first.** It runs the upgrade of §3 like any session, and no relay
frame travels either way before the upgrade completes. Each side authenticates the other by its
static KEM key:
- **the client authenticates the relay** by the `pq_key_hash` of the relay's static key, given
  with its address: a relay that cannot prove that key gets no frame;
- **the relay authenticates each client on first use.** It keeps the `pq_key_hash` of the first
  static key a client's upgrade proved, apart from the client's other state. A later relay session
  of that client must prove the same key: one whose upgrade presents another is closed, before the
  relay acts on anything it carries, and reported to the operator. The keys are kept on two tiers.
  A key first seen is on probation, in memory only, for 6 hours. A client that proves it again at
  least 2 hours after its first proof is stable: its key is written through the relay's driver,
  given back at start, and kept 30 days from the client's last presence. Each tier is bounded: the
  oldest key on probation makes room, and a stable key only for another stable one, an expired key
  first, else the least recently present. One prefix (an IPv4 address, an IPv6 /64) puts at most
  16 keys first seen an hour on probation; a client beyond that is served, and its key taken at a
  later session. A client whose key changed is taken again once its entry has expired.

Without the second, whoever breaks a client's X25519 key could register as that client and learn
who seeks it; what the peers exchange stays end to end either way.

**Relay frames** are the data of that session's datagrams. The first byte is the type. A recipient
or a sender is the byte `0x01` followed by a 32-byte peer id.

| Type | Name | Direction | After the type byte | Length |
|---|---|---|---|---|
| `0x01` | forward | client to relay | recipient (33), packet (`m`) | `34 + m` |
| `0x02` | deliver | relay to client | sender (33), packet (`m`) | `34 + m` |
| `0x03` | not connected | relay to client | recipient (33) | 34 |
| `0x04` | register | client to relay | the client's address (32) | 33 |
| `0x05` | observed address | relay to client | link (`0x00` UDP, `0x01` TCP), family (`0x04` or `0x06`), address (4 or 16), port (2) | 9 or 21 |
| `0x06` | arrived | relay to client | the arrived peer (33) | 34 |

A carried packet is 1 to 1,380 bytes. A frame that is malformed, or of an unknown type, is ignored.

**The TCP link** starts, in each direction, with a 9-byte preamble: `63 6f 6e 76 65 73 73 6f 01`,
the ASCII `convesso` and the framing version. Then each packet is sent as its length (2 bytes)
followed by its bytes. A length of 0 is the keep-alive. A wrong preamble, or a length above 1,500,
closes the link. The preamble's first byte is never `0x16`, the first byte of a TLS record, so a
relay can serve plain and TLS-wrapped links on one port.

**A TLS-wrapped link** (optional, for networks that let out only TLS) begins with the client's TLS
1.3 handshake (RFC 8446); the preamble and the packets then travel as TLS application data, exactly
as on a plain link. A relay tells the two apart by the first byte: `0x63` is a preamble, `0x16` a
TLS handshake, and anything else, or a TLS handshake that fails, closes the link with nothing sent.
**TLS authenticates nothing.** The client accepts any certificate, self-signed, for another name,
or presented by a proxy that inspects TLS; the relay is authenticated by its pinned key alone, in
the relay session. The client names the relay's host in the handshake (SNI) when it is a name, and
none when it is an IP address. A handshake that fails is a link that did not open, with its backoff.
Each keep-alive and its answer cost one TLS record: 22 bytes more each way.

**Rules:**
- **The relay names the sender itself.** A deliver carries the peer id that the sender's session
  authenticated, and the packet unchanged. The relay does not read or answer a carried packet.
- **End to end is untouched.** A client hands a delivered packet to its own endpoint as coming
  from that sender through the relay; every check of §3, §4 and §5 applies to it.
- **Not connected.** When the relay cannot reach a recipient, it tells the sender, at most once a
  second per pair it still remembers. It is reported as information, not as the failure of a
  session. What the relay remembers of these pairs, for the notices and the arrivals, is bounded
  per sender, over all senders, and to 15 seconds after the last forward.
- **Arrived.** The relay remembers each sender of a first contact it could not carry, for 15
  seconds after its latest such forward (a dial's life), at most 32 per recipient and 64 per
  sender, the newest kept, and within a bound over all senders. When the recipient's relay session
  next authenticates a packet, each of them gets one arrived frame, and is forgotten. A seeker
  dropped by a bound is not told, and reaches the peer at its dial's next attempt. The sender sends the next attempt of its dials to that peer at
  once, so it is reached a round trip after it comes rather than at the next attempt (§3). Nobody
  hears of a peer they did not seek; the frame tells nothing but the arrival.
- **No address is trusted before it is authenticated.** The relay records a client's UDP address
  only from a packet that opened under that client's keys with a new counter. Until then it sends
  an address no more bytes than it received from it. It binds a TCP link to a client on any packet
  that opened under that client's keys on the link, even when a newer one came over UDP first: a
  link is an ordered stream, and one replaced is closed.
- **UDP for traffic, TCP for reachability.** UDP counts as *proven* for 15 seconds after an
  authenticated packet arrived over it under the session keys. Each side uses UDP while it is
  proven, and the TCP link otherwise. A client on TCP also sends one packet every 10 seconds over
  UDP, to find out when UDP works again: a packet under the session keys, never a handshake or an
  upgrade object, whose answer would prove nothing. A client whose network changes no longer counts UDP as proven, and its first packet
  for the relay after the change goes over UDP as well as over the link.
- **A wake.** With no keys for the relay, a client opens the relay session, and its forward
  follows under the session keys once the upgrade completes: two round trips after the first
  contact. The relay does the same towards a resting client with a TCP link, whose address the
  client registered: its deliver waits for the upgrade. A stale first contact has no effect before
  its session is confirmed (§3), and a replayed one is answered and nothing more: the upgrade
  that follows needs the keys of the side that sent it, so a replay costs the relay no KEM work.
- **One attempt of a dial waits for the relay.** While the relay session opens, what is sent
  through it waits in its queue, and a dial's newer attempt takes the place of its earlier ones
  there. The peer thus gets at most one attempt of a dial from the queue, the newest, however late
  the relay answers.
- **Observed address.** The relay tells a client the address it sees it at, when that changes, and
  tells nobody else.
- **Keep-alive.** A client keeping a TCP link sends one keep-alive when it has sent nothing on the
  link for a minute. While it sends on the link, it also sends one when nothing has arrived from
  the relay on it for 10 seconds: the relay says nothing about what it carries, so only a frame
  heard shows the link alive. The relay answers with one keep-alive for all those it reads at once,
  at most one a second per link, and starts none. An answer missing for 20 seconds, or for 10 after
  a keep-alive of a client that sends, means the link is dead: a link that dies at rest is noticed
  within 80 seconds, and one that dies while the client sends within 20 seconds of the last frame
  from the relay.
- **A link binds or closes.** A TCP link that has not bound to a client's key within 20 seconds of
  being accepted is closed, and until it binds what arrives on it keeps nothing open. At most 64
  links of one prefix, and 4,096 in all, wait to bind at once; at that bound, a new link takes the
  place of the oldest waiting link of the prefix with the most. Every write the relay makes on a
  link counts against its backlog: a frame beyond it is dropped, and a keep-alive answer or
  preamble beyond it closes the link.
  A failed link is retried after 1 second, doubling up to 15 when the link did not open, hung or
  died, and up to 60 when the relay refused or did not answer the relay session; each wait is
  lengthened at random by up to half. While a reachable client waits, a packet it has for the relay
  with UDP not proven asks for the link at once, at most once a second.
- **One relay at a time.** A client may replace its relay, or remove it, while it runs. Everything
  of the old relay goes: its session, its link (closed without an unavailability event), and the
  public candidates it reported; the relay context is served to the new relay alone. Sessions with
  peers are untouched: one last heard through the relay goes on through the new one. Peers on
  different relays reach each other only directly; the new relay answers "not connected" for a
  peer still on the old one.

**Which path a packet takes** is decided by the client's core, in this order:
1. the session's direct path, when it is proven and fresh (§7);
2. the relay, with one probe on the direct path, when that path is proven but not fresh;
3. where the peer's newest packet came from, directly or through the relay: a packet that
   arrives after a newer one, late or reordered, does not move the session. After this
   endpoint's network changes, a direct source heard before is no longer used while a relay is
   pinned: the packets take the relay until the peer is heard again (§7);
4. with nothing heard yet: every attempt of a dial goes at once to every address hint the
   application gave (up to 8 per peer), as they are at that attempt. With a relay, the first
   attempt also goes through it 250 milliseconds later, if no answer has come by then, and every
   later attempt goes through it together with the hints. A peer with no hint is dialled through
   the relay alone; everything else goes through the relay;
5. with neither a hint nor a relay, the send fails with a "no path" error.

An answer goes back the way the packet came.

Vectors: `relay-v1.json`.

## 7. Direct paths

**Candidates** are the addresses a peer might reach an endpoint at: its interfaces' addresses
(*local*), its public address as the relay sees it (*public*), and an address peers saw it at
(*seen by peer*), once two different peers have reported the same IP address within 120 seconds:
one peer alone never places an address into this endpoint's other sessions. At most 8, local
first, then public IPv6, then public IPv4.

When a session runs through the relay, each side sends its candidates as inner type `0x03`, and
again when they change:

| Length | Content |
|---|---|
| 2 | the list's generation; an older list is ignored |
| 1 | `c`, how many entries follow, 0 to 8 |
| each entry | kind (`0x00` local, `0x01` public, `0x02` seen by peer), family (`0x04` or `0x06`), address (4 or 16), port (2) |

**Probes.** On receiving the other's list, each side probes every candidate: inner type `0x04`
with an 8-byte random nonce, in 5 rounds at 0, 250, 500, 1,000 and 2,000 milliseconds. Both sides
start together, so their probes cross and open both NATs. A probe is answered with inner type
`0x05`: the nonce, then the address the probe came from (family, address, port).

**Rules:**
- **A path is proven** when the answer to a probe comes back from the address it was sent to.
- **The best proven path is used**: local, then IPv6, then IPv4; the relay when there is none.
- **A direct path is fresh for 15 seconds** after an authenticated packet arrived on it. A packet
  sent later goes through the relay, and one probe goes on the direct path; its answer makes the
  path fresh again.
- **A direct path is stale at once**, proven or taken from the peer's packets alike:
  - when this endpoint's network changes;
  - when the peer's new list no longer holds the path's address;
  - when the peer's newest packet, under the current keys, arrives through the relay after its
    packets had come on the path: the peer is elsewhere, or no longer reaches this side directly.
    A late or replayed packet does not count, nor does one before the peer has used the path.
- **A change of network is told.** After this endpoint's network changes, with a relay pinned,
  each session with live keys sends its peer one packet through the relay: its new list if one is
  owed, else a keep-alive. Arriving newest through the relay, it ends the peer's direct path to
  where this endpoint was, even when the application here has nothing to send. An endpoint that
  keeps a link sends it once the relay has registered it again, on the new link; one without a
  link, at once. A dormant session sends nothing.
- **Probes count in windows.** A window holds at most 40 probes however the peer's lists come:
  each address and port counted once, dropping it from a list and naming it again changing
  nothing, 5 probes each at most, and at most 8 addresses. A new window opens, 30 seconds or more
  after the last one began, only on a real change: the peer's list names an address the last
  window did not count, or this endpoint's network or list changed. There the current candidates
  start again with 5 rounds. The same list again, or part of it, opens none: an unreachable peer
  with a fixed list costs no more probes.
- **A silent path is retried on use,** at most once every 30 seconds, while its window has probes
  left or a new one opens.
- **Attempts come from a budget.** A session starts at most 3 attempts at once, then one every 10
  seconds, whatever starts them: a new list from the peer, a lost check or use. An attempt owed
  while the budget is spent starts when it has one again.
- **A symmetric NAT is recognised** when a peer is seen at another port than the relay sees it
  at. No ports are guessed: that session stays on the relay.
- **Excluded prefixes** are never offered, probed or used, whichever side names them.
- **Nothing at rest.** Candidates, probes and answers are all caused by a session in use. A
  dormant session forgets its paths with its keys.

Vectors: `paths-v1.json`.

## 8. Reliable messages

An optional layer, in the crate `convesso-stream`. Each session has at most one channel, carried
by inner types `0x06` and `0x07`. A message is 1 byte or more; it arrives whole, once and in
order, or the channel is reset.

**Stream data** (`0x06`):

| Length | Content |
|---|---|
| 8 | the sender's channel incarnation, random |
| 4 | the fragment's sequence number |
| 1 | flags: bit 0 FIRST fragment of a message, bit 1 LAST, bit 2 START (no acknowledgement received yet in this incarnation) |
| 4 | the message's length, only with FIRST |
| 1 to 1,328 | the fragment |

**Stream acknowledgement** (`0x07`):

| Length | Content |
|---|---|
| 8 | the incarnation being acknowledged |
| 1 | flags: bit 0 RESET, "this channel is reset here" |
| 4 | the next sequence expected; everything before it was received |
| 4 | the window: bytes the receiver can hold beyond the next sequence expected, those it holds there included |
| 4 | the largest message the receiver accepts |
| 1 | how many ranges follow, 0 to 4 |
| 8 each | a range of fragments received beyond that point: start and end, the end excluded |

Sequence numbers are compared in serial-number arithmetic (RFC 1982). A frame that breaks a rule
is ignored whole.

**Rules:**
- **Loss recovery.** A fragment is sent again when three fragments sent after it are
  acknowledged, or when its timeout expires. The timeout follows RFC 6298, between 200 ms and 15
  s. No round-trip sample is taken from a fragment that was sent twice.
- **Congestion control** is NewReno (RFC 5681, RFC 6582), in bytes, starting at 10 fragments.
- **Flow control.** A receiver holds only what fits its advertised window. The window counts from
  the cumulative point, as TCP's does: the fragments held beyond it are inside the window, and a
  sender counts every byte it sent beyond that point against it. Fragments held in order behind a
  whole message that waits for its reader are acknowledged cumulatively, since they were received. A sender accepts a
  message only when it fits its buffer, and says when room opens again.
- **Reset.** A channel is reset when data has waited 30 seconds with no acknowledgement, when the
  peer starts a new incarnation while a message of the older one is incomplete here, when the
  peer says so, when a message is too large, or when the session closes. Each side gets one
  event, and the next message opens a new incarnation. A reset reports a loss: a new incarnation
  with nothing incomplete here replaces the older one silently, after the whole messages of the
  older one still held are delivered.
- **Channels live with their session.** When the session goes idle, or a new session replaces one
  that had keys, each side retires its incarnations with nothing outstanding: a send incarnation
  with nothing waiting for an acknowledgement, a receive incarnation with nothing incomplete and
  no acknowledgement owed. The next message each way opens a new one. At idle, a channel left
  holding nothing, and with no credit granted by a reader, is forgotten. Data still unacknowledged
  at idle cannot be: it was sent more than 120 seconds into the keys' life, so it started a
  renewal, which holds idle back, or earlier, and then 30 seconds without progress reset the
  channel before the keys' 180 seconds.
- **Carried data waits for a vouch.** A new session opened under `VerifyUpperLayer` and not yet
  vouched for (§5) may have another peer behind it than the session before, as after a renewal
  whose static key changed (§3). A channel that carries data from an earlier session into it,
  sent and not acknowledged or a message begun, sends no data until the session is vouched for,
  only acknowledgements, and its sending timers stand still meanwhile. Without a vouch the
  session closes after 5 seconds, and the channel is reset with it. A channel that carries
  nothing sends at once. What a channel receives is delivered as it arrives, before the vouch as
  after (§5).
- **Silent at rest.** With everything acknowledged, the channel holds no timer and sends nothing.
- **The channel does not delay datagrams.**

Two configurations are provided: `Mcu` (messages up to 2,048 bytes, 4 channels, fixed buffers) and
`Server` (messages up to 262,144 bytes, buffers that grow).

Vectors: `stream-v1.json`.

## 9. Vectors

Each file is produced, or checked, by an implementation independent of convesso's own code: a
Python script beside it, the official Noise vectors, or `snow`. The vectors run on the host and on
both embedded targets.

| File | Fixes |
|---|---|
| `crates/convesso-core/vectors/wire-format.json` | `mac1`, the "version not supported" message (§1) |
| `crates/convesso-core/vectors/identity.json` | addresses, peer ids, refused encodings (§2) |
| `crates/convesso-core/vectors/cacophony-ikpsk2.json` | the Noise layer, official vectors (§3) |
| `crates/convesso-core/vectors/handshake-v2.json` | whole handshakes and their upgrades, under each policy (§3) |
| `crates/convesso-core/vectors/pq-v2.json` | upgrade objects, states, the transcript, the key's hash and the derivation (§3) |
| `crates/convesso-core/vectors/fips203-acvp-768.json` | ML-KEM-768, NIST's ACVP vectors (§3) |
| `crates/convesso-core/vectors/handshake-v1.json` | version 1 handshakes, checked against `snow`: the reference the generator of the two above reproduces its Noise against |
| `crates/convesso-core/vectors/dos-v2.json` | cookies, `mac2`, the cookie reply (§4) |
| `crates/convesso-core/vectors/transport-v2.json` | transport packets (§5) |
| `crates/convesso-core/vectors/relay-v1.json` | relay frames and the TCP link (§6) |
| `crates/convesso-core/vectors/paths-v1.json` | candidates, probes and answers (§7) |
| `crates/convesso-stream/vectors/stream-v1.json` | stream frames (§8) |
