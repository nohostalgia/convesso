# Design

The choices convesso is built on, and the reasons for them. The code cites these sections as
`DESIGN.md §4`; the numbers stay stable because they are cited. The bytes on the wire are in
[PROTOCOL.md](PROTOCOL.md).

convesso connects two devices that know each other's public key. The connection is encrypted end
to end. It goes directly when the network allows it, and through a relay when it does not. While
nobody has anything to say, it tries to send nothing at all. The same core is meant to run on a
server and on a 32-bit microcontroller.

The name is Italian for *convex*: a set is convex when the straight line between any two of its
points stays inside it. Finding that straight line between two nodes is what the library tries
to do.

## 1. Three goals

Most decisions below come from one of these three goals. When they pull in different directions,
we look for a design that keeps all three rather than trading one away.

- **Sound security**, from established constructions and audited code (§3).
- **Silence at rest.** Nothing is sent periodically unless it is declared and measured (§4).
- **A core small enough for a 32-bit microcontroller**: Cortex-M, RISC-V, ESP32 class. 8-bit
  devices are out of scope.

## 2. The core does no input or output

The protocol lives in `convesso-core`, a set of state machines: bytes and the current time go in,
bytes and the next deadline come out.

- **No sockets, no threads, no async runtime.** The core is `no_std`. Whoever embeds it owns the
  network, and the core makes the protocol's decisions.
- **No allocator.** The core does not ask for memory. Its tables (sessions, known peers, pending
  handshakes) are supplied by the integrator through a storage configuration: fixed capacity on a
  microcontroller (`Mcu`), growable on a server (`Server`, behind the `alloc` feature). An
  integrator who needs other sizes derives a configuration from either, naming only what changes
  (`convesso_core::profile!`, and `convesso_stream::config!` for the stream layer's buffers). A
  library shipped built cannot be derived from: the `Boot` profile (behind `alloc`) takes its
  sizes when the endpoint starts, allocates each table once then, and never grows or frees one,
  so a device with a heap chooses its slots without a rebuild and its heap does not fragment.
  When a table is full, the core returns a named error instead of growing.
- **A bounded endpoint serves more peers than it has slots.** When a new peer needs a slot, the
  session least recently active among those the application has not vouched for is closed to make
  room, whatever its age, with an authenticated close that tells the peer why; a vouched session
  goes only once it has stayed 5 seconds, so that members take turns rather than thrash. A peer whose close is lost learns it from its next packet, which
  is answered with the unknown index, and renews at once: losing a session costs about two round
  trips, not minutes. So four slots serve any number of peers, and slow down only when more are
  active at once than there are slots. An application holds the sessions it keeps, and those are
  never closed. When no session can make room, a first contact is told BUSY, with when to come
  back, rather than accepted and dropped. The pinned relay keeps a session slot, a pending handshake and, while
  its session has no keys, a dial that peers cannot take: whatever the peers do, the relay can
  reach the device. A bounded profile keeps no table of the indices peers put in packets: an index is found
  among the sessions and dials that hold it, so none can outlive its owner. The queue a session
  fills while it reopens is lent to it, and given back when it empties: the few sessions that
  reopen at once share a handful of queues.
- **State lives where the integrator puts it, never on the stack.** A microcontroller's task gets
  a few kilobytes of stack, and an endpoint of the `Mcu` profile is about 23 KB. So every table,
  the endpoint, the stream layer's channels and the embedded driver's slot can be built at compile
  time, in a `static`, and are started in place. An entry of a table is made from its type's
  empty constant straight in its slot and filled there: the compiler copies a constant into its
  destination, while it assembles a value made at run time on the stack first, whatever the code
  that makes it. And every empty state is all zero bytes: a constant with one non-zero byte is
  copied from flash, whole, where an all-zero one is a `memset`, and a `static` of it lands in
  `.bss`. So a type built at compile time holds `Maybe`, an `Option` whose empty tag is a zero
  byte, where an `Option` would mark `None` in a spare value of what it holds; and it takes the
  values it needs to work (a channel's congestion window, say) when it is filled, not in its
  empty state. The footprint check fails on any large constant left in flash.
- **Time is passed in.** The core does not read a clock. Every call takes "now", and every poll
  returns the next deadline. This lets the tests drive every timer with a virtual clock, and lets
  a microcontroller drive the core from its own timer.
- **A poll costs what is due, not what is held.** The core and the stream layer index their
  sessions and channels: the ones changed since they were last looked at, the ones that may have
  something to do, and their deadlines in order. A server with ten thousand quiet sessions handles
  a packet as fast as with one. The index's tables take the type of the sessions' (or channels')
  table, so a microcontroller's stay fixed, and the tests check every poll against a walk of
  everything held.
- **Decoders are written not to panic.** Any bytes from the network give a result or an error.
  A decoder does not panic, allocate without a bound, or read beyond its input; fuzzing checks
  this (§9).

The crates are layered so that a microcontroller links only what it needs:

| Crate | What it is |
|---|---|
| `convesso-core` | the protocol: handshake, sessions, relay client, direct paths |
| `convesso-stream` | optional reliable messages (§8); `no_std`, no allocator needed |
| `convesso-relay` | the relay server's logic, without I/O |
| `convesso-tokio` | the driver for servers, desktops and phones, and the `convesso-relay` binary |
| `convesso-embassy` | the driver for microcontrollers |
| `convesso-mlkem-native` | ML-KEM-768 for both drivers: `mlkem-native`'s C, pinned, behind a safe API |

## 3. Cryptography

- **Established constructions only.** No primitive is written by hand, and the handshake is a
  published pattern: one Noise instance, `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, followed by an
  upgrade with ML-KEM-768 (FIPS 203) that composes published constructions (below).
- **Threat B: X25519 may be broken now.** convesso is designed against an active attacker who
  computes X25519 today, not only against one who records traffic for a quantum computer later.
  Against recording, an ephemeral KEM would be enough; against an active attacker, authentication
  must hold without X25519 as well. So nothing travels under the handshake's keys but the
  upgrade: a first contact carries no data, and every packet of a session waits for the keys the
  upgrade derives.
- **Hybrid keys.** The session keys come from the Noise chaining key, with every ML-KEM shared
  secret mixed in, then a transcript that holds the Noise handshake hash and every KEM object, as
  Noise's HFS extension mixes a KEM secret and X-Wing's combiner binds the ciphertext and the key.
  Breaking X25519 alone, or ML-KEM alone, leaves them secret. A peer proves its static ML-KEM key by
  decapsulating, as the KEM-authenticated patterns of PQNoise and Rosenpass do; a renewal's
  pre-shared key is chained to the session's resumption secret, as Rosenpass feeds its KEM output
  into WireGuard's pre-shared key, so that a renewal is authenticated by that chain and never by
  X25519 alone. A formal model of the composition comes before version 2 is released.
- **No negotiation.** A wire version runs exactly one Noise instance and one KEM. A version an
  endpoint does not speak is refused with an explicit message, so the caller can tell what went
  wrong: an endpoint of version 2 answers so to version 1.
- **An identity is a key, and its KEM key the proof.** An endpoint is reached by its Ed25519
  public key, its address, and authenticated by its static ML-KEM-768 key, named by a 32-byte hash
  (`pq_key_hash`). Under threat B an address, and the peer id taken from it, only name a peer to
  route to: whoever computes X25519 can answer for it. There is no certificate authority, account
  or name service in the library: an application decides which keys it trusts.
- **Every binding says how it authenticates.** A context bound to one peer, an acceptance, a
  context open to everyone, a context that only dials and the pinned relay each name a `BoundPq`:
  `ExpectedHash` (the peer's KEM key must have this hash), `VerifyUpperLayer` (the hash is handed
  to the application, which vouches for the session once it has checked it; until then, who sent
  what arrives is authenticated only classically, and under threat B may be an impostor, so the
  application uses it only for its own check and takes none of it as the peer's data) or
  `EphemeralUnauthenticated` (without a secret pre-shared key, secrecy against recording, and
  nobody authenticated against an attacker who computes X25519; while X25519 holds, the Noise
  handshake still authenticates the peer by its static X25519 key). None is a default, and none
  is made from a peer id, so the compiler, not the documentation, refuses a binding that names
  none.
- **A session keeps the peer it authenticated.** A renewal that the other side answers as an
  opening, having no keys, must prove the static KEM key the session authenticated, whatever the
  binding: under `VerifyUpperLayer` nothing else holds the peer the application checked. Another
  key closes the session before its new keys carry anything, and its queue goes with it. The same
  key leaves the vouch as it was, so that forcing such openings buys a peer no longer stay.
- **Everything after the handshake is encrypted and authenticated**, with forward secrecy and
  protection against replay. A packet is not trusted because of the address it came from.
- **Keys are short-lived.** A key pair is renewed after 120 seconds of use and deleted after 180,
  each renewal running an upgrade of its own. A device that slept runs a fresh handshake and
  upgrade with each peer it reaches when it wakes: two round trips when each side holds the other's
  static KEM key, up to three when one does not and asks for it. A board keeps its peers' keys in
  RAM, so its first opening with each after a restart is the cold one. Through a relay whose link
  is up, this is what reaching a peer costs; reaching the relay is counted apart (§6).
- **A replayed first contact does nothing.** Every first contact names the sender's boot and a
  stamp that only rises, inside its encryption, as WireGuard's timestamp does. A responder
  remembers the newest it saw from each peer, and a first contact that is not newer has no effect
  before its handshake is confirmed: it is answered, so a sender whose clock went back is never
  refused, but it delivers nothing, wakes nobody and displaces nothing.
- **Secrets do not outlive their use.** Keys, the chaining key, the KEM's shared secrets, seeds and
  coins, the decapsulation key a board derives for each use, and the buffers a first contact is
  decrypted in are overwritten with zeros when they are no longer needed. The handshake's keys go
  once the upgrade's are confirmed, and a resumption secret goes with its session's keys.

The primitives come from widely used crates, audited where an audit exists, and each is kept
above the version that fixes its known advisories:

| Primitive | Crate |
|---|---|
| X25519 | `x25519-dalek` over `curve25519-dalek` |
| ChaCha20-Poly1305, XChaCha20-Poly1305 | `chacha20poly1305` |
| BLAKE2s | `blake2` |
| HMAC, for Noise's key derivation | `hmac` |
| ML-KEM-768 | `mlkem-native` v2.1.0 (PQ Code Package), its portable C, pinned by commit and built by `convesso-mlkem-native` |

The C is called only from `convesso-mlkem-native`: its three `unsafe` calls, each passing arrays of
the lengths FIPS 203 gives, are the whole boundary, behind a safe API. The core, the stream layer
and the embedded driver forbid `unsafe`.

The official test vectors of every primitive run on every target, the embedded ones included; for
ML-KEM, NIST's ACVP vectors run on the host, and on the embedded targets the vectors of a second
implementation checked against them. The handshake is compared byte for byte with `snow`, an
audited Noise implementation, and the upgrade with that second implementation. `cargo-deny`
fails the build on any dependency with a published advisory.

convesso itself has not been audited yet. We plan an external audit before version 1.0, and until
then it should be treated as young code.

## 4. Silence at rest

Keeping a connection "alive" usually means sending something every so often, whether or not
anyone has anything to say. On a battery-powered device, or on a metered link, that cost adds up.
convesso tries to avoid it.

- **Every timer that sends a packet is documented** next to it in the code, with its interval and
  what would break without it.
- **With no session in use, one thing may recur:** a device that asked to stay reachable through a
  relay sends one keep-alive a minute on its TCP link, about 4.6 MB a month. Without it, the NAT in
  front of the device would forget the link, and the device could no longer be reached.
- **Everything else happens on use.** Key renewals, the search for a direct path and the checks of
  that path are all caused by traffic. A session nobody uses lets its keys expire and becomes
  *dormant*: it sends nothing and sets no timer, and it is forgotten, so that a server's memory
  and the cost of each packet follow the peers in use, not every peer it met. The next datagram
  opens a session again.
- **A lost session is found on use, not by a timer.** A side that lost a session, restarted or
  evicted, answers the next packet under it with its index, and the sender renews at once
  (`PROTOCOL.md §5`). That answer costs nothing at rest and nothing on a session that works; the
  usual alternative, a keepalive after every burst received and a timer on the sender, would send
  on every one-way flow.
- **Traffic at rest is measured.** The tests run an idle month on a virtual clock and count what
  was sent.

This has a cost you may notice: after a pause, the first packet may go through the relay again
while the direct path is checked (§7). It is the price of not keeping a hole open in the NAT.

## 5. Drivers carry out the core's decisions

A driver owns the sockets, the clock and the random generator, and leaves the protocol's decisions
to the core.

- It hands the core every packet its sockets receive, with where it came from.
- It sends what the core outputs, on the path the core names.
- It opens and closes the relay's TCP link when the core asks, and reports what happened.
- It wakes the core at each deadline.

The decisions themselves (which path a packet takes, when to retry, how long to back off, when a
link is dead) are made in the core. This keeps the tokio driver and the embedded driver behaving
alike, and leaves a new driver less room for protocol mistakes.

A driver uses **one UDP socket** for the relay and for peers alike, so that the address the relay
sees is the address peers will reach.

A driver **never waits on the application**, and never stops reading its socket or the relay link
for it: one part of an application that does not read must not hold back another (§10). Its timers,
acknowledgements, keep-alives and commands go on whatever the application reads.

- **A datagram** for a context whose event stream has no room is dropped and counted. For its
  sender that is a loss on the network, which datagrams already expect.
- **Events without data** wait aside while their stream is full, one per context, peer and kind
  (for the node's own events, one per kind), the latest replacing the earlier: an application that
  reads late sees the latest state of each peer and of the relay, not every step.
- **Reliable messages** wait in their channel while their context's stream is full: its window
  closes, and only their sender waits (§8).

A driver **never waits on the relay link** either. A link whose far end stops reading, as when the
network goes silent, takes no more bytes; a driver that waited on it would stop everything, its
direct paths included, and the kernel would hold minutes of frames to pour out on whoever comes
back. So each driver keeps a bounded backlog for the link, in whole frames: 64 KiB on tokio, one
frame on the embedded driver. A frame that does not fit is dropped and counted, as a congested
network would drop it: datagrams expect losses, and a reliable channel sends again what it lost.
The frames the client needs to stay reachable, its keep-alive and its register, have room kept
beyond the bound; a link that cannot take even these is closed, so that the client is never taken
for registered on a link that did not take its register. What waited for a link goes with it, and
never reaches the next one.

Each driver gives the core a **boot** when it starts, which every first contact names (§3). The
tokio driver uses the Unix time in milliseconds, or an epoch the application keeps; a clock set
back never costs a connection. The embedded driver uses an epoch its
integrator gives, from a clock or a counter kept across resets, or else draws a random boot.

**The relay runs whatever its sockets do.** An accept that fails, for lack of descriptors for
instance, rests the listener for 50 ms and never stops it; a receive error on the UDP socket is
skipped. A reader that outpaces the relay is held back, never buffered without a bound.

**The KEM runs outside the core.** The core asks its driver for each ML-KEM operation, naming
where the output goes, and takes the result back; it never holds the static KEM secret, which stays
with the driver beside the identity. An operation takes about a tenth of a millisecond on a server
and 7 to 9 ms on a 32-bit microcontroller. Run between the core's calls, it keeps them short, and
on a board its stack sits beside the core's deepest call rather than on top of it.

**An upgrade leaves at the transport's pace.** Its objects are over a kilobyte each. The core
outputs the next one only when the driver says the transport can take it, and on a board each
object is computed straight into the free frame, then sealed: the embedded driver's relay link
holds one frame, so a burst there leaves one object at a time rather than losing the rest. An
object sent again is rebuilt from its seed or coins, never stored.

An embedded device is given its identity when it is made, as a record of 1,312 bytes: its X25519
scalar, its address, its 64-byte ML-KEM seed and its encapsulation key. The node reads the
encapsulation key where it lies, in flash; each decapsulation with the static key derives the key
pair from the seed, checks it against the record, and zeroes it after use. A record whose seed is
blank does not start. The tokio driver keeps the seed in a file beside the identity, created once
with private permissions; a file that cannot be read stops the start rather than make a new key,
which would change the hash that peers pin. An embedded device takes its randomness from the
chip's hardware generator. If the generator does not work, the driver does not start.

The core does not draw from the hardware directly, but from a generator over ChaCha20 that the
hardware seeds. Its key is the XOR of two 32-byte hardware blocks read at start. Each draw takes
the keystream of the key, whose first 32 bytes become the next key, written over the old one: a
state read later reveals nothing drawn before it. Every 1 KiB drawn, or every 256 draws, a fresh
hardware block is mixed into the key. Every hardware block is health-tested: one equal to the
block before, all zeros or all ones, or holding a run of 8 equal bytes (SP 800-90B's repetition
count) fails. A failure at start refuses the start. After it, a failure stops the device, as a
read error does: the core is never handed bytes from a generator that stuck.

The health test catches a generator that stopped, not one that is merely weak. What makes the
hardware's output fit for keys is the integrator's part, per chip:

- **ESP32:** the generator draws its entropy from the radio's noise. With Wi-Fi and Bluetooth off,
  its output is fit for keys only after the bootloader's entropy source has been enabled
  (`bootloader_random_enable`), and until it is disabled.
- **STM32 with a TRNG:** its clock must be enabled and within the range the reference manual
  gives. A read must check the seed and clock error flags (`SECS`, `CECS`) and fail when either is
  set, so that the driver stops rather than draws from a stalled generator.

The tokio driver takes the relay's host by name, and resolves it when the relay is needed: at each
opening of the link, or for a packet to the relay with no address yet. A name that does not resolve
never stops the node from starting or changing relay, so the LAN keeps working without DNS. The
embedded driver resolves nothing: its integrator gives the relay's addresses.

## 6. The relay

Two devices behind NATs often cannot reach each other at first. A relay helps them meet.

- **It forwards sealed packets between keys.** The relay cannot read, forge or alter what it
  carries. It does learn which keys use it and which pairs talk, but not what they say.
- **Its keys are pinned.** A client is given the relay's public key and the hash of its static KEM
  key, and accepts no other relay in its place. The relay is reached through an ordinary convesso
  session, so an impostor on the network fails the upgrade.
- **The relay session upgrades before any frame.** No register, forward or deliver travels before
  the relay session's upgrade completes: who talks to whom is kept from the network as the content
  is. The relay authenticates each client by the first KEM key it proves, kept in memory on
  probation, then written once the client comes back hours later, and closes a later session that
  proves another. Whoever breaks a client's X25519 thus cannot register as that client and learn
  who seeks it.
- **TCP keeps a device reachable, UDP carries the traffic.** A resting device keeps one TCP link,
  through which the relay can wake it. Active traffic moves to UDP as soon as UDP is seen to work.
- **A device that wakes reaches its relay first.** With no keys for the relay, its first packet for
  a peer waits in the relay session's queue, and leaves under the keys of that session's upgrade:
  two round trips to the relay when each side holds the other's static KEM key, up to three when
  one asks for it. The client stores the relay's key, and the relay its stable clients' (a key in
  flash or a file, kept across restarts), so the cold case comes once per client and relay. The
  peer's own handshake and upgrade follow, as §3 counts them. Nothing travels inside a handshake.
- **The relay tells a client its public address,** inside their session, when it changes, so no
  separate address probes are needed.
- **A peer that comes is reached at once.** The relay remembers, for a dial's life, who sought a
  recipient that was not there, and tells them when it comes; their dials try again then, rather
  than at their next attempt. Nobody else hears of it, and nothing is sent at rest. What the relay
  remembers for this, and for its not-connected notices, is bounded per sender and in total, so it
  cannot grow without limit however many clients ask, nor however fast.
- **The relay does not wait on a slow recipient.** Each client has limits; a packet beyond them,
  or for a recipient whose queue is full, is dropped. Every write the relay makes on a link counts
  against that link's backlog, its answers to keep-alives included.
- **Who may use a relay is declared.** Its operator gives an allowlist of client keys, or says
  `open = true`; a configuration that says neither, or both, does not start. An open relay carries
  anyone's packets, within its limits: an operator chooses it knowing so.
- **Anonymous links cost their sender, not others.** Before a TCP link binds to a key, it is
  anyone's: it must bind within 20 seconds, at most 64 links of one IP prefix wait at once, and at
  the bound over all prefixes the most crowded prefix gives way. New links are limited per prefix,
  and over all prefixes only until they bind: a prefix's first link is never refused for the
  global budget. However many links an attacker opens, a device reconnecting after a relay restart
  is back within a round trip.
- **A client backs off until it is registered.** A link attempt that ends before the client is
  registered on it waits for a backoff, with jitter: 1 to 15 seconds after a link not opened, an
  opening that hangs or a link that dies, so that a resting device is back within about 22 seconds
  of its relay; 1 to 60 seconds after a relay session the relay refuses or does not answer, so that
  a relay shedding load is asked at most once a minute, never hammered. A packet to send brings the
  next attempt forward, at most once a second. Only a link the client was registered on is
  replaced at once.
- **A dead link is noticed even while the client sends.** The relay says nothing about what it
  carries, so a frame sent shows nothing about the link: only a frame heard does. A client that
  sends and hears nothing for 10 seconds asks with a keep-alive, which the relay answers at once,
  and takes the link for dead without an answer within 10 more. A link that dies while the device
  is busy is thus replaced within about 20 seconds, as WireGuard and QUIC notice a silent path,
  and its backlog is dropped with it rather than delivered minutes late. At rest nothing changes:
  one keep-alive a minute, answered within 20 seconds.
- **The application knows whether its relay is available.** It is told when the client is
  registered, and each time an attempt ends or a registered link is lost, with the reason.
- **One relay at a time, changed while running.** An application moving its devices from one relay
  to another tells each node the new relay; the node forgets the old one and registers on the new
  one, without restarting and without closing a session. A node does not keep two relays: while
  some peers have moved and others not, those on different relays reach each other only directly,
  and the application keeps that window short. A relay that forwards between relays could close it
  later without a change on the wire.
- **TLS around the link is camouflage, never trust.** On a network that lets out only TLS, the
  tokio driver can wrap the TCP link in TLS 1.3 (feature `tls`), and the relay serves both kinds of
  link on one port. The node accepts any certificate: the relay's pinned key, checked in the relay
  session inside, is what is trusted, so a proxy that inspects TLS sees only sealed packets. The
  embedded driver has no TLS: it would cost a microcontroller far more than it hides.

## 7. Paths

- **The relay first, then a direct path.** A session opens through the relay. The two sides
  exchange the addresses each might be reached at, and probe them at the same moment.
- **An application that knows where a peer may be says so.** It may give up to 8 address hints per
  peer, such as one per interface or family. Every attempt of a dial tries them all at once, as
  they are then, so a hint learned during a dial is used straight away. The relay joins a quarter
  of a second after the first attempt, and with the hints from the second. A wrong hint costs a
  packet and those 250 ms. A peer that answers its hint on the LAN is reached without the relay
  ever learning of the dial.
- **A path is used only once it has been seen to work both ways:** an answer to a probe came back
  from that address.
- **The best working path is preferred:** an address on the same local network, then IPv6, then
  IPv4, and the relay when there is none.
- **A direct path is trusted for 15 seconds after the last packet on it.** After a longer pause,
  the next packet goes through the relay, which still works, while one probe checks the direct
  path. If the path answers, the packets after it go directly again.
- **A peer that moved is followed at once, not after 15 seconds.** When the peer's newest packet
  comes through the relay after it had used the direct path, or its new list drops the path's
  address, the path is checked the same way at once. A phone leaving Wi-Fi is then reached
  through the relay within about a second. A side whose own network changed stops trusting the
  addresses it heard its peers at, takes the relay until it hears them again, and sends each live
  session one packet there, so that a peer is told even by a device that only receives. That packet
  waits for the relay to have the device again: sent while the link is being replaced, it would go
  over a UDP that the new network may not carry yet.
- **No port prediction.** When a NAT gives a different port to each destination, the session stays
  on the relay rather than trying to guess ports.
- **An application can exclude address ranges,** such as those of its own tunnels, so that a path
  never loops through them.
- **No peer alone chooses an endpoint's addresses.** An address peers saw it at becomes a
  candidate, offered to its other peers, only once two different peers have seen it at the same
  IP address within two minutes.
- **A peer cannot make a session probe without end.** A session starts at most 3 attempts at
  once, then one every 10 seconds, however many lists its peer sends. A peer that moves is still
  followed at once: the budget is full when it is needed.

## 8. Reliable messages

The core carries datagrams: small, unordered, and possibly lost. Many applications also need
messages that arrive whole and in order. That is `convesso-stream`, kept outside the core so that
a device that does not need it does not carry it.

- **Standard algorithms:** the retransmission timeout of RFC 6298, NewReno congestion control
  (RFC 5681, RFC 6582), selective acknowledgements (RFC 6675). Only the frame format is new.
- **One ordered channel per session.** A message arrives whole, once and in order, or the channel
  is reset, with one event on each side.
- **The reader decides how much each peer may hand it.** With delivery credit, a channel hands out
  only as many bytes as its reader granted, so a reader that stops taking one peer's messages holds
  back that peer's sender alone, through the channel's own window. A reader that gives a channel up
  resets it on its side, and the sender is told. The tokio driver builds a receiver per peer on
  this, for the contexts that ask for it.
- **Each context may take smaller messages** than the configuration's largest: its channels
  advertise that size, refuse a larger one from the application, and reset a peer that sends one.
  The buffers stay the configuration's.
- **Datagrams do not wait for messages.**
- **Quiet at rest:** with everything acknowledged, the channel sets no timer.
- **Channels live with their session.** When a session goes idle, or a new one replaces it, its
  channel starts new incarnations for what comes next, and a channel left with nothing is
  forgotten: a server holds the channels in use, not one for every peer it ever met. A reset
  reports a loss only: a peer that restarted between two messages continues silently, since
  nothing was lost and, on the wire, a restart and a session that went idle look the same.
- **What a channel carries waits for a vouch.** A new session under `VerifyUpperLayer` may have
  another peer behind it than the old one. A channel that still carries data from the old
  session sends none of it into the new one until the application vouches for it; the driver
  tells the channel both, as it tells it of every connection. What a channel receives is not
  held: messages arrive before the vouch as after, and the application, as for datagrams, uses
  those that came before only for its own check.

## 9. How it is checked

- **A deterministic simulator** runs the core with a virtual clock, loss, reordering, duplication
  and NATs of each behaviour.
- **Every decoder is fuzzed,** and the fuzz targets run in CI (`fuzz/`).
- **The indexes are checked against walks.** In the tests and the simulator, every poll also walks
  every session and channel, and asserts that the index found what the walk finds.
- **Test vectors are committed** and run on every target: on the host, and under QEMU for ARM
  Cortex-M and RISC-V (`firmware/`). They are produced or checked by implementations independent
  of convesso's own code, so a disagreement points to a bug on one side.
- **Flash and RAM are budgeted.** The reference firmware is built for both embedded targets on
  every change, and compared with `footprint-budget.toml`. A change that grows either raises the
  budget in the same diff, where a reviewer can see it.
- **So is the stack, chain by chain.** What a task needs is the deepest chain of frames below it,
  not its largest frame. On every change, the reference firmware is built again with each
  function's frame recorded, its calls are read from the disassembly, and the deepest chain from
  each of its roots is compared with `stack-budget.toml`. A call through a trait object or a
  function pointer counts as the deepest of the targets declared for it, and convesso's own are
  counted, so that a new one is seen in review (`scripts/stack.py`). The C library's frames come
  from the call graph GCC writes beside each object (`-fcallgraph-info=su`); a call that graph
  cannot resolve, or a frame of unbounded size, fails the check.
- **An overflow at run time is not checked.** The vectors run under QEMU with nothing below the
  stack to catch it: an overflow there writes into static memory, and no check fails. The budget
  is what CI guarantees, and an embedded integrator gives each task at least its figure and
  guards the floor of the stack on the device:
  - on Cortex-M, with `flip-link`, which places the stack below static memory so that an
    overflow faults at the start of RAM, or with an MPU region at the floor of each stack;
  - on the ESP32-C3, with the ASSIST_DEBUG stack pointer monitor (`DebugAssist` in esp-hal),
    which interrupts as the stack pointer passes a bound, or ESP-IDF's
    `CONFIG_ESP_SYSTEM_HW_STACK_GUARD`, which uses it. esp-hal's default guard watches a single
    word near the floor, and a frame larger than the distance to it can step over it.
- **A check that the core needs no allocator** runs on every change.
- **Every change reaches `main` through a pull request,** checked as merged with `main`. Each
  check runs when the files it covers change: the host checks always, the embedded ones for what
  the firmware links, the fuzz targets of the crates that changed. Everything runs every week and
  before a release.

## 10. Contexts

A **context** is an application protocol, named by the application: a chat, a file transfer, a
sensor's readings. Every handshake is bound to one, through the Noise prologue (`PROTOCOL.md §3`),
so a session in one context is never a session in another, and a peer that dials a context the node
does not serve meets silence, as a stranger does.

- **A node serves contexts while it runs.** It starts serving none. The application opens a
  context, gets a handle for it, and closes it by dropping the handle: a library started later, or
  a feature switched on at runtime, takes its protocol without restarting the node, and a library
  that stops releases it. Closing a context closes its sessions, each with one authenticated close:
  with the application's code, or `0x0001`, a close without a code, when the handle is dropped.
- **Each context has its own access:** a policy that admits peers, one peer it is bound to, or
  none, when the application only dials in it. Changing the access judges again the sessions this
  side accepted in that context, and closes those no longer admitted; sessions this side dialled go
  on, since access governs who may reach the node.
- **Each handle sees its context alone:** its peers' connections, datagrams, messages and closes.
  Two libraries on one node do not see each other's peers, and one that does not read holds back
  neither the other nor the node (§5). The node's own events (the relay's availability, the
  address it is seen at) have a stream of their own.
- **How many contexts** a node serves is its storage configuration's, like its other tables
  (§2): 4 on the reference microcontroller configuration, the relay's included; as memory allows
  on a server.

**Names** are bytes, up to 32, and nothing enforces their form. The convention is that of ALPN,
`organisation/protocol/version`, such as `example.org/chat/1`, so that two libraries do not pick
the same name by chance.

**Versions** are contexts: a protocol that changes incompatibly takes a new name. To migrate, a
node serves both versions for as long as old peers remain, and a dialer tries the newer first,
falling back to the older when the newer meets silence. A context is not negotiated with the peer:
a dialer names the one it wants.
