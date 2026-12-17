//! Keeping a responder reachable under a flood (`PROTOCOL.md §4`).
//!
//! `mac1` stops strangers for the cost of a hash, but an address is public, so
//! anyone may still make a responder run a Diffie-Hellman per packet. This
//! module gives a responder what WireGuard gives one, with convesso's own labels
//! and source binding:
//!
//! - a **load bucket**: until it runs dry, nothing changes;
//! - under load, a **cookie reply** instead of a Diffie-Hellman for a first
//!   contact without a valid `mac2`. The cookie is a MAC of the packet's
//!   [`Source`] under a secret that rotates every 120 s, so a spoofed source
//!   never receives the cookie it would need;
//! - a **rate per source**, an IP prefix whatever its ports, set by the
//!   storage profile, for first contacts whose `mac2` is valid, and a **cap**
//!   over all sources together;
//! - a memory of **recent ephemerals**, so an exact replay costs no
//!   Diffie-Hellman.
//!
//! All of it runs on caller-supplied time and sends nothing on its own.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::time::Duration;

use blake2::digest::consts::U16;
use blake2::digest::{Digest, KeyInit, Mac as _};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};

use crate::handshake::messages::MessageError;
use crate::handshake::{Entropy, INDEX_LEN, Index};
use crate::identity::PeerId;
use crate::storage::Table;
use crate::time::Instant;
use crate::wire::{MAC_LEN, Mac, VERSION_BYTE};

/// A cookie: 16 bytes.
pub type Cookie = [u8; COOKIE_LEN];

/// Length of a cookie.
pub const COOKIE_LEN: usize = 16;

/// Length of version 2's cookie reply.
pub const COOKIE_REPLY_LEN: usize = NONCE_AT + NONCE_LEN + COOKIE_LEN + 16;

/// Where a cookie reply's nonce starts: after the version, the type and the
/// index.
const NONCE_AT: usize = 2 + INDEX_LEN;

/// Byte 1 of a cookie reply.
pub const TYPE_COOKIE_REPLY: u8 = 0x03;

/// How long a responder's cookie secret lives, and so how long an initiator
/// uses a cookie. Sends nothing.
pub const COOKIE_LIFETIME: Duration = Duration::from_secs(120);

/// How long a responder remembers an ephemeral key. Sends nothing.
pub const EPHEMERAL_MEMORY: Duration = Duration::from_secs(5);

/// The longest direct source a driver may give.
pub const MAX_DIRECT_SOURCE_LEN: usize = 32;

const COOKIE_LABEL: &[u8; 15] = b"convesso-cookie";
const NONCE_LEN: usize = 24;
const TAG_DIRECT: u8 = 0x01;
const TAG_RELAYED: u8 = 0x02;
/// A source's IP prefix, as rates count it: never a cookie's tag.
const TAG_PREFIX: u8 = 0x03;

/// Where a packet came from, as the driver knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source<'a> {
    /// On a direct path: the driver's encoding of the IP address and port, at
    /// most [`MAX_DIRECT_SOURCE_LEN`] bytes.
    Direct(&'a [u8]),
    /// Through a relay: the sender, as the relay authenticated it. Over a relay
    /// the IP address is the relay's, so it would name every relayed peer alike.
    Relayed(PeerId),
}

/// A source as a table key: its tag, its length and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceKey {
    tag: u8,
    len: u8,
    bytes: [u8; MAX_DIRECT_SOURCE_LEN],
}

impl crate::storage::Empty for SourceKey {
    const EMPTY: Self = Self::EMPTY;
}

impl Source<'_> {
    /// The source as a key, or `None` for a direct source longer than allowed,
    /// which is a driver bug: such a packet is dropped.
    #[must_use]
    pub fn key(&self) -> Option<SourceKey> {
        let (tag, bytes): (u8, &[u8]) = match self {
            Self::Direct(bytes) => (TAG_DIRECT, bytes),
            Self::Relayed(peer) => (TAG_RELAYED, peer.as_bytes()),
        };
        let mut key = SourceKey {
            tag,
            len: u8::try_from(bytes.len()).ok()?,
            bytes: [0; MAX_DIRECT_SOURCE_LEN],
        };
        key.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(key)
    }
}

/// The longest IP source: an IPv6 address and a port.
pub const IP_SOURCE_LEN: usize = 18;

/// An IP address and port as a direct source, in the encoding every driver
/// uses (`DESIGN.md §5`): the IPv4 address (4 bytes) or the IPv6 address (16
/// bytes), then the port (2 bytes, big-endian). An IPv4-mapped IPv6 address is
/// encoded as IPv4, so that one peer has one source however a dual-stack
/// socket reports it. Returns the bytes and how many are used.
#[must_use]
pub fn encode_ip(address: SocketAddr) -> ([u8; IP_SOURCE_LEN], usize) {
    let mut out = [0u8; IP_SOURCE_LEN];
    let port = address.port().to_be_bytes();
    let ip = match address.ip() {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip @ IpAddr::V4(_) => ip,
    };
    let len = match ip {
        IpAddr::V4(ip) => {
            out[..4].copy_from_slice(&ip.octets());
            out[4..6].copy_from_slice(&port);
            6
        }
        IpAddr::V6(ip) => {
            out[..16].copy_from_slice(&ip.octets());
            out[16..18].copy_from_slice(&port);
            18
        }
    };
    (out, len)
}

/// The IP address and port an IP source names, or `None` for bytes of another
/// length.
#[must_use]
pub fn decode_ip(bytes: &[u8]) -> Option<SocketAddr> {
    let (ip, port) = match bytes.len() {
        6 => {
            let ip: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(ip)), bytes.get(4..6)?)
        }
        18 => {
            let ip: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(ip)), bytes.get(16..18)?)
        }
        _ => return None,
    };
    let port: [u8; 2] = port.try_into().ok()?;
    Some(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

impl SourceKey {
    /// No source: what a free slot holds.
    pub(crate) const EMPTY: Self = Self {
        tag: 0,
        len: 0,
        bytes: [0; MAX_DIRECT_SOURCE_LEN],
    };

    /// The source an IP address and port are, in the core's encoding.
    #[must_use]
    pub fn from_ip(address: SocketAddr) -> Self {
        let (bytes, len) = encode_ip(address);
        let mut key = Self {
            tag: TAG_DIRECT,
            len: u8::try_from(len).unwrap_or(0),
            bytes: [0; MAX_DIRECT_SOURCE_LEN],
        };
        if let (Some(field), Some(bytes)) = (key.bytes.get_mut(..len), bytes.get(..len)) {
            field.copy_from_slice(bytes);
        }
        key
    }

    /// The IP address and port a direct source names, if it is an IP source.
    #[must_use]
    pub fn as_ip(&self) -> Option<SocketAddr> {
        self.as_direct().and_then(decode_ip)
    }

    /// A direct source's bytes, in the driver's encoding: where a driver sends
    /// a packet the core addressed to it. `None` for a relayed source.
    #[must_use]
    pub fn as_direct(&self) -> Option<&[u8]> {
        (self.tag == TAG_DIRECT)
            .then(|| self.bytes.get(..usize::from(self.len)))
            .flatten()
    }

    /// The source as its rate under load is counted (`PROTOCOL.md §4`): an
    /// IP source as its prefix, the IPv4 address or the first 64 bits of the
    /// IPv6 one, without the port, so that ports and the addresses of one
    /// /64 are one source; any other source as it is.
    #[must_use]
    pub fn rate_key(&self) -> Self {
        let Some(address) = self.as_ip() else {
            return *self;
        };
        let mut key = Self {
            tag: TAG_PREFIX,
            len: 0,
            bytes: [0; MAX_DIRECT_SOURCE_LEN],
        };
        match address.ip() {
            IpAddr::V4(v4) => {
                key.bytes[..4].copy_from_slice(&v4.octets());
                key.len = 4;
            }
            IpAddr::V6(v6) => {
                key.bytes[..8].copy_from_slice(&v6.octets()[..8]);
                key.len = 8;
            }
        }
        key
    }

    /// The sender a relayed source names, or `None` for a direct source.
    #[must_use]
    pub fn relayed_from(&self) -> Option<PeerId> {
        if self.tag != TAG_RELAYED {
            return None;
        }
        let bytes: [u8; 32] = self.bytes.get(..32)?.try_into().ok()?;
        Some(PeerId::vouched(bytes))
    }

    fn tagged(&self) -> (u8, &[u8]) {
        (
            self.tag,
            self.bytes.get(..usize::from(self.len)).unwrap_or_default(),
        )
    }
}

/// Keyed BLAKE2s with a 16-byte output. Every key passed here is a 32-byte
/// secret or a 16-byte cookie, within BLAKE2s's 32-byte limit, so it cannot
/// fail; callers still treat `None` as a MAC that matches nothing.
fn keyed_blake2s_16(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 16]> {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).ok()?;
    for part in parts {
        mac.update(part);
    }
    Some(mac.finalize().into_bytes().into())
}

/// The cookie of `source` under `secret`:
/// `BLAKE2s(key = secret, out = 16)(tag || source)`.
#[must_use]
pub fn cookie(secret: &[u8; 32], source: &SourceKey) -> Cookie {
    let (tag, bytes) = source.tagged();
    keyed_blake2s_16(secret, &[&[tag], bytes]).unwrap_or_default()
}

/// `mac2` over `prefix`: `BLAKE2s(key = cookie, out = 16)`.
#[must_use]
pub fn mac2(cookie: &Cookie, prefix: &[u8]) -> Mac {
    keyed_blake2s_16(cookie, &[prefix]).unwrap_or_default()
}

/// Whether a first contact's `mac2` is valid under `cookie`, compared in
/// constant time.
#[must_use]
pub fn verify_mac2(cookie: &Cookie, packet: &[u8]) -> bool {
    let Some(prefix_len) = packet.len().checked_sub(MAC_LEN) else {
        return false;
    };
    let (Some(prefix), Some(carried)) = (packet.get(..prefix_len), packet.get(prefix_len..)) else {
        return false;
    };
    let Ok(mut mac) = <Blake2sMac<U16> as KeyInit>::new_from_slice(cookie) else {
        return false;
    };
    mac.update(prefix);
    mac.verify_slice(carried).is_ok()
}

/// The key a cookie is encrypted under for the responder at `address`:
/// `BLAKE2s-256("convesso-cookie" || address)`.
fn cookie_key(address: &[u8; 32]) -> Key {
    let mut hash = Blake2s256::new();
    hash.update(COOKIE_LABEL);
    hash.update(address);
    let key: [u8; 32] = hash.finalize().into();
    Key::from(key)
}

/// Writes a cookie reply: `0x02 | 0x03 | index | nonce | cookie encrypted`,
/// with the first contact's `mac1` as associated data.
#[must_use]
pub fn write_cookie_reply(
    address: &[u8; 32],
    initiator_index: Index,
    nonce: &[u8; NONCE_LEN],
    cookie: &Cookie,
    mac1: &Mac,
) -> Option<[u8; COOKIE_REPLY_LEN]> {
    let mut sealed = *cookie;
    let tag = XChaCha20Poly1305::new(&cookie_key(address))
        .encrypt_inout_detached(&XNonce::from(*nonce), mac1, sealed.as_mut_slice().into())
        .ok()?;
    let mut packet = [0u8; COOKIE_REPLY_LEN];
    let (header, rest) = packet.split_at_mut(NONCE_AT);
    header
        .get_mut(..2)?
        .copy_from_slice(&[VERSION_BYTE, TYPE_COOKIE_REPLY]);
    header
        .get_mut(2..NONCE_AT)?
        .copy_from_slice(&initiator_index.to_le_bytes());
    let (nonce_field, rest) = rest.split_at_mut(NONCE_LEN);
    nonce_field.copy_from_slice(nonce);
    let (cookie_field, tag_field) = rest.split_at_mut(COOKIE_LEN);
    cookie_field.copy_from_slice(&sealed);
    tag_field.copy_from_slice(&tag);
    Some(packet)
}

/// A cookie reply, its header checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieReply<'a> {
    /// The initiator's index it answers.
    pub initiator_index: Index,
    /// The nonce.
    pub nonce: &'a [u8; NONCE_LEN],
    /// The cookie, encrypted, and its tag.
    pub sealed: &'a [u8; COOKIE_LEN + 16],
}

/// Reads a cookie reply's header.
///
/// # Errors
///
/// A [`MessageError`] when it is not exactly a version 2 cookie reply.
pub fn parse_cookie_reply(packet: &[u8]) -> Result<CookieReply<'_>, MessageError> {
    match packet {
        [VERSION_BYTE, TYPE_COOKIE_REPLY, ..] if packet.len() == COOKIE_REPLY_LEN => {}
        [VERSION_BYTE, TYPE_COOKIE_REPLY, ..] => {
            return Err(MessageError::WrongLength {
                expected: COOKIE_REPLY_LEN,
                actual: packet.len(),
            });
        }
        [VERSION_BYTE, ..] => return Err(MessageError::WrongType),
        _ => return Err(MessageError::WrongVersion),
    }
    let length = MessageError::WrongLength {
        expected: COOKIE_REPLY_LEN,
        actual: packet.len(),
    };
    Ok(CookieReply {
        initiator_index: crate::handshake::messages::index_at(packet, 2).ok_or(length)?,
        nonce: packet
            .get(NONCE_AT..NONCE_AT + NONCE_LEN)
            .and_then(|b| b.try_into().ok())
            .ok_or(length)?,
        sealed: packet
            .get(NONCE_AT + NONCE_LEN..COOKIE_REPLY_LEN)
            .and_then(|b| b.try_into().ok())
            .ok_or(length)?,
    })
}

/// Opens a cookie reply as the initiator that dialled `address` with a first
/// contact whose `mac1` was `mac1`. `None` when it does not decrypt.
#[must_use]
pub fn open_cookie_reply(
    reply: &CookieReply<'_>,
    address: &[u8; 32],
    mac1: &Mac,
) -> Option<Cookie> {
    let (sealed, tag) = reply.sealed.split_at(COOKIE_LEN);
    let mut cookie: Cookie = sealed.try_into().ok()?;
    XChaCha20Poly1305::new(&cookie_key(address))
        .decrypt_inout_detached(
            &XNonce::from(*reply.nonce),
            mac1,
            cookie.as_mut_slice().into(),
            &Tag::try_from(tag).ok()?,
        )
        .ok()?;
    Some(cookie)
}

/// A responder's cookie secret, drawn when first needed and replaced 120 s
/// after it was drawn.
#[derive(Default)]
pub(crate) struct CookieSecret {
    current: Option<([u8; 32], Instant)>,
}

impl Drop for CookieSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some((secret, _)) = self.current.as_mut() {
            secret.zeroize();
        }
    }
}

impl CookieSecret {
    /// No secret yet: one is drawn when first needed.
    pub(crate) const EMPTY: Self = Self { current: None };

    /// The secret in force at `now`, drawing a fresh one if there is none or it
    /// has lived [`COOKIE_LIFETIME`].
    pub(crate) fn at(&mut self, now: Instant, entropy: &mut impl Entropy) -> &[u8; 32] {
        let expired = self
            .current
            .is_none_or(|(_, drawn)| now >= drawn.saturating_add(COOKIE_LIFETIME));
        if expired {
            let mut secret = [0u8; 32];
            entropy.fill(&mut secret);
            self.current = Some((secret, now));
        }
        match &self.current {
            Some((secret, _)) => secret,
            None => &[0; 32],
        }
    }
}

/// A token bucket in millionths of a token, refilled from caller time: fine
/// enough for a rate below one a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bucket {
    micro: u64,
    at: Instant,
}

impl crate::storage::Empty for Bucket {
    const EMPTY: Self = Self {
        micro: 0,
        at: Instant::from_millis(0),
    };
}

/// A token, in a [`Bucket`]'s unit.
const TOKEN: u64 = 1_000_000;

impl Bucket {
    pub(crate) fn full(burst: u32, now: Instant) -> Self {
        Self {
            micro: u64::from(burst) * TOKEN,
            at: now,
        }
    }

    /// Refills to `now` at `millirate` thousandths of a token a second, at
    /// most `burst` tokens: `millirate` millionths a millisecond.
    fn refill(&mut self, millirate: u32, burst: u32, now: Instant) {
        let elapsed = now.as_millis().saturating_sub(self.at.as_millis());
        self.micro = self
            .micro
            .saturating_add(elapsed.saturating_mul(u64::from(millirate)))
            .min(u64::from(burst) * TOKEN);
        self.at = self.at.max(now);
    }

    /// Whether a token is there at `now`, after refilling, taking none.
    pub(crate) fn ready(&mut self, rate_per_second: u32, burst: u32, now: Instant) -> bool {
        self.refill(rate_per_second.saturating_mul(1000), burst, now);
        self.micro >= TOKEN
    }

    /// Takes a token if one is there after refilling to `now`.
    pub(crate) fn take(&mut self, rate_per_second: u32, burst: u32, now: Instant) -> bool {
        self.take_milli(rate_per_second.saturating_mul(1000), burst, now)
    }

    /// [`Self::take`], at `millirate` thousandths of a token a second.
    pub(crate) fn take_milli(&mut self, millirate: u32, burst: u32, now: Instant) -> bool {
        self.refill(millirate, burst, now);
        if self.micro >= TOKEN {
            self.micro -= TOKEN;
            true
        } else {
            false
        }
    }

    /// When a token is there, refilled at `millirate` from `now`: `now` when
    /// one is, never for a bucket that does not refill.
    fn ready_at(&mut self, millirate: u32, burst: u32, now: Instant) -> Instant {
        self.refill(millirate, burst, now);
        if self.micro >= TOKEN {
            return now;
        }
        if millirate == 0 || burst == 0 {
            return Instant::from_millis(u64::MAX);
        }
        let millis = (TOKEN - self.micro).div_ceil(u64::from(millirate));
        Instant::from_millis(now.as_millis().saturating_add(millis))
    }
}

/// The rate of the KEM operations an endpoint runs for its upgrades
/// (`PROTOCOL.md §4`): one bucket per peer, over all its sessions, and one
/// over all peers, each operation drawing a token from both.
pub(crate) struct KemRates<T> {
    all: Option<Bucket>,
    peers: T,
    /// How many operations found no token, for the tests.
    #[cfg(test)]
    pub(crate) refused: usize,
}

impl<T: Table<PeerId, Bucket>> KemRates<T> {
    pub(crate) const EMPTY: Self = Self {
        all: None,
        peers: T::EMPTY,
        #[cfg(test)]
        refused: 0,
    };

    /// Room for `peers` buckets, for a table sized when the endpoint starts.
    pub(crate) fn reserve(&mut self, peers: usize) {
        self.peers.reserve(peers);
    }

    /// Takes a token for an operation of `peer`'s at `now` from both
    /// buckets, or says when both will have one, taking none. A peer not
    /// known starts full. When the table is full, the peer with the most
    /// tokens is forgotten and the new one starts with as many: forgetting a
    /// full bucket loses nothing, and peers that rotate through the table
    /// gain nothing by it.
    pub(crate) fn take<C: crate::storage::Config>(
        &mut self,
        peer: PeerId,
        now: Instant,
    ) -> Result<(), Instant> {
        let (millirate, burst) = (C::PEER_KEM_MILLIRATE, C::PEER_KEM_BURST);
        if self.peers.get(&peer).is_none() {
            let mut start = Bucket::full(burst, now);
            if self.peers.capacity().is_some_and(|c| self.peers.len() >= c) {
                let mut richest: Option<(u64, PeerId)> = None;
                self.peers.retain(|key, bucket| {
                    bucket.refill(millirate, burst, now);
                    if richest.is_none_or(|(micro, _)| bucket.micro > micro) {
                        richest = Some((bucket.micro, *key));
                    }
                    true
                });
                if let Some((micro, key)) = richest {
                    self.peers.remove(&key);
                    start.micro = micro;
                }
            }
            if self.peers.insert(peer, start).is_err() {
                return Err(Instant::from_millis(u64::MAX));
            }
        }
        let all_rate = C::KEM_RATE_PER_SECOND.saturating_mul(1000);
        let all = self
            .all
            .get_or_insert_with(|| Bucket::full(C::KEM_BURST, now));
        let Some(own) = self.peers.get_mut(&peer) else {
            return Err(Instant::from_millis(u64::MAX));
        };
        let at = all
            .ready_at(all_rate, C::KEM_BURST, now)
            .max(own.ready_at(millirate, burst, now));
        if at > now {
            #[cfg(test)]
            {
                self.refused += 1;
            }
            return Err(at);
        }
        all.micro -= TOKEN;
        own.micro -= TOKEN;
        Ok(())
    }

    /// When the bucket over all peers holds `tokens` tokens, taking none:
    /// `now` when it does, the time it will, or `None` when it never can,
    /// `tokens` being more than its burst.
    pub(crate) fn all_hold_at<C: crate::storage::Config>(
        &self,
        tokens: u64,
        now: Instant,
    ) -> Option<Instant> {
        let burst = C::KEM_BURST;
        if tokens > u64::from(burst) {
            return None;
        }
        let millirate = C::KEM_RATE_PER_SECOND.saturating_mul(1000);
        let mut all = self.all.unwrap_or_else(|| Bucket::full(burst, now));
        all.refill(millirate, burst, now);
        let wanted = tokens.saturating_mul(TOKEN);
        if all.micro >= wanted {
            return Some(now);
        }
        if millirate == 0 {
            return None;
        }
        let millis = (wanted - all.micro).div_ceil(u64::from(millirate));
        Some(Instant::from_millis(now.as_millis().saturating_add(millis)))
    }

    /// Gives back the token of an operation of `peer`'s the driver did not
    /// run: an encapsulation to a key it does not hold.
    pub(crate) fn refund<C: crate::storage::Config>(&mut self, peer: PeerId) {
        let give = |bucket: &mut Bucket, burst: u32| {
            bucket.micro = bucket
                .micro
                .saturating_add(TOKEN)
                .min(u64::from(burst) * TOKEN);
        };
        if let Some(all) = self.all.as_mut() {
            give(all, C::KEM_BURST);
        }
        if let Some(own) = self.peers.get_mut(&peer) {
            give(own, C::PEER_KEM_BURST);
        }
    }
}

/// Takes a token from `source`'s bucket, at `rate` a second with `burst` at
/// once, creating it full if unknown. When the table is full, the source seen
/// least recently is forgotten, and the new one starts with one token, not
/// its burst: sources that rotate through a full table gain nothing by it.
pub(crate) fn take_source_token<T: Table<SourceKey, Bucket>>(
    table: &mut T,
    source: SourceKey,
    rate: u32,
    burst: u32,
    now: Instant,
) -> bool {
    if table.get(&source).is_none() {
        let full = table.capacity().is_some_and(|c| table.len() >= c);
        if full {
            let mut oldest: Option<(Instant, SourceKey)> = None;
            table.for_each(|key, bucket| {
                if oldest.is_none_or(|(at, _)| bucket.at < at) {
                    oldest = Some((bucket.at, *key));
                }
            });
            if let Some((_, key)) = oldest {
                table.remove(&key);
            }
        }
        let start = if full {
            Bucket::full(1, now)
        } else {
            Bucket::full(burst, now)
        };
        if table.insert(source, start).is_err() {
            return false;
        }
    }
    table
        .get_mut(&source)
        .is_some_and(|bucket| bucket.take(rate, burst, now))
}

/// Whether `ephemeral` was seen within [`EPHEMERAL_MEMORY`] of `now`.
pub(crate) fn seen_recently<T: Table<[u8; 32], Instant>>(
    table: &T,
    ephemeral: &[u8; 32],
    now: Instant,
) -> bool {
    table.get(ephemeral).is_some_and(|expires| *expires > now)
}

/// Remembers `ephemeral` until `now + EPHEMERAL_MEMORY`, dropping expired
/// entries and, when still full, the one expiring first.
pub(crate) fn remember<T: Table<[u8; 32], Instant>>(
    table: &mut T,
    ephemeral: [u8; 32],
    now: Instant,
) {
    table.retain(|_, expires| *expires > now);
    if table.capacity().is_some_and(|c| table.len() >= c) {
        let mut first: Option<(Instant, [u8; 32])> = None;
        table.for_each(|key, expires| {
            if first.is_none_or(|(at, _)| *expires < at) {
                first = Some((*expires, *key));
            }
        });
        if let Some((_, key)) = first {
            table.remove(&key);
        }
    }
    let _ = table.insert(ephemeral, now.saturating_add(EPHEMERAL_MEMORY));
}

#[cfg(test)]
mod tests;
