//! The relay binary's configuration file, and starting a relay from it.
//!
//! ```toml
//! udp = "0.0.0.0:7400"
//! tcp = "0.0.0.0:7400"
//! identity = "relay.key"          # a 32-byte seed, created on first start, and beside it
//!                                 # relay.key.mlkem, the seed of the static ML-KEM key
//! tofu = "relay.key.tofu"         # optional: the clients' stable keys, by default beside the identity
//! open = true                     # admit every key; or give an [allowlist], never both
//!
//! [limits]                        # optional, each field: the defaults of convesso-relay
//! bytes_per_second = 2500000      # forwards per client
//! bytes_burst = 10000000
//! packets_per_second = 5000
//! packets_burst = 5000
//! first_contacts_per_recipient = 20
//! first_contacts_burst = 5
//! handshakes_per_ip = 20          # handshakes with the relay
//! handshakes_burst = 20
//! links_per_ip = 64               # TCP links at once
//! links_per_v6_prefix = 1024      # TCP links at once from one IPv6 /64
//! unbound_per_prefix = 64         # links of one prefix not yet bound to a key
//! max_unbound_links = 4096        # links not yet bound, over all prefixes
//! max_links = 65536               # TCP links at once, under the limit of open files
//! bind_within_seconds = 20        # a link not bound to a key by then is closed
//! new_links_per_prefix = 2        # new TCP links a second from one prefix, after a burst of links_per_ip
//! new_links_per_second = 5        # new TCP links not yet bound, over all addresses
//! new_links_burst = 50
//! queue_per_recipient = 262144    # bytes waiting on one link
//! link_silence_seconds = 180      # a silent link is closed
//! not_connected_every_ms = 1000   # one not-connected notice per sender and recipient
//! seekers_per_recipient = 32      # clients told when a recipient they sought arrives
//! asked_per_sender = 64           # recipients not connected remembered per sender
//! asked_total = 200000            # pairs remembered over all senders, ~500 bytes each
//! tofu_probation = 100000         # client keys first seen, in memory, ~150 bytes each
//! tofu_stable = 100000            # client keys kept across restarts, ~100 bytes each
//! tofu_new_per_prefix_hour = 16   # keys first seen an hour from one prefix
//! client_keys = 4096              # clients' static keys cached, ~1.2 KB each
//!
//! [allowlist]                     # optional: only these clients
//! keys = ["d75a9801..."]          # Ed25519 addresses, in hex
//! refusal_code = 256              # what every other key is refused with
//!
//! [tls]                           # optional, feature `tls`: TLS links beside plain ones
//! certificate = "relay.crt"       # PEM, the relay's certificate first
//! key = "relay.pem"               # PEM; on Unix readable by its owner alone
//! ```
//!
//! TLS authenticates nothing: clients accept any certificate, and trust the
//! relay's key alone (`PROTOCOL.md §6`). A self-signed certificate does.
//!
//! Clients pin the relay by its address and by its static ML-KEM key's
//! `pq_key_hash`, which the binary prints at each start: a location is
//! `<address>@<host:port>`, with the hash beside it.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use convesso_core::endpoint::{LINK_ANSWER_WITHIN, MIN_KEEPALIVE};
use convesso_core::handshake::RefusalCode;
use convesso_core::identity::{Address, PeerId};
use convesso_core::relay::MAX_CARRIED;
use convesso_relay::{Admit, Config, Limits, Policy, Relay};
use serde::Deserialize;
use tokio::net::{TcpListener, UdpSocket};

use crate::entropy::OsEntropy;
use crate::identity::{IdentityFileError, load_or_create};
use crate::relay_server::{CLIENT_KEYS, Notice, RelayKeys};

/// The configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Where to listen for UDP.
    pub udp: SocketAddr,
    /// Where to listen for TCP links.
    pub tcp: SocketAddr,
    /// The identity file; the static ML-KEM key's seed is beside it.
    pub identity: PathBuf,
    /// Where the clients' stable keys are kept across restarts:
    /// `<identity>.tofu` when not given.
    pub tofu: Option<PathBuf>,
    /// Limits, over the defaults.
    #[serde(default)]
    pub limits: LimitsFile,
    /// Every client key admitted: what a relay serving anyone declares,
    /// rather than becomes by leaving the allowlist out.
    #[serde(default)]
    pub open: bool,
    /// Only these clients, if set.
    pub allowlist: Option<AllowlistFile>,
    /// TLS on the TCP port, beside plain links, if set.
    pub tls: Option<TlsFile>,
}

/// The `[tls]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFile {
    /// The certificate chain, PEM, the relay's own certificate first.
    pub certificate: PathBuf,
    /// Its private key, PEM.
    pub key: PathBuf,
}

/// The `[limits]` table: each field optional.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsFile {
    /// Bytes of forwards a second, per client.
    pub bytes_per_second: Option<u64>,
    /// Bytes of forwards at once, per client.
    pub bytes_burst: Option<u64>,
    /// Forwards a second, per client.
    pub packets_per_second: Option<u64>,
    /// Forwards at once, per client.
    pub packets_burst: Option<u64>,
    /// First contacts carried to one recipient a second.
    pub first_contacts_per_recipient: Option<u64>,
    /// First contacts carried to one recipient at once.
    pub first_contacts_burst: Option<u64>,
    /// Handshakes with the relay a second from one IP address.
    pub handshakes_per_ip: Option<u64>,
    /// Handshakes with the relay at once from one IP address.
    pub handshakes_burst: Option<u64>,
    /// TCP links at once from one IP address.
    pub links_per_ip: Option<usize>,
    /// `links_per_v6_prefix`, at least 1.
    pub links_per_v6_prefix: Option<usize>,
    /// `unbound_per_prefix`, at least 1.
    pub unbound_per_prefix: Option<usize>,
    /// `max_unbound_links`, at least 1.
    pub max_unbound_links: Option<usize>,
    /// `max_links`, at least 1.
    pub max_links: Option<usize>,
    /// `bind_within`, in seconds, at least 16: a client's relay dial, 15
    /// seconds, must give up before its link is closed.
    pub bind_within_seconds: Option<u64>,
    /// New TCP links a second, over all addresses: what bounds how fast
    /// clients come back after a restart.
    pub new_links_per_second: Option<u64>,
    /// `new_links_per_prefix`, at least 1.
    pub new_links_per_prefix: Option<u64>,
    /// New TCP links at once, over all addresses.
    pub new_links_burst: Option<u64>,
    /// Bytes waiting on one recipient's link before packets for it drop.
    pub queue_per_recipient: Option<usize>,
    /// Seconds without anything arriving on a link before it is closed.
    pub link_silence_seconds: Option<u64>,
    /// Milliseconds between two not-connected notices for one sender and
    /// recipient.
    pub not_connected_every_ms: Option<u64>,
    /// Clients told of a recipient's arrival, per recipient; 0 tells none.
    pub seekers_per_recipient: Option<usize>,
    /// Recipients not connected remembered per sender; at least 1.
    pub asked_per_sender: Option<usize>,
    /// Pairs of sender and recipient remembered over all senders; at least 1.
    pub asked_total: Option<usize>,
    /// Client keys on probation, in memory; at least 1.
    pub tofu_probation: Option<usize>,
    /// Client keys kept across restarts; at least 1.
    pub tofu_stable: Option<usize>,
    /// Keys first seen an hour that one prefix may put on probation; at
    /// least 1.
    pub tofu_new_per_prefix_hour: Option<u64>,
    /// Clients' static keys cached for the encapsulations to them; at
    /// least 1.
    pub client_keys: Option<usize>,
}

/// The `[allowlist]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistFile {
    /// Ed25519 addresses, hex.
    pub keys: Vec<String>,
    /// The application refusal code for everyone else, `256` to `65535`.
    pub refusal_code: u16,
}

/// Parses a configuration file.
///
/// # Errors
///
/// The parser's message, which names the field at fault.
pub fn parse(text: &str) -> Result<FileConfig, String> {
    toml::from_str(text).map_err(|error| error.to_string())
}

/// Who may use the relay.
#[derive(Debug, Clone)]
pub enum FilePolicy {
    /// Everyone.
    Open,
    /// Only these keys; the others are refused with `code`.
    Allowlist {
        /// The keys.
        keys: HashSet<PeerId>,
        /// The refusal.
        code: RefusalCode,
    },
}

impl Policy for FilePolicy {
    fn admit(&mut self, peer: &PeerId) -> Admit {
        match self {
            Self::Open => Admit::Accept(None),
            Self::Allowlist { keys, code } if !keys.contains(peer) => Admit::Refuse(*code),
            Self::Allowlist { .. } => Admit::Accept(None),
        }
    }
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl FileConfig {
    /// The relay's limits: the defaults, with the file's over them.
    ///
    /// # Errors
    ///
    /// A message naming the `limits` field whose value would stop the relay
    /// from working: a rate or a bound of zero, a byte burst smaller than the
    /// largest packet, a link silence the clients' keep-alives cannot beat.
    pub fn relay_config(&self) -> Result<Config, String> {
        let d = Config::default();
        let l = &self.limits;
        let at_least = |name: &str, value: Option<u64>, default: u64, min: u64| match value {
            Some(v) if v < min => Err(format!("limits.{name}: {v} is below {min}")),
            Some(v) => Ok(v),
            None => Ok(default),
        };
        let silence_min = (MIN_KEEPALIVE + LINK_ANSWER_WITHIN).as_secs() + 10;
        let carried = u64::try_from(MAX_CARRIED).unwrap_or(u64::MAX);
        let links_per_ip = match l.links_per_ip {
            Some(0) => return Err("limits.links_per_ip: 0 is below 1".into()),
            Some(v) => v,
            None => d.links_per_ip,
        };
        let at_least_one = |name: &str, value: Option<usize>, default: usize| match value {
            Some(0) => Err(format!("limits.{name}: 0 is below 1")),
            Some(v) => Ok(v),
            None => Ok(default),
        };
        let asked_per_sender =
            at_least_one("asked_per_sender", l.asked_per_sender, d.asked_per_sender)?;
        let asked_total = at_least_one("asked_total", l.asked_total, d.asked_total)?;
        let queue_per_recipient = match l.queue_per_recipient {
            Some(v) if v < MAX_CARRIED => {
                return Err(format!(
                    "limits.queue_per_recipient: {v} is below {MAX_CARRIED}, the largest packet"
                ));
            }
            Some(v) => v,
            None => d.queue_per_recipient,
        };
        Ok(Config {
            limits: Limits {
                bytes_per_second: at_least(
                    "bytes_per_second",
                    l.bytes_per_second,
                    d.limits.bytes_per_second,
                    1,
                )?,
                bytes_burst: at_least("bytes_burst", l.bytes_burst, d.limits.bytes_burst, carried)?,
                packets_per_second: at_least(
                    "packets_per_second",
                    l.packets_per_second,
                    d.limits.packets_per_second,
                    1,
                )?,
                packets_burst: at_least(
                    "packets_burst",
                    l.packets_burst,
                    d.limits.packets_burst,
                    1,
                )?,
            },
            first_contacts_per_recipient: at_least(
                "first_contacts_per_recipient",
                l.first_contacts_per_recipient,
                d.first_contacts_per_recipient,
                1,
            )?,
            first_contacts_burst: at_least(
                "first_contacts_burst",
                l.first_contacts_burst,
                d.first_contacts_burst,
                1,
            )?,
            handshakes_per_ip: at_least(
                "handshakes_per_ip",
                l.handshakes_per_ip,
                d.handshakes_per_ip,
                1,
            )?,
            handshakes_burst: at_least(
                "handshakes_burst",
                l.handshakes_burst,
                d.handshakes_burst,
                1,
            )?,
            links_per_ip,
            links_per_v6_prefix: at_least_one(
                "links_per_v6_prefix",
                l.links_per_v6_prefix,
                d.links_per_v6_prefix,
            )?,
            unbound_per_prefix: at_least_one(
                "unbound_per_prefix",
                l.unbound_per_prefix,
                d.unbound_per_prefix,
            )?,
            max_unbound_links: at_least_one(
                "max_unbound_links",
                l.max_unbound_links,
                d.max_unbound_links,
            )?,
            max_links: at_least_one("max_links", l.max_links, d.max_links)?,
            bind_within: Duration::from_secs(at_least(
                "bind_within_seconds",
                l.bind_within_seconds,
                d.bind_within.as_secs(),
                16,
            )?),
            new_links_per_prefix: at_least(
                "new_links_per_prefix",
                l.new_links_per_prefix,
                d.new_links_per_prefix,
                1,
            )?,
            new_links_per_second: at_least(
                "new_links_per_second",
                l.new_links_per_second,
                d.new_links_per_second,
                1,
            )?,
            new_links_burst: at_least("new_links_burst", l.new_links_burst, d.new_links_burst, 1)?,
            queue_per_recipient,
            link_silence: Duration::from_secs(at_least(
                "link_silence_seconds",
                l.link_silence_seconds,
                d.link_silence.as_secs(),
                silence_min,
            )?),
            not_connected_every: l
                .not_connected_every_ms
                .map_or(d.not_connected_every, Duration::from_millis),
            seekers_per_recipient: l.seekers_per_recipient.unwrap_or(d.seekers_per_recipient),
            asked_per_sender,
            asked_total,
            tofu_probation: at_least_one("tofu_probation", l.tofu_probation, d.tofu_probation)?,
            tofu_stable: at_least_one("tofu_stable", l.tofu_stable, d.tofu_stable)?,
            tofu_new_per_prefix_hour: at_least(
                "tofu_new_per_prefix_hour",
                l.tofu_new_per_prefix_hour,
                d.tofu_new_per_prefix_hour,
                1,
            )?,
        })
    }

    /// How many clients' static keys the relay caches.
    ///
    /// # Errors
    ///
    /// A message naming `limits.client_keys` when it is 0.
    pub fn client_keys(&self) -> Result<usize, String> {
        match self.limits.client_keys {
            Some(0) => Err("limits.client_keys: 0 is below 1".into()),
            Some(keys) => Ok(keys),
            None => Ok(CLIENT_KEYS),
        }
    }

    /// Where the clients' stable keys are kept.
    #[must_use]
    pub fn tofu_file(&self) -> PathBuf {
        self.tofu.clone().unwrap_or_else(|| {
            let mut name = self.identity.as_os_str().to_owned();
            name.push(".tofu");
            PathBuf::from(name)
        })
    }

    /// The admission policy.
    ///
    /// # Errors
    ///
    /// A message naming `allowlist.keys` or `allowlist.refusal_code` when one
    /// is not usable; naming both options when the configuration gives
    /// neither an allowlist nor `open = true`, or gives both.
    pub fn policy(&self) -> Result<FilePolicy, String> {
        let list = match (&self.allowlist, self.open) {
            (None, true) => return Ok(FilePolicy::Open),
            (None, false) => {
                return Err(
                    "who may use the relay is not said: give an [allowlist] of client keys, \
                     or `open = true` to admit every key"
                        .into(),
                );
            }
            (Some(_), true) => {
                return Err(
                    "open = true and [allowlist] exclude each other: an allowlist admits only \
                     its keys"
                        .into(),
                );
            }
            (Some(list), false) => list,
        };
        let code = RefusalCode::application(list.refusal_code).ok_or_else(|| {
            format!(
                "allowlist.refusal_code: {} is not an application code (256 to 65535)",
                list.refusal_code
            )
        })?;
        let keys = list
            .keys
            .iter()
            .map(|key| {
                hex32(key)
                    .and_then(|bytes| Address::parse(bytes).ok())
                    .map(|address| address.peer_id())
                    .ok_or_else(|| format!("allowlist.keys: {key:?} is not an address"))
            })
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(FilePolicy::Allowlist { keys, code })
    }
}

/// Why a relay did not start.
#[derive(Debug)]
pub enum RelayStartError {
    /// The configuration.
    Config(String),
    /// The identity file.
    Identity(IdentityFileError),
    /// Binding a socket.
    Bind(std::io::Error),
    /// The certificate or the key, naming the file.
    Tls(String),
}

impl std::fmt::Display for RelayStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(error) => write!(f, "the configuration: {error}"),
            Self::Identity(error) => error.fmt(f),
            Self::Bind(error) => write!(f, "binding: {error}"),
            Self::Tls(error) => write!(f, "TLS: {error}"),
        }
    }
}

impl std::error::Error for RelayStartError {}

/// A relay ready to serve: its address, whether its identity was just
/// created, and where it listens.
pub struct Started {
    /// The relay's address, which clients pin.
    pub address: Address,
    /// Whether the identity file was created now.
    pub created: bool,
    /// The `pq_key_hash` of the relay's static ML-KEM key, which clients
    /// pin beside its address.
    pub pq_key_hash: [u8; 32],
    /// The bound UDP address.
    pub udp: SocketAddr,
    /// The bound TCP address.
    pub tcp: SocketAddr,
    /// Whether the TCP port serves TLS links too.
    pub tls: bool,
    serve: Serving,
}

impl Started {
    /// Serves until an I/O error.
    ///
    /// # Errors
    ///
    /// The sockets failing.
    pub async fn serve(self) -> std::io::Result<()> {
        self.serve.await
    }
}

/// Loads the identity, binds the sockets, and builds the relay a file
/// describes.
///
/// # Errors
///
/// A [`RelayStartError`].
pub async fn start(config: &FileConfig) -> Result<Started, RelayStartError> {
    start_with_notices(config, None).await
}

/// As [`start`], with the operator's notices sent to `notices`.
///
/// # Errors
///
/// A [`RelayStartError`].
pub async fn start_with_notices(
    config: &FileConfig,
    notices: Option<tokio::sync::mpsc::UnboundedSender<Notice>>,
) -> Result<Started, RelayStartError> {
    let policy = config.policy().map_err(RelayStartError::Config)?;
    let limits = config.relay_config().map_err(RelayStartError::Config)?;
    let client_keys = config.client_keys().map_err(RelayStartError::Config)?;
    // Before the identity and the sockets: a relay that cannot serve what it
    // is configured for creates nothing and binds nothing.
    let tls = config.tls.as_ref().map(load_tls).transpose()?;
    let (identity, pq, created) =
        load_or_create(&config.identity).map_err(RelayStartError::Identity)?;
    let address = *identity.address();
    let pq_key_hash = pq.pq_key_hash();
    let udp = UdpSocket::bind(config.udp)
        .await
        .map_err(RelayStartError::Bind)?;
    let listener = TcpListener::bind(config.tcp)
        .await
        .map_err(RelayStartError::Bind)?;
    let (udp_at, tcp_at) = (
        udp.local_addr().map_err(RelayStartError::Bind)?,
        listener.local_addr().map_err(RelayStartError::Bind)?,
    );
    let relay = Relay::new(
        identity,
        pq_key_hash,
        policy,
        OsEntropy,
        limits,
        convesso_core::time::Instant::from_millis(0),
    )
    .map_err(|error| RelayStartError::Config(error.to_string()))?;
    relay
        .set_boot_epoch(crate::node::unix_millis())
        .map_err(|error| RelayStartError::Config(error.to_string()))?;
    let keys = RelayKeys {
        pq,
        client_keys,
        tofu_file: Some(config.tofu_file()),
        notices,
    };
    Ok(Started {
        address,
        created,
        pq_key_hash,
        udp: udp_at,
        tcp: tcp_at,
        tls: tls.is_some(),
        serve: serve(relay, keys, udp, listener, tls),
    })
}

/// What serves the relay: with TLS when it has a certificate.
type Serving = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;

#[cfg(feature = "tls")]
type Acceptor = crate::tls::TlsAcceptor;
#[cfg(not(feature = "tls"))]
type Acceptor = std::convert::Infallible;

#[cfg(feature = "tls")]
fn serve(
    relay: Relay<FilePolicy, OsEntropy>,
    keys: RelayKeys,
    udp: UdpSocket,
    listener: TcpListener,
    tls: Option<Acceptor>,
) -> Serving {
    Box::pin(crate::relay_server::serve_with(
        relay, keys, udp, listener, tls,
    ))
}

#[cfg(not(feature = "tls"))]
fn serve(
    relay: Relay<FilePolicy, OsEntropy>,
    keys: RelayKeys,
    udp: UdpSocket,
    listener: TcpListener,
    _tls: Option<Acceptor>,
) -> Serving {
    Box::pin(crate::relay_server::serve(relay, keys, udp, listener))
}

/// The certificate and the key of `[tls]`, read and checked.
#[cfg(feature = "tls")]
fn load_tls(file: &TlsFile) -> Result<Acceptor, RelayStartError> {
    use crate::tls::{TlsAcceptor, TlsError};
    let read = |path: &std::path::Path| {
        std::fs::read(path)
            .map_err(|error| RelayStartError::Tls(format!("{}: {error}", path.display())))
    };
    let certificate = read(&file.certificate)?;
    private(&file.key)?;
    let key = read(&file.key)?;
    TlsAcceptor::from_pem(&certificate, &key).map_err(|error| {
        let at = match error {
            TlsError::Certificate(_) => &file.certificate,
            TlsError::Key(_) | TlsError::Mismatch => &file.key,
        };
        RelayStartError::Tls(format!("{}: {error}", at.display()))
    })
}

#[cfg(not(feature = "tls"))]
fn load_tls(_file: &TlsFile) -> Result<Acceptor, RelayStartError> {
    Err(RelayStartError::Config(
        "tls: this relay was built without the feature `tls`".into(),
    ))
}

/// Refuses a key file that its group or others can read, as the identity
/// file is refused.
#[cfg(all(unix, feature = "tls"))]
fn private(path: &std::path::Path) -> Result<(), RelayStartError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|error| RelayStartError::Tls(format!("{}: {error}", path.display())))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(RelayStartError::Tls(format!(
            "{}: the key can be read by others than its owner; make it mode 0600",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(all(not(unix), feature = "tls"))]
#[allow(clippy::unnecessary_wraps, reason = "as on Unix")]
fn private(_path: &std::path::Path) -> Result<(), RelayStartError> {
    Ok(())
}

/// An address in hex, as the configuration and the binary print it.
#[must_use]
pub fn hex(address: &Address) -> String {
    hex_bytes(address.as_bytes())
}

/// Bytes in hex, as the binary prints a `pq_key_hash`.
#[must_use]
pub fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
