//! The relay binary's configuration and start.

#![cfg(feature = "relay-bin")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::time::Duration;

use convesso_core::endpoint::RelayError;
use convesso_core::handshake::{DialError, RefusalCode};
use convesso_core::identity::Identity;
use convesso_tokio::relay_config::{hex, hex_bytes, parse, start};
use convesso_tokio::{
    Access, BoundPq, Config, Context, ContextEvent, ContextEvents, ContextOptions, Events, Node,
    NodeEvent, PqKey, RelayLocation,
};
use tokio::time::timeout;

fn scratch(name: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("convesso-relay-{}-{name}.key", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(convesso_tokio::identity::pq_key_path(&path));
    path
}

/// Removes a relay's identity and the files beside it.
fn remove(identity: &std::path::Path) {
    std::fs::remove_file(identity).unwrap();
    std::fs::remove_file(convesso_tokio::identity::pq_key_path(identity)).unwrap();
    let mut tofu = identity.as_os_str().to_owned();
    tofu.push(".tofu");
    let _ = std::fs::remove_file(tofu);
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn node(seed: u8, relay: &RelayLocation) -> (Node, Events, Context, ContextEvents) {
    let (node, events) = convesso_tokio::start(
        Identity::from_ed25519_seed(&[seed; 32]).unwrap(),
        PqKey::from_seed(&[seed; 64]).unwrap(),
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            relay: Some(relay.clone()),
            ..Config::default()
        },
    )
    .await
    .unwrap();
    let (app, app_events) = node
        .context(
            b"app",
            ContextOptions::new(Access::Everyone {
                pq: BoundPq::EphemeralUnauthenticated,
            }),
        )
        .await
        .unwrap();
    (node, events, app, app_events)
}

/// A relay from a file, on one loopback port for UDP and TCP.
async fn relay_from(extra: &str, name: &str) -> (RelayLocation, std::path::PathBuf) {
    let identity = scratch(name);
    loop {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        // A relay serving anyone says so, unless the test gives an allowlist.
        let open = if extra.contains("[allowlist]") {
            ""
        } else {
            "open = true\n"
        };
        let text = format!(
            "udp = \"127.0.0.1:{port}\"\ntcp = \"127.0.0.1:{port}\"\nidentity = \"{}\"\n{open}{extra}",
            toml_path(&identity)
        );
        let config = parse(&text).unwrap();
        if let Ok(started) = start(&config).await {
            // As the operator gives it: the two hashes the binary prints.
            let location: RelayLocation = format!(
                "{}.{}@127.0.0.1:{port}",
                hex(&started.address),
                hex_bytes(&started.pq_key_hash)
            )
            .parse()
            .unwrap();
            tokio::spawn(started.serve());
            return (location, identity);
        }
    }
}

/// Scenario: a first start creates the identity, readable only by its owner,
/// and gives the address; a second start loads the same one.
#[tokio::test]
async fn a_first_start_creates_the_identity() {
    let identity = scratch("first");
    let text = format!(
        "udp = \"127.0.0.1:0\"\ntcp = \"127.0.0.1:0\"\nidentity = \"{}\"\nopen = true\n",
        toml_path(&identity)
    );
    let config = parse(&text).unwrap();
    let first = start(&config).await.unwrap();
    assert!(first.created);
    assert_eq!(hex(&first.address).len(), 64);
    let address = first.address;
    let pq_key_hash = first.pq_key_hash;
    let pq_key = convesso_tokio::identity::pq_key_path(&identity);
    assert!(pq_key.exists());
    drop(first);
    let second = start(&config).await.unwrap();
    assert!(!second.created);
    assert_eq!(second.address, address);
    // The same static ML-KEM key, which the clients pin.
    assert_eq!(second.pq_key_hash, pq_key_hash);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&identity, &pq_key] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
    remove(&identity);
}

/// Scenario: a bad configuration names its fault.
#[test]
fn a_bad_configuration_names_its_fault() {
    let error = parse(
        "udp = \"0.0.0.0:7400\"\ntcp = \"0.0.0.0:7400\"\nidentity = \"r.key\"\n[limits]\nbytes_per_second = \"fast\"\n",
    )
    .unwrap_err();
    assert!(error.contains("bytes_per_second"), "{error}");
    let error =
        parse("udp = \"0.0.0.0:7400\"\ntcp = \"0.0.0.0:7400\"\nidentity = \"r.key\"\nspeed = 3\n")
            .unwrap_err();
    assert!(error.contains("speed"), "{error}");
    let config = parse(
        "udp = \"0.0.0.0:7400\"\ntcp = \"0.0.0.0:7400\"\nidentity = \"r.key\"\n[allowlist]\nkeys = [\"zz\"]\nrefusal_code = 256\n",
    )
    .unwrap();
    assert!(config.policy().unwrap_err().contains("allowlist.keys"));
    let config = parse(
        "udp = \"0.0.0.0:7400\"\ntcp = \"0.0.0.0:7400\"\nidentity = \"r.key\"\n[allowlist]\nkeys = []\nrefusal_code = 7\n",
    )
    .unwrap();
    assert!(
        config
            .policy()
            .unwrap_err()
            .contains("allowlist.refusal_code")
    );
}

const HEAD: &str = "udp = \"0.0.0.0:7400\"\ntcp = \"0.0.0.0:7400\"\nidentity = \"r.key\"\n";

/// Every limit of the relay can be set in `[limits]`; those left out keep the
/// relay's defaults.
#[test]
fn every_limit_is_configurable() {
    let config = parse(&format!(
        "{HEAD}[limits]\nbytes_per_second = 1\nbytes_burst = 2000\npackets_per_second = 3\n\
         packets_burst = 4\nfirst_contacts_per_recipient = 5\nfirst_contacts_burst = 6\n\
         handshakes_per_ip = 7\nhandshakes_burst = 8\nlinks_per_ip = 9\n\
         new_links_per_second = 200\nnew_links_burst = 1000\nqueue_per_recipient = 4096\n\
         link_silence_seconds = 300\nnot_connected_every_ms = 250\nseekers_per_recipient = 7\n\
         asked_per_sender = 8\nasked_total = 9000\nlinks_per_v6_prefix = 10\n\
         unbound_per_prefix = 11\nmax_unbound_links = 12\nmax_links = 13\n\
         bind_within_seconds = 30\nnew_links_per_prefix = 14\ntofu_probation = 15\n\
         tofu_stable = 16\ntofu_new_per_prefix_hour = 17\nclient_keys = 18\n"
    ))
    .unwrap();
    assert_eq!(config.client_keys(), Ok(18));
    let config = config.relay_config().unwrap();
    let expected = convesso_relay::Config {
        limits: convesso_relay::Limits {
            bytes_per_second: 1,
            bytes_burst: 2000,
            packets_per_second: 3,
            packets_burst: 4,
        },
        first_contacts_per_recipient: 5,
        first_contacts_burst: 6,
        handshakes_per_ip: 7,
        handshakes_burst: 8,
        links_per_ip: 9,
        links_per_v6_prefix: 10,
        unbound_per_prefix: 11,
        max_unbound_links: 12,
        max_links: 13,
        bind_within: Duration::from_secs(30),
        new_links_per_prefix: 14,
        new_links_per_second: 200,
        new_links_burst: 1000,
        queue_per_recipient: 4096,
        link_silence: Duration::from_secs(300),
        not_connected_every: Duration::from_millis(250),
        seekers_per_recipient: 7,
        asked_per_sender: 8,
        asked_total: 9000,
        tofu_probation: 15,
        tofu_stable: 16,
        tofu_new_per_prefix_hour: 17,
    };
    assert_eq!(config, expected);

    let defaults = parse(HEAD).unwrap().relay_config().unwrap();
    assert_eq!(defaults, convesso_relay::Config::default());
    let one = parse(&format!("{HEAD}[limits]\nnew_links_per_second = 200\n"))
        .unwrap()
        .relay_config()
        .unwrap();
    assert_eq!(
        one,
        convesso_relay::Config {
            new_links_per_second: 200,
            ..convesso_relay::Config::default()
        }
    );
}

/// A limit that would stop the relay from working is refused, naming it.
#[test]
fn a_limit_that_would_stop_the_relay_is_refused() {
    for (line, field) in [
        ("new_links_per_second = 0", "new_links_per_second"),
        ("new_links_burst = 0", "new_links_burst"),
        ("handshakes_per_ip = 0", "handshakes_per_ip"),
        ("links_per_ip = 0", "links_per_ip"),
        ("bytes_burst = 1000", "bytes_burst"),
        ("queue_per_recipient = 100", "queue_per_recipient"),
        ("link_silence_seconds = 60", "link_silence_seconds"),
        ("asked_per_sender = 0", "asked_per_sender"),
        ("asked_total = 0", "asked_total"),
        ("links_per_v6_prefix = 0", "links_per_v6_prefix"),
        ("unbound_per_prefix = 0", "unbound_per_prefix"),
        ("max_unbound_links = 0", "max_unbound_links"),
        ("max_links = 0", "max_links"),
        ("bind_within_seconds = 15", "bind_within_seconds"),
        ("new_links_per_prefix = 0", "new_links_per_prefix"),
        ("tofu_probation = 0", "tofu_probation"),
        ("tofu_stable = 0", "tofu_stable"),
        ("tofu_new_per_prefix_hour = 0", "tofu_new_per_prefix_hour"),
    ] {
        let error = parse(&format!("{HEAD}[limits]\n{line}\n"))
            .unwrap()
            .relay_config()
            .unwrap_err();
        assert!(
            error.contains(&format!("limits.{field}")),
            "{line}: {error}"
        );
    }
}

/// The binary's relay forwards between two nodes on the loopback.
#[tokio::test]
async fn the_binary_forwards_between_two_nodes() {
    let (relay, identity) = relay_from("", "forward").await;
    let (_a, _a_node, a_app, _a_events) = node(31, &relay).await;
    let (b, _b_node, _b_app, mut b_events) = node(32, &relay).await;
    b.set_reachable(true).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    a_app
        .send(b.address(), b"through the binary".to_vec())
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(ContextEvent::Datagram { data, relayed, .. }) = b_events.next().await {
                return (data, relayed);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, (b"through the binary".to_vec(), true));
    remove(&identity);
}

/// Scenario: an allowlist refuses everyone else, with the configured code,
/// and serves the listed keys.
#[tokio::test]
async fn an_allowlist_refuses_everyone_else() {
    let listed = Identity::from_ed25519_seed(&[41; 32]).unwrap();
    let extra = format!(
        "[allowlist]\nkeys = [\"{}\"]\nrefusal_code = 257\n",
        hex(listed.address())
    );
    let (relay, identity) = relay_from(&extra, "allowlist").await;
    let (_outsider, mut outsider_events, outsider_app, _outsider_app_events) =
        node(42, &relay).await;
    let (member, _member_events, _member_app, _member_app_events) = node(41, &relay).await;
    outsider_app
        .send(member.address(), b"let me in".to_vec())
        .await
        .unwrap();
    let refused = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(NodeEvent::RelayUnavailable { error }) = outsider_events.next().await {
                return error;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        refused,
        RelayError::Dial(DialError::Refused(RefusalCode::application(257).unwrap()))
    );
    member.set_reachable(true).await.unwrap();
    // Waited for, not slept on: the relay session upgrades first, which a
    // loaded machine takes longer than a fixed sleep to finish.
    let served = timeout(Duration::from_secs(5), async {
        while member.stats().await.unwrap().keepalives_received < 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(served.is_ok(), "the member is served");
    remove(&identity);
}

/// Without the feature `tls`, a `[tls]` table is refused at start, naming the
/// feature.
#[cfg(not(feature = "tls"))]
#[tokio::test]
async fn tls_without_the_feature_is_refused() {
    let identity = scratch("no-tls");
    let text = format!(
        "udp = \"127.0.0.1:0\"\ntcp = \"127.0.0.1:0\"\nidentity = \"{}\"\nopen = true\n\n[tls]\ncertificate = \"relay.crt\"\nkey = \"relay.pem\"\n",
        toml_path(&identity)
    );
    let error = start(&parse(&text).unwrap()).await.err().expect("refused");
    assert!(error.to_string().contains("feature `tls`"), "{error}");
    assert!(!identity.exists(), "nothing created");
}

/// Scenario: a relay open by omission does not start. With neither an
/// allowlist nor `open = true`, or with `open = false`, it binds nothing,
/// creates no identity, and its error names both options.
#[tokio::test]
async fn a_relay_open_by_omission_does_not_start() {
    let identity = scratch("omitted");
    let head = format!(
        "udp = \"127.0.0.1:0\"\ntcp = \"127.0.0.1:0\"\nidentity = \"{}\"\n",
        toml_path(&identity)
    );
    for text in [head.clone(), format!("{head}open = false\n")] {
        let error = start(&parse(&text).unwrap())
            .await
            .err()
            .expect("refused")
            .to_string();
        assert!(
            error.contains("[allowlist]") && error.contains("open = true"),
            "{error}"
        );
        assert!(!identity.exists(), "nothing created");
    }
}

/// Scenario: an open relay with an allowlist does not start.
#[tokio::test]
async fn an_open_relay_with_an_allowlist_does_not_start() {
    let identity = scratch("both");
    let text = format!(
        "udp = \"127.0.0.1:0\"\ntcp = \"127.0.0.1:0\"\nidentity = \"{}\"\nopen = true\n\
         [allowlist]\nkeys = []\nrefusal_code = 256\n",
        toml_path(&identity)
    );
    let error = start(&parse(&text).unwrap()).await.err().expect("refused");
    assert!(error.to_string().contains("exclude each other"), "{error}");
    assert!(!identity.exists(), "nothing created");
}

/// The container's configuration, as shipped, is one the relay starts from:
/// it declares itself open, and every limit it sets is accepted.
#[test]
fn the_container_configuration_is_valid() {
    let config = parse(include_str!("../../../docker/relay/relay.toml")).unwrap();
    assert!(config.open, "the container's relay declares itself open");
    config.policy().unwrap();
    config.relay_config().unwrap();
}
