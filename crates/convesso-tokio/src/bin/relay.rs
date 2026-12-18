//! `convesso-relay`: a convesso relay, from a configuration file.
//!
//! ```text
//! convesso-relay [relay.toml]
//! ```
//!
//! On first start it creates its identity and its static ML-KEM key. At each
//! start it prints its address and its key's `pq_key_hash`, which clients
//! pin together; and, as they happen, the notices for the operator's log.

use std::process::ExitCode;

use convesso_tokio::relay_config::{hex, hex_bytes, parse, start_with_notices};
use convesso_tokio::relay_server::Notice;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "relay.toml".into());
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("convesso-relay: reading {path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = match parse(&text) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("convesso-relay: {path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let (notices, mut notes) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(notice) = notes.recv().await {
            match notice {
                Notice::Conflict { peer, kept } => eprintln!(
                    "convesso-relay: client {} presented another static key than the one kept \
                     ({}); its session was closed",
                    hex_bytes(peer.as_bytes()),
                    hex_bytes(&kept)
                ),
                Notice::TofuWrite(error) => {
                    eprintln!("convesso-relay: writing a client's stable key: {error}");
                }
            }
        }
    });
    let started = match start_with_notices(&config, Some(notices)).await {
        Ok(started) => started,
        Err(error) => {
            eprintln!("convesso-relay: {error}");
            return ExitCode::FAILURE;
        }
    };
    if started.created {
        println!("created a new identity in {}", config.identity.display());
    }
    println!("convesso relay {}", hex(&started.address));
    println!("pq_key_hash {}", hex_bytes(&started.pq_key_hash));
    let tls = if started.tls { ", TLS too" } else { "" };
    println!(
        "listening on udp {} and tcp {}{tls}",
        started.udp, started.tcp
    );
    match started.serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("convesso-relay: {error}");
            ExitCode::FAILURE
        }
    }
}
