//! `provision`: writes the provisioning record of a key file, for an
//! embedded device, which is given its identity and its static ML-KEM key and
//! never makes either (`DESIGN.md §5`).
//!
//! ```text
//! cargo run -p convesso-tokio --example provision -- --key device.key --out device.record
//! ```
//!
//! The key file is the tokio driver's (an Ed25519 seed), with its ML-KEM seed
//! beside it (`<key>.mlkem`); both are created if they do not exist. The
//! record is the X25519 scalar, the address, the ML-KEM seed and its
//! encapsulation key (1,312 bytes): the scalar and the key are derived here,
//! on the host, so the device needs neither SHA-512 nor Ed25519 code. The
//! record holds the private keys: whoever reads it has the device's
//! identity. Store it where only the device can read it.

use std::path::{Path, PathBuf};

use convesso_embassy::record;
use convesso_tokio::identity::{load_or_create, pq_key_path};
use zeroize::Zeroizing;

/// What the command line gives.
#[derive(Debug, Clone)]
pub struct Args {
    /// The key file.
    pub key: PathBuf,
    /// Where to write the record.
    pub out: PathBuf,
}

/// Parses the command line, without the program's name.
///
/// # Errors
///
/// A message naming what is wrong.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mut key, mut out) = (None, None);
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--key" => key = Some(PathBuf::from(value)),
            "--out" => out = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(Args {
        key: key.ok_or("--key is needed")?,
        out: out.ok_or("--out is needed")?,
    })
}

/// Writes the record of `args.key` to `args.out`; returns the address and
/// the `pq_key_hash`, in hex.
///
/// # Errors
///
/// A message when the key files cannot be read or the record written.
pub fn run(args: &Args) -> Result<(String, String), String> {
    let (identity, pq, _) = load_or_create(&args.key).map_err(|e| e.to_string())?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        Zeroizing::new(std::fs::read(&args.key).map_err(|e| e.to_string())?)
            .as_slice()
            .try_into()
            .map_err(|_| "the key file is not a 32-byte seed".to_string())?,
    );
    let pq_seed: Zeroizing<[u8; 64]> = Zeroizing::new(
        Zeroizing::new(std::fs::read(pq_key_path(&args.key)).map_err(|e| e.to_string())?)
            .as_slice()
            .try_into()
            .map_err(|_| "the ML-KEM file is not a 64-byte seed".to_string())?,
    );
    let scalar = Zeroizing::new(ed25519_dalek::SigningKey::from_bytes(&seed).to_scalar_bytes());
    let bytes = Zeroizing::new(
        record::write(&scalar, identity.address(), &pq_seed).map_err(|e| e.to_string())?,
    );
    // The record is checked as the device will read it before it is written.
    let check = record::identity(&bytes).map_err(|e| e.to_string())?;
    if check.address() != identity.address() {
        return Err("the record does not give the key file's address".into());
    }
    if record::pq_key(&bytes).pq_key_hash() != pq.pq_key_hash() {
        return Err("the record does not give the ML-KEM file's key".into());
    }
    write_private(&args.out, &bytes[..]).map_err(|e| e.to_string())?;
    Ok((hex(identity.address().as_bytes()), hex(&pq.pq_key_hash())))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

#[allow(dead_code, reason = "the tests include this file and call `run`")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = parse_args(&args).and_then(|args| {
        let keys = run(&args)?;
        Ok((keys, args.out))
    });
    match result {
        Ok(((address, pq_key_hash), out)) => {
            println!("address {address}");
            println!("pq_key_hash {pq_key_hash}");
            println!(
                "wrote {}: it holds the private key; store it where only the device can read it",
                out.display()
            );
        }
        Err(error) => {
            eprintln!("provision: {error}");
            std::process::exit(1);
        }
    }
}
