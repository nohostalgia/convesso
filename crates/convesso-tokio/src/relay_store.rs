//! The relay's stable TOFU entries on disk (`PROTOCOL.md §6`): what
//! [`Action::Remember`](convesso_relay::Action::Remember) and
//! [`Action::Forget`](convesso_relay::Action::Forget) ask to keep, written
//! so that a restart keeps each client's key, and given back at start with
//! [`Relay::restore_key`](convesso_relay::Relay::restore_key).
//!
//! The file is a log, one line per write, appended on a thread of its own so
//! that the relay never waits for the disk:
//!
//! ```text
//! R <client, 64 hex> <pq_key_hash, 64 hex> <Unix seconds written>
//! F <client, 64 hex>
//! ```
//!
//! It is read whole at start, then written again with only its live entries
//! (a temporary file, then a rename), and again whenever the log grows to
//! twice them. A last line cut short, by a stop in the middle of a write, is
//! ignored; any other line that does not read stops the start, since an
//! entry dropped in silence would hand that client's key to whoever comes
//! first.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use convesso_core::identity::PeerId;

/// A stable entry: the client, its key's hash, and when it was written
/// (Unix seconds).
pub(crate) type Entry = (PeerId, [u8; 32], u64);

/// The entries in `path`, its log replayed; none when it does not exist.
///
/// # Errors
///
/// Reading it failing, or a line other than the last that does not read.
pub(crate) fn load(path: &Path) -> io::Result<Vec<Entry>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut entries: HashMap<PeerId, ([u8; 32], u64)> = HashMap::new();
    let complete = text.ends_with('\n');
    let lines: Vec<&str> = text.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let last = number + 1 == lines.len();
        match parse(line) {
            Some(Line::Remember(peer, hash, written)) => {
                entries.insert(peer, (hash, written));
            }
            Some(Line::Forget(peer)) => {
                entries.remove(&peer);
            }
            None if last && !complete => {}
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: line {} does not read", path.display(), number + 1),
                ));
            }
        }
    }
    Ok(entries
        .into_iter()
        .map(|(peer, (hash, written))| (peer, hash, written))
        .collect())
}

enum Line {
    Remember(PeerId, [u8; 32], u64),
    Forget(PeerId),
}

fn parse(line: &str) -> Option<Line> {
    let mut fields = line.split(' ');
    let kind = fields.next()?;
    let peer = PeerId::from_static(hex32(fields.next()?)?).ok()?;
    let line = match kind {
        "R" => {
            let hash = hex32(fields.next()?)?;
            let written = fields.next()?.parse().ok()?;
            Line::Remember(peer, hash, written)
        }
        "F" => Line::Forget(peer),
        _ => return None,
    };
    fields.next().is_none().then_some(line)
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A change for the store's thread.
enum Change {
    Remember(PeerId, [u8; 32], u64),
    Forget(PeerId),
}

/// The store: writes go to its thread, in order.
pub(crate) struct Store {
    writes: mpsc::Sender<Change>,
}

impl Store {
    /// Writes `entries` into `path` as its only content, and starts the
    /// thread that appends to it; `failed` is told of each write that
    /// failed.
    ///
    /// # Errors
    ///
    /// Writing the file failing.
    pub(crate) fn open(
        path: PathBuf,
        entries: &[Entry],
        failed: impl Fn(io::Error) + Send + 'static,
    ) -> io::Result<Self> {
        let live: HashMap<PeerId, ([u8; 32], u64)> = entries
            .iter()
            .map(|(peer, hash, written)| (*peer, (*hash, *written)))
            .collect();
        let file = compact(&path, &live)?;
        let (writes, queue) = mpsc::channel();
        std::thread::Builder::new()
            .name("convesso-relay-tofu".into())
            .spawn(move || write_all(&path, file, live, &queue, &failed))?;
        Ok(Self { writes })
    }

    /// Keeps `peer`'s key `hash`, written at `unix` seconds.
    pub(crate) fn remember(&self, peer: PeerId, hash: [u8; 32], unix: u64) {
        let _ = self.writes.send(Change::Remember(peer, hash, unix));
    }

    /// Forgets `peer`.
    pub(crate) fn forget(&self, peer: PeerId) {
        let _ = self.writes.send(Change::Forget(peer));
    }
}

/// The store's thread: appends each write, and compacts the log when it has
/// grown to twice its live entries. Ends when the store is dropped.
fn write_all(
    path: &Path,
    mut file: File,
    mut live: HashMap<PeerId, ([u8; 32], u64)>,
    queue: &mpsc::Receiver<Change>,
    failed: &impl Fn(io::Error),
) {
    let mut appended = 0usize;
    while let Ok(write) = queue.recv() {
        let line = match write {
            Change::Remember(peer, hash, unix) => {
                live.insert(peer, (hash, unix));
                format!("R {} {} {unix}\n", hex(peer.as_bytes()), hex(&hash))
            }
            Change::Forget(peer) => {
                live.remove(&peer);
                format!("F {}\n", hex(peer.as_bytes()))
            }
        };
        if let Err(error) = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_data())
        {
            failed(error);
        }
        appended += 1;
        if appended > live.len().max(1024) {
            match compact(path, &live) {
                Ok(compacted) => {
                    file = compacted;
                    appended = 0;
                }
                Err(error) => failed(error),
            }
        }
    }
}

/// Writes the live entries alone into `path`, whole or not at all, and
/// returns it open for appending.
fn compact(path: &Path, live: &HashMap<PeerId, ([u8; 32], u64)>) -> io::Result<File> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    {
        let mut out = io::BufWriter::new(File::create(&temporary)?);
        for (peer, (hash, written)) in live {
            writeln!(out, "R {} {} {written}", hex(peer.as_bytes()), hex(hash))?;
        }
        out.into_inner()
            .map_err(io::IntoInnerError::into_error)?
            .sync_all()?;
    }
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    OpenOptions::new().append(true).open(path)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn peer(seed: u8) -> PeerId {
        convesso_core::identity::Identity::from_ed25519_seed(&[seed; 32])
            .unwrap()
            .peer_id()
    }

    fn scratch(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("convesso-tofu-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    fn sorted(mut entries: Vec<Entry>) -> Vec<Entry> {
        entries.sort_by_key(|(peer, ..)| *peer.as_bytes());
        entries
    }

    /// Scenario: what is remembered and forgotten is what a later start
    /// reads back, and the file then holds the live entries alone.
    #[test]
    fn writes_are_read_back_after_a_restart() {
        let path = scratch("restart");
        let store = Store::open(path.clone(), &[], |_| {}).unwrap();
        store.remember(peer(1), [1; 32], 100);
        store.remember(peer(2), [2; 32], 200);
        store.remember(peer(1), [1; 32], 300);
        store.forget(peer(2));
        store.remember(peer(3), [3; 32], 400);
        drop(store);
        // The thread ends once its queue is empty and the store dropped.
        let mut entries = Vec::new();
        for _ in 0..100 {
            entries = sorted(load(&path).unwrap());
            if entries.len() == 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            entries,
            sorted(vec![(peer(1), [1; 32], 300), (peer(3), [3; 32], 400)])
        );
        let store = Store::open(path.clone(), &entries, |_| {}).unwrap();
        drop(store);
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
        fs::remove_file(&path).unwrap();
    }

    /// Scenario: a last line cut short is ignored; a line that does not read
    /// anywhere else stops the start.
    #[test]
    fn a_cut_last_line_is_ignored_and_a_bad_line_refused() {
        let path = scratch("bad");
        let good = format!("R {} {} 5\n", hex(peer(1).as_bytes()), hex(&[7; 32]));
        fs::write(&path, format!("{good}R {}", hex(peer(2).as_bytes()))).unwrap();
        assert_eq!(load(&path).unwrap(), vec![(peer(1), [7; 32], 5)]);
        fs::write(&path, format!("R nonsense\n{good}")).unwrap();
        assert_eq!(load(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        fs::remove_file(&path).unwrap();
    }
}
