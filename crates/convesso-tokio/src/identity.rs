//! An identity kept in a file: a 32-byte Ed25519 seed, created from the
//! operating system's generator on first use, readable only by its owner;
//! and beside it, in `<file>.mlkem`, the 64-byte seed of the node's static
//! ML-KEM key ([`PqKey`]), created the same way and kept the same way.
//!
//! A file that cannot be read, or holds the wrong number of bytes, stops the
//! start: it is never made again in silence, which would change the node's
//! identity or its key's `pq_key_hash`, so that peers that pinned it, and the
//! relay that keeps it, refuse the node. A file is created only when it is
//! missing; the key's seed file is written whole or not at all (a temporary
//! file, then a rename), private from the moment it exists.
//!
//! On Unix the file is created with mode 0600, and a file that its group or
//! others can read is refused. On Windows it is created with an access list of
//! its own, protected from inheritance, that grants the owner and the system
//! alone; a file whose access list lets Everyone, Authenticated Users, Users,
//! Guests or Anonymous read it is refused. The administrators, whom a file in
//! a user's profile inherits, are not others.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use convesso_core::identity::Identity;
use zeroize::Zeroizing;

use crate::kem::{PQ_SEED_LEN, PqKey};

/// Why an identity file could not be used.
#[derive(Debug)]
pub enum IdentityFileError {
    /// Reading or writing it failed.
    Io(io::Error),
    /// It is not 32 bytes.
    WrongLength(usize),
    /// Its group or others can read it (Unix).
    ReadableByOthers,
    /// The generator failed.
    Entropy(String),
    /// The seed gives no usable identity.
    Invalid,
    /// Reading or writing the static ML-KEM key's file (`<file>.mlkem`)
    /// failed.
    PqIo(io::Error),
    /// The static ML-KEM key's file is not 64 bytes.
    PqWrongLength(usize),
    /// Its group or others can read the static ML-KEM key's file.
    PqReadableByOthers,
    /// The static ML-KEM key's seed gives no key.
    PqInvalid,
}

impl std::fmt::Display for IdentityFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "the identity file: {error}"),
            Self::WrongLength(len) => {
                write!(f, "the identity file holds {len} bytes, not a 32-byte seed")
            }
            Self::ReadableByOthers => f.write_str(
                "the identity file can be read by others than its owner; make it readable by its \
                 owner alone (mode 0600 on Unix)",
            ),
            Self::Entropy(error) => write!(f, "the operating system's generator failed: {error}"),
            Self::Invalid => f.write_str("the identity file's seed gives no usable identity"),
            Self::PqIo(error) => write!(f, "the ML-KEM key file: {error}"),
            Self::PqWrongLength(len) => write!(
                f,
                "the ML-KEM key file holds {len} bytes, not a {PQ_SEED_LEN}-byte seed"
            ),
            Self::PqReadableByOthers => f.write_str(
                "the ML-KEM key file can be read by others than its owner; make it readable by \
                 its owner alone (mode 0600 on Unix)",
            ),
            Self::PqInvalid => f.write_str("the ML-KEM key file's seed gives no key"),
        }
    }
}

impl std::error::Error for IdentityFileError {}

impl From<io::Error> for IdentityFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Loads the identity in `path` and the static ML-KEM key in
/// [`pq_key_path`]`(path)`, creating each one that is missing. Returns them,
/// and whether the identity was created.
///
/// An identity whose key file is missing, as one made before the upgrade,
/// gets a key. The application that keeps its keys elsewhere gives the seed
/// to [`PqKey::from_seed`] and needs neither file.
///
/// # Errors
///
/// An [`IdentityFileError`] when a file cannot be read, written, or trusted,
/// or holds the wrong number of bytes: nothing is created in its place.
pub fn load_or_create(path: &Path) -> Result<(Identity, PqKey, bool), IdentityFileError> {
    let (identity, created) = load_or_create_identity(path)?;
    let pq = load_or_create_pq(&pq_key_path(path))?;
    Ok((identity, pq, created))
}

/// Where [`load_or_create`] keeps the static ML-KEM key of the identity in
/// `path`: beside it, with `.mlkem` added to its name.
#[must_use]
pub fn pq_key_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(".mlkem");
    PathBuf::from(name)
}

fn load_or_create_identity(path: &Path) -> Result<(Identity, bool), IdentityFileError> {
    match fs::read(path) {
        Ok(read) => {
            // The seed is erased once the identity is made, whatever happens.
            let read = Zeroizing::new(read);
            check_permissions(path)?;
            let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                read.as_slice()
                    .try_into()
                    .map_err(|_| IdentityFileError::WrongLength(read.len()))?,
            );
            let identity =
                Identity::from_ed25519_seed(&seed).map_err(|_| IdentityFileError::Invalid)?;
            Ok((identity, false))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice())
                .map_err(|e| IdentityFileError::Entropy(e.to_string()))?;
            write_private(path, seed.as_slice())?;
            let identity =
                Identity::from_ed25519_seed(&seed).map_err(|_| IdentityFileError::Invalid)?;
            Ok((identity, true))
        }
        Err(error) => Err(error.into()),
    }
}

/// The static ML-KEM key in `path`, created there when missing.
fn load_or_create_pq(path: &Path) -> Result<PqKey, IdentityFileError> {
    match fs::read(path) {
        Ok(read) => {
            let read = Zeroizing::new(read);
            check_permissions(path).map_err(|error| match error {
                IdentityFileError::ReadableByOthers => IdentityFileError::PqReadableByOthers,
                IdentityFileError::Io(error) => IdentityFileError::PqIo(error),
                other => other,
            })?;
            let seed: Zeroizing<[u8; PQ_SEED_LEN]> = Zeroizing::new(
                read.as_slice()
                    .try_into()
                    .map_err(|_| IdentityFileError::PqWrongLength(read.len()))?,
            );
            PqKey::from_seed(&seed).map_err(|_| IdentityFileError::PqInvalid)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut seed = Zeroizing::new([0u8; PQ_SEED_LEN]);
            getrandom::fill(seed.as_mut_slice())
                .map_err(|e| IdentityFileError::Entropy(e.to_string()))?;
            write_private_atomic(path, seed.as_slice()).map_err(IdentityFileError::PqIo)?;
            PqKey::from_seed(&seed).map_err(|_| IdentityFileError::PqInvalid)
        }
        Err(error) => Err(IdentityFileError::PqIo(error)),
    }
}

/// Writes `bytes` to `path` whole or not at all: into a temporary file beside
/// it, private from its creation, then renamed into place. A temporary file
/// left by an interrupted write is replaced.
fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = OsString::from(path.as_os_str());
    name.push(".tmp");
    let temporary = PathBuf::from(name);
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    write_private(&temporary, bytes)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, seed: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(seed)?;
    file.sync_all()
}

#[cfg(windows)]
fn write_private(path: &Path, seed: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    // The access list is the owner's alone before a byte of the seed is in
    // the file.
    if let Err(error) = acl::owner_only(path) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    file.write_all(seed)?;
    file.sync_all()
}

#[cfg(not(any(unix, windows)))]
fn write_private(path: &Path, seed: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(seed)?;
    file.sync_all()
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), IdentityFileError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(IdentityFileError::ReadableByOthers);
    }
    Ok(())
}

#[cfg(windows)]
fn check_permissions(path: &Path) -> Result<(), IdentityFileError> {
    if acl::readable_by_others(path)? {
        return Err(IdentityFileError::ReadableByOthers);
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same signature as on Unix, where it can fail"
)]
fn check_permissions(_path: &Path) -> Result<(), IdentityFileError> {
    Ok(())
}

/// The access list of an identity file on Windows.
#[cfg(windows)]
mod acl {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SetFileSecurityW,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;

    /// Full access for the owner and for the system, nothing inherited.
    const OWNER_ONLY: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)";

    /// The trustees a secret must not be readable by: Everyone, Authenticated
    /// Users, Users, Guests, Anonymous.
    const OTHERS: [&str; 5] = [
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-545",
        "S-1-5-32-546",
        "S-1-5-7",
    ];

    /// An ACE of the allowed kind (`ACCESS_ALLOWED_ACE_TYPE`).
    const ALLOWED: u8 = 0;

    /// An ACE that only passes on to children, and grants nothing here.
    const INHERIT_ONLY: u8 = 0x08;

    fn wide(text: &OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Gives `path` the access list of the owner and the system alone.
    pub(super) fn owner_only(path: &Path) -> io::Result<()> {
        let sddl = wide(OsStr::new(OWNER_ONLY));
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is a NUL-terminated wide string that lives across
        // the call, and the descriptor it allocates is freed below.
        let made = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                null_mut(),
            )
        };
        if made == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = wide(path.as_os_str());
        // SAFETY: `name` is a NUL-terminated wide string, and `descriptor`
        // the valid descriptor made above.
        let set = unsafe {
            SetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        };
        let error = io::Error::last_os_error();
        // SAFETY: the descriptor was allocated by the conversion above.
        unsafe { LocalFree(descriptor) };
        if set == 0 {
            return Err(error);
        }
        Ok(())
    }

    /// The trustees, as SID strings, that the access list of `path` lets
    /// read it; `None` when it has no access list at all, which lets
    /// everyone.
    pub(super) fn readers(path: &Path) -> io::Result<Option<Vec<String>>> {
        let name = wide(path.as_os_str());
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `name` is a NUL-terminated wide string; the out pointers
        // are valid, and the descriptor holding the list is freed below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &raw mut dacl,
                null_mut(),
                &raw mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            ));
        }
        let readers = if dacl.is_null() {
            None
        } else {
            // SAFETY: `dacl` points into the descriptor, alive until freed.
            let count = unsafe { (*dacl).AceCount };
            let mut readers = Vec::new();
            for i in 0..count {
                let mut ace: *mut core::ffi::c_void = null_mut();
                // SAFETY: `i` is below the list's count of entries.
                if unsafe { GetAce(dacl, u32::from(i), &raw mut ace) } == 0 {
                    continue;
                }
                // SAFETY: every ACE starts with its header.
                let header = unsafe { *ace.cast::<ACE_HEADER>() };
                if header.AceType != ALLOWED || header.AceFlags & INHERIT_ONLY != 0 {
                    continue;
                }
                let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: an allowed ACE is an ACCESS_ALLOWED_ACE.
                let mask = unsafe { (*allowed).Mask };
                if mask & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) == 0 {
                    continue;
                }
                // SAFETY: its SID starts where `SidStart` lies.
                let sid: PSID = unsafe { (&raw mut (*allowed).SidStart).cast() };
                let mut text: *mut u16 = null_mut();
                // SAFETY: `sid` is the ACE's SID; the string it allocates is
                // freed below.
                if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
                    continue;
                }
                // SAFETY: `text` is a NUL-terminated wide string.
                let len = (0..).take_while(|&k| unsafe { *text.add(k) } != 0).count();
                // SAFETY: `len` wide characters precede the NUL.
                let units = unsafe { std::slice::from_raw_parts(text, len) };
                readers.push(String::from_utf16_lossy(units));
                // SAFETY: allocated by the conversion above.
                unsafe { LocalFree(text.cast()) };
            }
            Some(readers)
        };
        // SAFETY: allocated by GetNamedSecurityInfoW above.
        unsafe { LocalFree(descriptor) };
        Ok(readers)
    }

    /// Whether others than the owner, the system and the administrators can
    /// read `path`.
    pub(super) fn readable_by_others(path: &Path) -> io::Result<bool> {
        Ok(match readers(path)? {
            None => true,
            Some(readers) => readers.iter().any(|sid| OTHERS.contains(&sid.as_str())),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("convesso-identity-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&dir);
        let _ = fs::remove_file(pq_key_path(&dir));
        dir
    }

    fn remove(path: &Path) {
        fs::remove_file(path).unwrap();
        let _ = fs::remove_file(pq_key_path(path));
    }

    #[test]
    fn a_first_use_creates_and_a_second_loads_the_same() {
        let path = scratch("create");
        let (first, first_pq, created) = load_or_create(&path).unwrap();
        assert!(created);
        let (second, second_pq, created) = load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(first.address(), second.address());
        assert_eq!(first_pq.pq_key_hash(), second_pq.pq_key_hash());
        assert_eq!(fs::read(pq_key_path(&path)).unwrap().len(), PQ_SEED_LEN);
        #[cfg(unix)]
        for file in [path.clone(), pq_key_path(&path)] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let mut temporary = pq_key_path(&path).into_os_string();
        temporary.push(".tmp");
        assert!(!Path::new(&temporary).exists());
        remove(&path);
    }

    /// Scenario: an identity without its key file, as one made before the
    /// upgrade, gets one; the identity is the same.
    #[test]
    fn an_identity_without_its_key_file_gets_one() {
        let path = scratch("upgrade");
        let (first, first_pq, _) = load_or_create(&path).unwrap();
        fs::remove_file(pq_key_path(&path)).unwrap();
        let (second, second_pq, created) = load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(first.address(), second.address());
        assert_ne!(first_pq.pq_key_hash(), second_pq.pq_key_hash());
        assert!(pq_key_path(&path).exists());
        remove(&path);
    }

    /// Scenario: a key file of the wrong length stops the start, and is left
    /// as it was: never made again in silence.
    #[test]
    fn a_key_file_of_the_wrong_length_is_refused_and_kept() {
        let path = scratch("pq-length");
        load_or_create(&path).unwrap();
        let key = pq_key_path(&path);
        fs::write(&key, [5u8; 63]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::PqWrongLength(63))
        ));
        assert_eq!(fs::read(&key).unwrap(), vec![5u8; 63]);
        remove(&path);
    }

    /// Scenario: a key file that cannot be read stops the start: here a
    /// directory in its place.
    #[test]
    fn a_key_file_that_cannot_be_read_is_refused() {
        let path = scratch("pq-unreadable");
        load_or_create(&path).unwrap();
        let key = pq_key_path(&path);
        fs::remove_file(&key).unwrap();
        fs::create_dir(&key).unwrap();
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::PqIo(_))
        ));
        fs::remove_dir(&key).unwrap();
        remove(&path);
    }

    #[test]
    fn a_file_of_the_wrong_length_is_refused() {
        let path = scratch("length");
        fs::write(&path, [1u8; 31]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::WrongLength(31))
        ));
        remove(&path);
    }

    /// Scenario: a Windows identity file is the owner's alone. Created in the
    /// temporary directory, whose access list lets others in, it grants
    /// access to its owner and to the system only.
    #[cfg(windows)]
    #[test]
    fn a_windows_identity_file_is_the_owners_alone() {
        let path = scratch("acl");
        load_or_create(&path).unwrap();
        for file in [path.clone(), pq_key_path(&path)] {
            let mut readers = acl::readers(&file).unwrap().unwrap();
            readers.sort();
            assert_eq!(readers, vec!["S-1-3-4".to_owned(), "S-1-5-18".to_owned()]);
        }
        remove(&path);
    }

    /// Scenario: a Windows identity file others can read is refused, here
    /// one that grants the group Users read access.
    #[cfg(windows)]
    #[test]
    fn a_windows_identity_file_users_can_read_is_refused() {
        let path = scratch("users");
        load_or_create(&path).unwrap();
        let granted = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-5-32-545:R"])
            .output()
            .unwrap();
        assert!(granted.status.success(), "{granted:?}");
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::ReadableByOthers)
        ));
        remove(&path);
    }

    /// Scenario: a key file others can read is refused.
    #[cfg(windows)]
    #[test]
    fn a_windows_key_file_users_can_read_is_refused() {
        let path = scratch("pq-users");
        load_or_create(&path).unwrap();
        let granted = std::process::Command::new("icacls")
            .arg(pq_key_path(&path))
            .args(["/grant", "*S-1-5-32-545:R"])
            .output()
            .unwrap();
        assert!(granted.status.success(), "{granted:?}");
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::PqReadableByOthers)
        ));
        remove(&path);
    }

    /// Scenario: an identity file in the user's profile still loads: one
    /// written before this change, with the access list it inherits there
    /// (the owner, the system, the administrators).
    #[cfg(windows)]
    #[test]
    fn an_identity_file_in_the_profile_still_loads() {
        let path = scratch("inherited");
        fs::write(&path, [9u8; 32]).unwrap();
        let readers = acl::readers(&path).unwrap().unwrap();
        assert!(!readers.is_empty(), "inherited from the profile");
        load_or_create(&path).unwrap();
        remove(&path);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch("open");
        load_or_create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::ReadableByOthers)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(pq_key_path(&path), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_or_create(&path),
            Err(IdentityFileError::PqReadableByOthers)
        ));
        remove(&path);
    }
}
