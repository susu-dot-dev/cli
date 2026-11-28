//! Ephemeral private key storage with TTL reaping and atomic file permissions.
//!
//! Keys are stored as individual PKCS#8 PEM files (`0600`) inside a user-private
//! directory (`0700`), defaulting to `$XDG_RUNTIME_DIR/susu/keys` on Linux (RAM-backed
//! `tmpfs`) and falling back to `$XDG_STATE_HOME/susu/keys` or
//! `$HOME/.local/state/susu/keys`.
//!
//! Ephemeral keys expire after [`DEFAULT_KEY_TTL`] (30 minutes). Expired keys are
//! reaped lazily on every store and enumeration operation.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

use crate::io_util::{read_bounded_to_zeroizing_string, write_private_file_new};
use crate::seal::{PrivateKey, PublicKey};

/// Default lifetime of an ephemeral private key before lazy reaping (30 minutes).
pub const DEFAULT_KEY_TTL: Duration = Duration::from_mins(30);

/// Maximum size in bytes of a single PKCS#8 PEM key file read from disk.
///
/// An RFC 8410 X25519 PKCS#8 PEM is ~120 bytes; capping at 4 KiB prevents
/// unbounded allocation if a stray or oversized `.pem` file appears in the key dir.
pub const MAX_KEY_FILE_BYTES: usize = 4096;

const KEY_EXTENSION: &str = "pem";

/// Validated opaque handle identifying a stored ephemeral key so it can be burned.
///
/// By construction, a [`KeyId`] is always a non-empty ASCII `[A-Za-z0-9_-]` filename
/// stem, making path traversal (e.g., `../`, `/`, `\`, NUL) impossible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyId(String);

impl KeyId {
    /// Derives the canonical [`KeyId`] for a [`PublicKey`].
    #[must_use]
    pub fn from_public_key(public_key: &PublicKey) -> Self {
        Self(public_key.encode_recipient())
    }

    /// Parses and validates a [`KeyId`] filename stem.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError::InvalidKeyId`] if `id` is empty or contains any
    /// character outside `[A-Za-z0-9_-]`.
    pub fn parse(id: impl Into<String>) -> Result<Self, KeyStoreError> {
        let s = id.into();
        if s.is_empty()
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(KeyStoreError::InvalidKeyId);
        }
        Ok(Self(s))
    }

    /// Returns the underlying validated identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An active private key loaded from a [`KeyReader`], paired with its burn handle.
#[derive(Debug)]
pub struct StoredKey {
    /// Handle used to burn this key once decryption and delivery succeed.
    pub id: KeyId,
    /// The loaded private key material.
    pub key: PrivateKey,
}

/// Errors returned by [`KeyStore`] operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyStoreError {
    /// No suitable key directory could be determined from environment variables.
    NoKeyDir,
    /// A key identifier failed filename-safety validation.
    InvalidKeyId,
    /// The key directory path exists but is not a real directory (e.g., symlink or file).
    NotADirectory(PathBuf),
    /// A key directory or key file has permissions accessible to group or others.
    InsecurePermissions {
        /// Path whose permissions are too wide.
        path: PathBuf,
        /// Observed Unix permission bits (masked to `0o777`).
        mode: u32,
        /// Expected Unix permission bits (e.g., `0o700` for directories, `0o600` for files).
        expected_mode: u32,
    },
    /// An underlying filesystem I/O error.
    Io {
        /// Human-readable description of the operation that failed.
        context: &'static str,
        /// The filesystem path involved.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoKeyDir => f.write_str(
                "cannot determine key directory: set SUSU_KEY_DIR, XDG_RUNTIME_DIR, XDG_STATE_HOME, or HOME",
            ),
            Self::InvalidKeyId => f.write_str("invalid ephemeral key identifier"),
            Self::NotADirectory(path) => write!(
                f,
                "refusing to use key path '{}': not a directory (symlinks are not permitted)",
                path.display()
            ),
            Self::InsecurePermissions {
                path,
                mode,
                expected_mode,
            } => write!(
                f,
                "refusing to use key path '{}' with insecure permissions {mode:04o} (expected {expected_mode:04o}; run 'chmod {expected_mode:04o} {}')",
                path.display(),
                path.display()
            ),
            Self::Io {
                context,
                path,
                source,
            } => write!(f, "{context} '{}': {source}", path.display()),
        }
    }
}

impl std::error::Error for KeyStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::NoKeyDir
            | Self::InvalidKeyId
            | Self::NotADirectory(_)
            | Self::InsecurePermissions { .. } => None,
        }
    }
}

/// Write-side capability for storing ephemeral private keys.
pub trait KeyWriter {
    /// Stores `key` (associated with `public_key`) and reaps expired keys.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if the key directory cannot be prepared or the key
    /// file cannot be written.
    fn store(&self, public_key: &PublicKey, key: &PrivateKey) -> Result<KeyId, KeyStoreError>;
}

/// Read-and-burn capability for loading active ephemeral keys and destroying used ones.
pub trait KeyReader {
    /// Reaps expired keys and returns all valid active keys, ordered newest-first.
    ///
    /// Symlinks, directories, oversized files, corrupted PEMs, unreadable files, and
    /// concurrently deleted entries are skipped so a stray file cannot block decryption
    /// with another valid key.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if the key directory is not a real directory, has
    /// insecure permissions, cannot be read, or contains an active `.pem` file with
    /// insecure permissions.
    fn load_active(&self) -> Result<Vec<StoredKey>, KeyStoreError>;

    /// Permanently deletes the key identified by `id`.
    ///
    /// Deleting a key that has already been removed is treated as success.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if removal fails for a reason other than the file
    /// already being absent.
    fn burn(&self, id: &KeyId) -> Result<(), KeyStoreError>;
}

/// Full ephemeral private key store combining [`KeyWriter`] and [`KeyReader`].
pub trait KeyStore: KeyWriter + KeyReader {}

impl<T: KeyWriter + KeyReader> KeyStore for T {}

/// Resolves the key directory from environment lookups in priority order:
/// 1. `SUSU_KEY_DIR`
/// 2. `XDG_RUNTIME_DIR` -> `<dir>/susu/keys`
/// 3. `XDG_STATE_HOME` -> `<dir>/susu/keys`
/// 4. `HOME` -> `<home>/.local/state/susu/keys`
///
/// Empty environment values are ignored.
///
/// # Errors
///
/// Returns [`KeyStoreError::NoKeyDir`] if none of the variables are set to a non-empty value.
pub fn resolve_key_dir<F>(mut get_env: F) -> Result<PathBuf, KeyStoreError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    resolve_key_dir_dyn(&mut get_env)
}

fn resolve_key_dir_dyn(
    get_env: &mut dyn FnMut(&str) -> Option<OsString>,
) -> Result<PathBuf, KeyStoreError> {
    let non_empty = |val: Option<OsString>| val.filter(|v| !v.is_empty());

    if let Some(dir) = non_empty(get_env("SUSU_KEY_DIR")) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(runtime) = non_empty(get_env("XDG_RUNTIME_DIR")) {
        return Ok(PathBuf::from(runtime).join("susu").join("keys"));
    }
    if let Some(state) = non_empty(get_env("XDG_STATE_HOME")) {
        return Ok(PathBuf::from(state).join("susu").join("keys"));
    }
    if let Some(home) = non_empty(get_env("HOME")) {
        return Ok(PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("susu")
            .join("keys"));
    }
    Err(KeyStoreError::NoKeyDir)
}

/// Filesystem-backed [`KeyStore`] using `0600` PKCS#8 PEM files in a `0700` directory.
pub struct FsKeyStore {
    dir: PathBuf,
    ttl: Duration,
    clock: Box<dyn Fn() -> SystemTime>,
}

impl fmt::Debug for FsKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsKeyStore")
            .field("dir", &self.dir)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl FsKeyStore {
    /// Creates a new [`FsKeyStore`] backed by `dir` with [`DEFAULT_KEY_TTL`] and the
    /// system wall clock.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self::with_ttl_and_clock(dir, DEFAULT_KEY_TTL, SystemTime::now)
    }

    /// Creates a new [`FsKeyStore`] with a custom `ttl` and injectable `clock`.
    #[must_use]
    pub fn with_ttl_and_clock<F>(dir: PathBuf, ttl: Duration, clock: F) -> Self
    where
        F: Fn() -> SystemTime + 'static,
    {
        Self {
            dir,
            ttl,
            clock: Box::new(clock),
        }
    }

    fn key_path(&self, id: &KeyId) -> PathBuf {
        self.dir.join(format!("{}.{KEY_EXTENSION}", id.as_str()))
    }

    fn ensure_dir(&self) -> Result<(), KeyStoreError> {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);

        builder
            .create(&self.dir)
            .map_err(|source| KeyStoreError::Io {
                context: "failed to create key directory",
                path: self.dir.clone(),
                source,
            })?;

        verify_dir_permissions(&self.dir)
    }

    fn reap_expired_in_existing_dir(&self, now: SystemTime) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if pem_key_id(&path).is_none() {
                continue;
            }
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
                && is_expired(&meta, now, self.ttl)
            {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

impl KeyWriter for FsKeyStore {
    fn store(&self, public_key: &PublicKey, key: &PrivateKey) -> Result<KeyId, KeyStoreError> {
        self.ensure_dir()?;
        self.reap_expired_in_existing_dir((self.clock)());

        let id = KeyId::from_public_key(public_key);
        let path = self.key_path(&id);
        let pem = key.to_pkcs8_pem();

        write_private_file_new(&path, pem.as_bytes()).map_err(|source| KeyStoreError::Io {
            context: "failed to write private key file",
            path,
            source,
        })?;
        Ok(id)
    }
}

impl KeyReader for FsKeyStore {
    fn load_active(&self) -> Result<Vec<StoredKey>, KeyStoreError> {
        match verify_dir_permissions(&self.dir) {
            Ok(()) => {}
            Err(KeyStoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        }

        let now = (self.clock)();
        let entries = fs::read_dir(&self.dir).map_err(|source| KeyStoreError::Io {
            context: "failed to read key directory",
            path: self.dir.clone(),
            source,
        })?;

        let mut candidates: Vec<(SystemTime, KeyId, PathBuf)> = Vec::new();

        for entry in entries.flatten() {
            let path = entry.path();
            let Some(id) = pem_key_id(&path) else {
                continue;
            };
            // `symlink_metadata` (lstat) refuses symlinks: `meta.is_file()` is false for symlinks.
            let Some(meta) = fs::symlink_metadata(&path)
                .ok()
                .filter(fs::Metadata::is_file)
            else {
                continue;
            };
            // Reap expired keys before checking permissions so reaping is consistent with `store`.
            if is_expired(&meta, now, self.ttl) {
                let _ = fs::remove_file(&path);
                continue;
            }
            verify_file_permissions(&path, &meta)?;
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            candidates.push((mtime, id, path));
        }

        // Try newest keys first so the common case (decrypt right after keygen) hits immediately.
        candidates.sort_by(|a, b| {
            (std::cmp::Reverse(a.0), a.1.as_str()).cmp(&(std::cmp::Reverse(b.0), b.1.as_str()))
        });

        let mut keys = Vec::with_capacity(candidates.len());
        for (_, id, path) in candidates {
            let Ok(mut file) = File::open(&path) else {
                continue;
            };
            let Ok(pem) = read_bounded_to_zeroizing_string(&mut file, MAX_KEY_FILE_BYTES) else {
                continue;
            };
            let Ok(key) = PrivateKey::from_pkcs8_pem(&pem) else {
                continue;
            };
            keys.push(StoredKey { id, key });
        }

        Ok(keys)
    }

    fn burn(&self, id: &KeyId) -> Result<(), KeyStoreError> {
        let path = self.key_path(id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(KeyStoreError::Io {
                context: "failed to remove ephemeral private key",
                path,
                source,
            }),
        }
    }
}

fn pem_key_id(path: &Path) -> Option<KeyId> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".pem")?;
    KeyId::parse(stem).ok()
}

fn is_expired(meta: &fs::Metadata, now: SystemTime, ttl: Duration) -> bool {
    meta.modified()
        .is_ok_and(|modified| now.duration_since(modified).is_ok_and(|age| age >= ttl))
}

#[cfg(unix)]
fn verify_file_permissions(path: &Path, meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyStoreError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            expected_mode: 0o600,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_file_permissions(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    Ok(())
}

fn verify_dir_permissions(dir: &Path) -> Result<(), KeyStoreError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| KeyStoreError::Io {
        context: "failed to inspect key directory",
        path: dir.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(KeyStoreError::NotADirectory(dir.to_path_buf()));
    }
    #[cfg(unix)]
    {
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyStoreError::InsecurePermissions {
                path: dir.to_path_buf(),
                mode,
                expected_mode: 0o700,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::error::Error as _;
    use std::sync::{Arc, Mutex};

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn key_id_parse_rejects_path_traversal_and_invalid_names() {
        for valid in [
            "abc",
            "Key_1-2",
            "AQejfLwUIJPIt1XcGxDobLQmN0rRaqhT7QvfwLK4bRx8",
        ] {
            let parsed = KeyId::parse(valid).expect("valid key id");
            assert_eq!(parsed.as_str(), valid);
        }

        for invalid in [
            "", ".", "..", "../evil", "a/b", "a\\b", "key.pem", "key\0id", "key id", "/abs",
        ] {
            let err = KeyId::parse(invalid).unwrap_err();
            assert!(
                matches!(err, KeyStoreError::InvalidKeyId),
                "expected InvalidKeyId for '{invalid}'"
            );
            assert!(err.to_string().contains("invalid ephemeral key identifier"));
            assert!(err.source().is_none());
        }
    }

    #[test]
    fn resolve_key_dir_priority_table() {
        struct Case {
            name: &'static str,
            env: &'static [(&'static str, &'static str)],
            expected: Option<&'static str>,
        }

        let cases = [
            Case {
                name: "susu_key_dir_wins",
                env: &[
                    ("SUSU_KEY_DIR", "/custom/keys"),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                    ("XDG_STATE_HOME", "/state"),
                    ("HOME", "/home/alice"),
                ],
                expected: Some("/custom/keys"),
            },
            Case {
                name: "empty_susu_key_dir_falls_back_to_xdg_runtime",
                env: &[
                    ("SUSU_KEY_DIR", ""),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                    ("HOME", "/home/alice"),
                ],
                expected: Some("/run/user/1000/susu/keys"),
            },
            Case {
                name: "xdg_state_home_fallback",
                env: &[
                    ("XDG_RUNTIME_DIR", ""),
                    ("XDG_STATE_HOME", "/home/alice/.state"),
                    ("HOME", "/home/alice"),
                ],
                expected: Some("/home/alice/.state/susu/keys"),
            },
            Case {
                name: "home_fallback",
                env: &[("HOME", "/home/alice")],
                expected: Some("/home/alice/.local/state/susu/keys"),
            },
            Case {
                name: "none_set",
                env: &[],
                expected: None,
            },
            Case {
                name: "all_empty",
                env: &[("HOME", ""), ("SUSU_KEY_DIR", "")],
                expected: None,
            },
        ];

        for case in cases {
            let env: HashMap<&str, OsString> = case
                .env
                .iter()
                .map(|&(k, v)| (k, OsString::from(v)))
                .collect();
            let result = resolve_key_dir(|k| env.get(k).cloned());
            if let Some(path) = case.expected {
                assert_eq!(
                    result.expect("should resolve"),
                    PathBuf::from(path),
                    "case '{}'",
                    case.name
                );
            } else {
                let err = result.unwrap_err();
                assert!(
                    matches!(err, KeyStoreError::NoKeyDir),
                    "case '{}'",
                    case.name
                );
                assert!(err.to_string().contains("SUSU_KEY_DIR"));
                assert!(err.source().is_none());
            }
        }
    }

    #[test]
    fn store_load_and_burn_lifecycle_and_permissions() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("nested").join("keys");
        let store = FsKeyStore::new(key_dir.clone());
        assert!(format!("{store:?}").contains("FsKeyStore"));

        // Non-existent dir returns empty without creating it.
        assert!(store.load_active().expect("empty load").is_empty());
        assert!(!key_dir.exists());

        let (sk, pk) = PrivateKey::generate();
        let id = store.store(&pk, &sk).expect("store key");
        assert_eq!(id.as_str(), pk.encode_recipient());

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&key_dir).expect("dir meta").mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_path = key_dir.join(format!("{}.pem", id.as_str()));
            let file_mode = fs::metadata(&file_path).expect("file meta").mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        let loaded = store.load_active().expect("load active");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, id);
        assert_eq!(loaded[0].key.public_key(), pk);
        assert_ne!(format!("{:?}", loaded[0]), "");

        // Burn removes the key; burning again is idempotent (NotFound ignored).
        store.burn(&id).expect("first burn");
        store.burn(&id).expect("second burn is idempotent");
        assert!(store.load_active().expect("after burn").is_empty());
    }

    #[test]
    fn ttl_reaping_exact_boundary_and_clock_skew() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let clock_val = Arc::new(Mutex::new(SystemTime::now()));
        let clock_ref = Arc::clone(&clock_val);

        let store = FsKeyStore::with_ttl_and_clock(key_dir.clone(), DEFAULT_KEY_TTL, move || {
            *clock_ref.lock().expect("clock lock")
        });

        let (sk1, pk1) = PrivateKey::generate();
        let id1 = store.store(&pk1, &sk1).expect("store key 1");
        let key1_path = key_dir.join(format!("{}.pem", id1.as_str()));
        let mtime = fs::metadata(&key1_path)
            .expect("meta")
            .modified()
            .expect("mtime");

        // Clock jumped backwards 5s: treated as fresh, not reaped.
        *clock_val.lock().expect("clock lock") = mtime - Duration::from_secs(5);
        assert_eq!(store.load_active().expect("clock skew").len(), 1);

        // One second before TTL (29m59s): still active.
        *clock_val.lock().expect("clock lock") = mtime + DEFAULT_KEY_TTL - Duration::from_secs(1);
        assert_eq!(store.load_active().expect("before ttl").len(), 1);

        // Exact TTL boundary (30m00s): expired and reaped on load_active.
        *clock_val.lock().expect("clock lock") = mtime + DEFAULT_KEY_TTL;
        assert!(store.load_active().expect("exact ttl").is_empty());
        assert!(!key1_path.exists());
    }

    #[test]
    fn store_reaps_expired_keys_while_preserving_non_pem_files() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let clock_val = Arc::new(Mutex::new(SystemTime::now()));
        let clock_ref = Arc::clone(&clock_val);

        let store = FsKeyStore::with_ttl_and_clock(key_dir.clone(), DEFAULT_KEY_TTL, move || {
            *clock_ref.lock().expect("clock lock")
        });

        let (sk1, pk1) = PrivateKey::generate();
        let id1 = store.store(&pk1, &sk1).expect("store key 1");
        let stray = key_dir.join("notes.txt");
        fs::write(&stray, "keep me").expect("write stray");

        *clock_val.lock().expect("clock lock") = SystemTime::now() + Duration::from_mins(31);
        let (sk2, pk2) = PrivateKey::generate();
        let _id2 = store.store(&pk2, &sk2).expect("store key 2");

        assert!(!key_dir.join(format!("{}.pem", id1.as_str())).exists());
        assert!(stray.exists(), "non-.pem files must never be reaped");
    }

    #[test]
    fn load_active_orders_newest_first_by_mtime() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir.clone());

        let (sk_old, pk_old) = PrivateKey::generate();
        let (sk_new, pk_new) = PrivateKey::generate();
        let id_old = store.store(&pk_old, &sk_old).expect("store old");
        let id_new = store.store(&pk_new, &sk_new).expect("store new");

        let now = SystemTime::now();
        File::options()
            .write(true)
            .open(key_dir.join(format!("{}.pem", id_old.as_str())))
            .expect("open old")
            .set_modified(now - Duration::from_secs(60))
            .expect("set old mtime");
        File::options()
            .write(true)
            .open(key_dir.join(format!("{}.pem", id_new.as_str())))
            .expect("open new")
            .set_modified(now - Duration::from_secs(5))
            .expect("set new mtime");

        let loaded = store.load_active().expect("load both");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, id_new, "newest key must be tried first");
        assert_eq!(loaded[1].id, id_old, "older key must follow");
    }

    #[test]
    fn load_active_skips_corrupted_oversized_non_pem_directories_and_unreadable_files() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir.clone());

        let (sk, pk) = PrivateKey::generate();
        let valid_id = store.store(&pk, &sk).expect("store valid key");

        // Corrupted PEM file (0600).
        let corrupted = key_dir.join("corrupted.pem");
        fs::write(&corrupted, "not a valid pem").expect("write corrupted");
        #[cfg(unix)]
        fs::set_permissions(&corrupted, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        // Oversized PEM file (> MAX_KEY_FILE_BYTES, 0600) is skipped without unbounded read.
        let oversized = key_dir.join("oversized.pem");
        fs::write(&oversized, vec![b'A'; MAX_KEY_FILE_BYTES + 128]).expect("write oversized");
        #[cfg(unix)]
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        // Stray non-PEM file and directory with .pem extension.
        fs::write(key_dir.join("readme.txt"), "hello").expect("write stray");
        fs::create_dir(key_dir.join("dir.pem")).expect("create dir.pem");

        // Unreadable .pem file (mode 0000).
        let unreadable = key_dir.join("unreadable.pem");
        fs::write(&unreadable, "secret").expect("write unreadable");
        #[cfg(unix)]
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).expect("chmod 0000");

        let loaded = store.load_active().expect("load skips bad entries");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, valid_id);

        #[cfg(unix)]
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    #[cfg(unix)]
    #[test]
    fn load_active_skips_symlinks_and_refuses_symlinked_key_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir.clone());

        let (sk, pk) = PrivateKey::generate();
        let valid_id = store.store(&pk, &sk).expect("store valid key");

        // Valid 0600 key placed outside key_dir and symlinked in: must be ignored!
        let (outside_sk, _) = PrivateKey::generate();
        let outside_file = tmp.path().join("outside.pem");
        write_private_file_new(&outside_file, outside_sk.to_pkcs8_pem().as_bytes())
            .expect("write outside");
        std::os::unix::fs::symlink(&outside_file, key_dir.join("linked.pem")).expect("symlink");

        // Dangling symlink ending in .pem: also skipped.
        std::os::unix::fs::symlink(
            tmp.path().join("does-not-exist"),
            key_dir.join("dangling.pem"),
        )
        .expect("dangling symlink");

        let loaded = store.load_active().expect("skips symlinks");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, valid_id);

        // Symlinked key_dir itself must be refused.
        let dir_link = tmp.path().join("keys-link");
        std::os::unix::fs::symlink(&key_dir, &dir_link).expect("dir symlink");
        let link_store = FsKeyStore::new(dir_link);
        let err = link_store.load_active().unwrap_err();
        assert!(matches!(err, KeyStoreError::NotADirectory(_)));
        assert!(err.to_string().contains("not a directory"));
        assert!(err.source().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_insecure_directory_permissions() {
        for bad_mode in [0o755, 0o750, 0o707] {
            let tmp = TempDir::new().expect("tempdir");
            let key_dir = tmp.path().join("keys");
            fs::create_dir(&key_dir).expect("mkdir");
            fs::set_permissions(&key_dir, fs::Permissions::from_mode(bad_mode)).expect("chmod");

            let store = FsKeyStore::new(key_dir);
            let (sk, pk) = PrivateKey::generate();

            let err = store.store(&pk, &sk).unwrap_err();
            assert!(matches!(
                err,
                KeyStoreError::InsecurePermissions {
                    mode,
                    expected_mode: 0o700,
                    ..
                } if mode == bad_mode
            ));
            assert!(err.to_string().contains("insecure permissions"));
            assert!(err.to_string().contains("chmod 0700"));
            assert!(err.source().is_none());

            let load_err = store.load_active().unwrap_err();
            assert!(matches!(
                load_err,
                KeyStoreError::InsecurePermissions {
                    mode,
                    expected_mode: 0o700,
                    ..
                } if mode == bad_mode
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_insecure_active_key_file_but_reaps_expired_ones() {
        for bad_mode in [0o644, 0o640, 0o604, 0o666] {
            let tmp = TempDir::new().expect("tempdir");
            let key_dir = tmp.path().join("keys");
            let store = FsKeyStore::new(key_dir.clone());
            let (sk, pk) = PrivateKey::generate();
            let id = store.store(&pk, &sk).expect("store");
            let key_path = key_dir.join(format!("{}.pem", id.as_str()));
            fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).expect("chmod");

            let err = store.load_active().unwrap_err();
            assert!(matches!(
                err,
                KeyStoreError::InsecurePermissions {
                    mode,
                    expected_mode: 0o600,
                    ..
                } if mode == bad_mode
            ));
            assert!(err.to_string().contains("chmod 0600"));
        }

        // An expired 0644 .pem file is reaped rather than permanently blocking load_active.
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let clock_val = Arc::new(Mutex::new(SystemTime::now()));
        let clock_ref = Arc::clone(&clock_val);
        let store = FsKeyStore::with_ttl_and_clock(key_dir.clone(), DEFAULT_KEY_TTL, move || {
            *clock_ref.lock().expect("clock lock")
        });
        let (sk, pk) = PrivateKey::generate();
        let id = store.store(&pk, &sk).expect("store");
        let key_path = key_dir.join(format!("{}.pem", id.as_str()));
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

        *clock_val.lock().expect("clock lock") = SystemTime::now() + Duration::from_mins(31);
        assert!(store.load_active().expect("reaps expired").is_empty());
        assert!(!key_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn blocked_parent_and_readonly_or_unreadable_dir_return_io_errors() {
        let tmp = TempDir::new().expect("tempdir");

        // Parent path is a regular file -> cannot create key dir.
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, "file").expect("write blocker");
        let blocked_store = FsKeyStore::new(blocker.join("keys"));
        let (sk, pk) = PrivateKey::generate();
        let err = blocked_store.store(&pk, &sk).unwrap_err();
        assert!(matches!(err, KeyStoreError::Io { .. }));
        assert!(err.source().is_some());
        assert!(err.to_string().contains("failed to create key directory"));

        // Read-only key directory (0500) -> store and burn both fail cleanly.
        let ro_dir = tmp.path().join("ro-keys");
        let ro_store = FsKeyStore::new(ro_dir.clone());
        let existing_id = ro_store.store(&pk, &sk).expect("initial store");
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");

        let (sk2, pk2) = PrivateKey::generate();
        let store_err = ro_store.store(&pk2, &sk2).unwrap_err();
        assert!(
            store_err
                .to_string()
                .contains("failed to write private key file")
        );

        let burn_err = ro_store.burn(&existing_id).unwrap_err();
        assert!(
            burn_err
                .to_string()
                .contains("failed to remove ephemeral private key")
        );

        // Unreadable key directory (0000) -> load_active and store both fail cleanly.
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
        let load_err = ro_store.load_active().unwrap_err();
        assert!(
            load_err
                .to_string()
                .contains("failed to read key directory")
        );
        let store_err2 = ro_store.store(&pk2, &sk2).unwrap_err();
        assert!(
            store_err2
                .to_string()
                .contains("failed to write private key file")
        );

        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    #[cfg(unix)]
    #[test]
    fn pem_key_id_and_inspect_error_edge_cases() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let tmp = TempDir::new().expect("tempdir");

        // Unsearchable parent -> symlink_metadata fails with PermissionDenied (not NotFound).
        let locked = tmp.path().join("locked");
        fs::create_dir(&locked).expect("mkdir");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
        let locked_store = FsKeyStore::new(locked.join("keys"));
        let err = locked_store.load_active().unwrap_err();
        assert!(err.to_string().contains("failed to inspect key directory"));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        assert_eq!(pem_key_id(Path::new("/")), None);
        assert_eq!(pem_key_id(Path::new(OsStr::from_bytes(b"\xff.pem"))), None);
    }
}
