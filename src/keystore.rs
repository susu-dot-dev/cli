//! Ephemeral private key and saved sealed blob storage with TTL reaping and atomic
//! file permissions.
//!
//! Keys are stored as individual PKCS#8 PEM files (`0600`) inside a user-private
//! directory (`0700`), defaulting to `$XDG_RUNTIME_DIR/susu/keys` on Linux (RAM-backed
//! `tmpfs`) and falling back to `$XDG_STATE_HOME/susu/keys` or
//! `$HOME/.local/state/susu/keys`. Saved sealed blobs live in a `0700` `blobs/`
//! subdirectory as `0600` `.sealed` files bound 1:1 to their ephemeral [`KeyId`].
//!
//! Ephemeral keys expire after [`DEFAULT_KEY_TTL`] (30 minutes). Expired keys and
//! orphaned/expired blobs are reaped lazily on store, load, and save operations.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

use crate::io_util::{
    BoundedReadError, read_bounded_to_string, read_bounded_to_zeroizing_string,
    write_private_file_new,
};
use crate::seal::{PrivateKey, PublicKey};

/// Default lifetime of an ephemeral private key before lazy reaping (30 minutes).
pub const DEFAULT_KEY_TTL: Duration = Duration::from_mins(30);

/// Maximum size in bytes of a single PKCS#8 PEM key file read from disk.
///
/// An RFC 8410 X25519 PKCS#8 PEM is ~120 bytes; capping at 4 KiB prevents
/// unbounded allocation if a stray or oversized `.pem` file appears in the key dir.
pub const MAX_KEY_FILE_BYTES: usize = 4096;

/// Maximum size in bytes of a single saved sealed blob written to or read from disk (1 MiB).
pub const MAX_BLOB_FILE_BYTES: usize = 1024 * 1024;

/// Prefix identifying an opaque saved blob identifier (`susu:blob:<KeyId>`).
pub const BLOB_ID_PREFIX: &str = "susu:blob:";

const KEY_EXTENSION: &str = "pem";
const BLOB_DIR_NAME: &str = "blobs";
const BLOB_EXTENSION: &str = "sealed";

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

/// Validated opaque identifier (`susu:blob:<KeyId>`) for a saved sealed blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobId(KeyId);

impl BlobId {
    /// Derives the canonical [`BlobId`] for an existing [`KeyId`].
    #[must_use]
    pub const fn from_key_id(id: KeyId) -> Self {
        Self(id)
    }

    /// Returns `true` if `raw` starts with [`BLOB_ID_PREFIX`].
    #[must_use]
    pub fn has_prefix(raw: &str) -> bool {
        raw.starts_with(BLOB_ID_PREFIX)
    }

    /// Parses and validates an opaque [`BlobId`] (`susu:blob:<KeyId>`).
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError::InvalidBlobId`] if `raw` does not start with
    /// [`BLOB_ID_PREFIX`] or its key component is not a valid [`KeyId`].
    pub fn parse(raw: &str) -> Result<Self, KeyStoreError> {
        let Some(rest) = raw.strip_prefix(BLOB_ID_PREFIX) else {
            return Err(KeyStoreError::InvalidBlobId);
        };
        let key_id = KeyId::parse(rest).map_err(|_| KeyStoreError::InvalidBlobId)?;
        Ok(Self(key_id))
    }

    /// Returns the associated [`KeyId`].
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.0
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{BLOB_ID_PREFIX}{}", self.0.as_str())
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
    /// A blob identifier failed format or filename-safety validation.
    InvalidBlobId,
    /// No active ephemeral private key exists for the requested key identifier.
    KeyNotFound(KeyId),
    /// A sealed blob is already saved for the requested key identifier.
    BlobAlreadyExists(BlobId),
    /// No saved sealed blob exists for the requested blob identifier (missing, burned, or expired).
    BlobNotFound(BlobId),
    /// A sealed blob exceeded [`MAX_BLOB_FILE_BYTES`].
    BlobTooLarge {
        /// Maximum allowed blob length in bytes.
        limit: usize,
    },
    /// A key or blob directory path exists but is not a real directory (e.g., symlink or file).
    NotADirectory(PathBuf),
    /// A key or blob file path exists but is not a regular file (e.g., symlink or directory).
    NotARegularFile(PathBuf),
    /// A key directory, blob directory, or file has permissions accessible to group or others.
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
            Self::InvalidBlobId => f.write_str("invalid saved blob identifier"),
            Self::KeyNotFound(id) => write!(
                f,
                "no active ephemeral key found for '{}' (it may have expired or been burned)",
                id.as_str()
            ),
            Self::BlobAlreadyExists(id) => {
                write!(
                    f,
                    "a sealed blob is already saved for '{}'",
                    id.key_id().as_str()
                )
            }
            Self::BlobNotFound(id) => write!(
                f,
                "saved blob '{id}' not found (it may have expired or already been used)"
            ),
            Self::BlobTooLarge { limit } => {
                write!(f, "sealed blob exceeds maximum allowed size of {limit} bytes")
            }
            Self::NotADirectory(path) => write!(
                f,
                "refusing to use key store path '{}': not a directory (symlinks are not permitted)",
                path.display()
            ),
            Self::NotARegularFile(path) => write!(
                f,
                "refusing to use key store file '{}': not a regular file (symlinks and directories are not permitted)",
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
            | Self::InvalidBlobId
            | Self::KeyNotFound(_)
            | Self::BlobAlreadyExists(_)
            | Self::BlobNotFound(_)
            | Self::BlobTooLarge { .. }
            | Self::NotADirectory(_)
            | Self::NotARegularFile(_)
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

/// Write-side capability for persisting sealed blobs bound to an active ephemeral key.
pub trait BlobWriter {
    /// Saves a sealed blob associated with an active `key_id` and returns its opaque [`BlobId`].
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if `sealed` exceeds [`MAX_BLOB_FILE_BYTES`], no active
    /// key exists for `key_id`, a blob is already saved for `key_id`, or the blob file
    /// cannot be written.
    fn save_blob(&self, key_id: &KeyId, sealed: &str) -> Result<BlobId, KeyStoreError>;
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

    /// Reaps expired keys and loads the specific active private key identified by `id`.
    ///
    /// Returns `Ok(None)` if the key directory or key file does not exist (missing,
    /// burned, or expired).
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if the key directory or key file is not a regular
    /// directory/file, has insecure permissions, or cannot be read/parsed.
    fn load_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError>;

    /// Permanently deletes the key identified by `id` and any saved blob associated with it.
    ///
    /// Deleting a key or blob that has already been removed is treated as success.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if a key/blob directory is a symlink or has insecure
    /// permissions, or if removal fails for a reason other than the file already being
    /// absent.
    fn burn(&self, id: &KeyId) -> Result<(), KeyStoreError>;
}

/// Read-only capability to look up one active private key by id.
///
/// Callers that only need to *check* a key (such as `susu approve`) take this instead of
/// [`KeyReader`], so they cannot enumerate or burn keys.
pub trait KeyLookup {
    /// Loads the active private key identified by `id`, or `None` if it is missing,
    /// burned, or expired. See [`KeyReader::load_key`].
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] under the same conditions as [`KeyReader::load_key`].
    fn lookup_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError>;
}

impl<T: KeyReader + ?Sized> KeyLookup for T {
    fn lookup_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError> {
        self.load_key(id)
    }
}

/// Read-side capability for loading saved sealed blobs.
pub trait BlobReader {
    /// Reaps expired keys/blobs and loads the saved sealed blob identified by `id`.
    ///
    /// # Errors
    ///
    /// Returns [`KeyStoreError`] if the blob is missing, expired, not a regular file,
    /// has insecure permissions, or cannot be read.
    fn load_blob(&self, id: &BlobId) -> Result<String, KeyStoreError>;
}

/// Combined read/burn capability required by `susu decrypt`.
pub trait DecryptStore: KeyReader + BlobReader {}

impl<T: KeyReader + BlobReader> DecryptStore for T {}

/// Full ephemeral private key and blob store combining all read/write capabilities.
pub trait KeyStore: KeyWriter + BlobWriter + DecryptStore + KeyLookup {}

impl<T: KeyWriter + BlobWriter + DecryptStore + KeyLookup> KeyStore for T {}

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

/// Guarded handle for a private (`0700`, non-symlink) directory inside the key store.
///
/// Centralizing directory creation, `lstat` verification, and `read_dir` here prevents
/// any operation (including lazy reaping and burning) from following a symlinked
/// directory or operating inside a world/group-accessible directory.
struct PrivateDir<'a> {
    path: &'a Path,
    create_context: &'static str,
    inspect_context: &'static str,
    read_context: &'static str,
}

impl<'a> PrivateDir<'a> {
    const fn new(
        path: &'a Path,
        create_context: &'static str,
        inspect_context: &'static str,
        read_context: &'static str,
    ) -> Self {
        Self {
            path,
            create_context,
            inspect_context,
            read_context,
        }
    }

    fn verify(&self) -> Result<(), KeyStoreError> {
        let meta = fs::symlink_metadata(self.path).map_err(|source| KeyStoreError::Io {
            context: self.inspect_context,
            path: self.path.to_path_buf(),
            source,
        })?;
        if !meta.is_dir() {
            return Err(KeyStoreError::NotADirectory(self.path.to_path_buf()));
        }
        #[cfg(unix)]
        {
            let mode = meta.mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(KeyStoreError::InsecurePermissions {
                    path: self.path.to_path_buf(),
                    mode,
                    expected_mode: 0o700,
                });
            }
        }
        Ok(())
    }

    fn verify_if_exists(&self) -> Result<bool, KeyStoreError> {
        match self.verify() {
            Ok(()) => Ok(true),
            Err(KeyStoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    fn ensure(&self) -> Result<(), KeyStoreError> {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);

        builder
            .create(self.path)
            .map_err(|source| KeyStoreError::Io {
                context: self.create_context,
                path: self.path.to_path_buf(),
                source,
            })?;

        self.verify()
    }

    fn read_dir_if_valid(&self) -> Result<Option<fs::ReadDir>, KeyStoreError> {
        if !self.verify_if_exists()? {
            return Ok(None);
        }
        fs::read_dir(self.path)
            .map(Some)
            .map_err(|source| KeyStoreError::Io {
                context: self.read_context,
                path: self.path.to_path_buf(),
                source,
            })
    }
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

    fn key_dir(&self) -> PrivateDir<'_> {
        PrivateDir::new(
            &self.dir,
            "failed to create key directory",
            "failed to inspect key directory",
            "failed to read key directory",
        )
    }

    fn blob_dir_path(&self) -> PathBuf {
        self.dir.join(BLOB_DIR_NAME)
    }

    const fn blob_dir(path: &Path) -> PrivateDir<'_> {
        PrivateDir::new(
            path,
            "failed to create blob directory",
            "failed to inspect blob directory",
            "failed to read blob directory",
        )
    }

    fn key_path(&self, id: &KeyId) -> PathBuf {
        self.dir.join(format!("{}.{KEY_EXTENSION}", id.as_str()))
    }

    fn blob_path(&self, id: &KeyId) -> PathBuf {
        self.blob_dir_path()
            .join(format!("{}.{BLOB_EXTENSION}", id.as_str()))
    }

    fn reap_expired_in_existing_dir(&self, now: SystemTime) {
        if let Ok(Some(entries)) = self.key_dir().read_dir_if_valid() {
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
        self.reap_orphaned_blobs(now);
    }

    fn reap_orphaned_blobs(&self, now: SystemTime) {
        let blob_dir_path = self.blob_dir_path();
        let Ok(Some(entries)) = Self::blob_dir(&blob_dir_path).read_dir_if_valid() else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(id) = sealed_key_id(&path) else {
                continue;
            };
            let Some(meta) = fs::symlink_metadata(&path)
                .ok()
                .filter(fs::Metadata::is_file)
            else {
                continue;
            };
            let key_exists =
                fs::symlink_metadata(self.key_path(&id)).is_ok_and(|kmeta| kmeta.is_file());
            if !key_exists || is_expired(&meta, now, self.ttl) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

impl KeyWriter for FsKeyStore {
    fn store(&self, public_key: &PublicKey, key: &PrivateKey) -> Result<KeyId, KeyStoreError> {
        self.key_dir().ensure()?;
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

impl BlobWriter for FsKeyStore {
    fn save_blob(&self, key_id: &KeyId, sealed: &str) -> Result<BlobId, KeyStoreError> {
        if sealed.len() > MAX_BLOB_FILE_BYTES {
            return Err(KeyStoreError::BlobTooLarge {
                limit: MAX_BLOB_FILE_BYTES,
            });
        }

        if !self.key_dir().verify_if_exists()? {
            return Err(KeyStoreError::KeyNotFound(key_id.clone()));
        }

        let now = (self.clock)();
        self.reap_expired_in_existing_dir(now);

        let key_path = self.key_path(key_id);
        let Some(key_meta) =
            inspect_regular_file(&key_path, "failed to inspect ephemeral private key")?
        else {
            return Err(KeyStoreError::KeyNotFound(key_id.clone()));
        };
        verify_file_permissions(&key_path, &key_meta)?;

        let blob_dir_path = self.blob_dir_path();
        Self::blob_dir(&blob_dir_path).ensure()?;

        let blob_id = BlobId::from_key_id(key_id.clone());
        let blob_path = self.blob_path(key_id);
        write_private_file_new(&blob_path, sealed.as_bytes()).map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                KeyStoreError::BlobAlreadyExists(blob_id.clone())
            } else {
                KeyStoreError::Io {
                    context: "failed to write sealed blob file",
                    path: blob_path,
                    source,
                }
            }
        })?;
        Ok(blob_id)
    }
}

impl KeyReader for FsKeyStore {
    fn load_active(&self) -> Result<Vec<StoredKey>, KeyStoreError> {
        let Some(entries) = self.key_dir().read_dir_if_valid()? else {
            return Ok(Vec::new());
        };

        let now = (self.clock)();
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

        self.reap_orphaned_blobs(now);

        Ok(keys)
    }

    fn load_key(&self, id: &KeyId) -> Result<Option<PrivateKey>, KeyStoreError> {
        if !self.key_dir().verify_if_exists()? {
            return Ok(None);
        }

        let now = (self.clock)();
        self.reap_expired_in_existing_dir(now);

        let key_path = self.key_path(id);
        let Some(meta) =
            inspect_regular_file(&key_path, "failed to inspect ephemeral private key")?
        else {
            return Ok(None);
        };
        verify_file_permissions(&key_path, &meta)?;

        let mut file = File::open(&key_path).map_err(|source| KeyStoreError::Io {
            context: "failed to open ephemeral private key",
            path: key_path.clone(),
            source,
        })?;
        let pem =
            read_bounded_to_zeroizing_string(&mut file, MAX_KEY_FILE_BYTES).map_err(|err| {
                map_bounded_read_err(
                    key_path.clone(),
                    "failed to read ephemeral private key",
                    err,
                )
            })?;
        let key = PrivateKey::from_pkcs8_pem(&pem).map_err(|err| KeyStoreError::Io {
            context: "failed to parse ephemeral private key",
            path: key_path,
            source: io::Error::new(io::ErrorKind::InvalidData, err),
        })?;
        Ok(Some(key))
    }

    fn burn(&self, id: &KeyId) -> Result<(), KeyStoreError> {
        if !self.key_dir().verify_if_exists()? {
            return Ok(());
        }
        remove_file_if_present(&self.key_path(id), "failed to remove ephemeral private key")?;
        let blob_dir_path = self.blob_dir_path();
        if Self::blob_dir(&blob_dir_path).verify_if_exists()? {
            remove_file_if_present(&self.blob_path(id), "failed to remove saved sealed blob")?;
        }
        Ok(())
    }
}

impl BlobReader for FsKeyStore {
    fn load_blob(&self, id: &BlobId) -> Result<String, KeyStoreError> {
        if !self.key_dir().verify_if_exists()? {
            return Err(KeyStoreError::BlobNotFound(id.clone()));
        }

        let now = (self.clock)();
        self.reap_expired_in_existing_dir(now);

        let blob_dir_path = self.blob_dir_path();
        if !Self::blob_dir(&blob_dir_path).verify_if_exists()? {
            return Err(KeyStoreError::BlobNotFound(id.clone()));
        }

        let blob_path = self.blob_path(id.key_id());
        let Some(meta) = inspect_regular_file(&blob_path, "failed to inspect saved blob file")?
        else {
            return Err(KeyStoreError::BlobNotFound(id.clone()));
        };
        verify_file_permissions(&blob_path, &meta)?;

        let mut file = File::open(&blob_path)
            .map_err(|source| map_blob_open_err(id, blob_path.clone(), source))?;
        read_bounded_to_string(&mut file, MAX_BLOB_FILE_BYTES)
            .map_err(|err| map_bounded_read_err(blob_path, "failed to read saved blob file", err))
    }
}

fn inspect_regular_file(
    path: &Path,
    inspect_context: &'static str,
) -> Result<Option<fs::Metadata>, KeyStoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(KeyStoreError::NotARegularFile(path.to_path_buf())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(KeyStoreError::Io {
            context: inspect_context,
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn map_blob_open_err(id: &BlobId, path: PathBuf, source: io::Error) -> KeyStoreError {
    if source.kind() == io::ErrorKind::NotFound {
        KeyStoreError::BlobNotFound(id.clone())
    } else {
        KeyStoreError::Io {
            context: "failed to open saved blob file",
            path,
            source,
        }
    }
}

fn map_bounded_read_err(
    path: PathBuf,
    context: &'static str,
    err: BoundedReadError,
) -> KeyStoreError {
    match err {
        BoundedReadError::Io(source) => KeyStoreError::Io {
            context,
            path,
            source,
        },
        other => KeyStoreError::Io {
            context,
            path,
            source: io::Error::new(io::ErrorKind::InvalidData, other),
        },
    }
}

fn remove_file_if_present(path: &Path, context: &'static str) -> Result<(), KeyStoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(KeyStoreError::Io {
            context,
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn pem_key_id(path: &Path) -> Option<KeyId> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".pem")?;
    KeyId::parse(stem).ok()
}

fn sealed_key_id(path: &Path) -> Option<KeyId> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".sealed")?;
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

        // Non-existent dir returns empty/None/Ok without creating it.
        let (sk, pk) = PrivateKey::generate();
        let id_before = KeyId::from_public_key(&pk);
        assert!(store.load_active().expect("empty load").is_empty());
        assert!(store.load_key(&id_before).expect("missing key").is_none());
        store.burn(&id_before).expect("burn on missing dir is ok");
        assert!(!key_dir.exists());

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

        let loaded_one = store.load_key(&id).expect("load_key").expect("key present");
        assert_eq!(loaded_one.public_key(), pk);

        // Burn removes the key; burning again is idempotent (NotFound ignored).
        store.burn(&id).expect("first burn");
        store.burn(&id).expect("second burn is idempotent");
        assert!(store.load_active().expect("after burn").is_empty());
        assert!(store.load_key(&id).expect("after burn").is_none());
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
        let blob1 = store.save_blob(&id1, "SEALED_1").expect("save blob 1");
        let key1_path = key_dir.join(format!("{}.pem", id1.as_str()));
        let blob1_path = key_dir
            .join("blobs")
            .join(format!("{}.sealed", id1.as_str()));
        let mtime = fs::metadata(&key1_path)
            .expect("meta")
            .modified()
            .expect("mtime");

        // Clock jumped backwards 5s: treated as fresh, not reaped.
        *clock_val.lock().expect("clock lock") = mtime - Duration::from_secs(5);
        assert_eq!(store.load_active().expect("clock skew").len(), 1);
        assert_eq!(
            store.load_blob(&blob1).expect("blob clock skew"),
            "SEALED_1"
        );

        // One second before TTL (29m59s): still active.
        *clock_val.lock().expect("clock lock") = mtime + DEFAULT_KEY_TTL - Duration::from_secs(1);
        assert_eq!(store.load_active().expect("before ttl").len(), 1);
        assert_eq!(
            store.load_blob(&blob1).expect("blob before ttl"),
            "SEALED_1"
        );

        // Exact TTL boundary (30m00s): expired and reaped along with its blob.
        *clock_val.lock().expect("clock lock") = mtime + DEFAULT_KEY_TTL;
        assert!(store.load_active().expect("exact ttl").is_empty());
        assert!(!key1_path.exists());
        assert!(!blob1_path.exists());
        assert!(matches!(
            store.load_blob(&blob1).unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));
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

        // `load_key` reports explicit errors for unreadable, oversized, and corrupted keys.
        assert!(
            store
                .load_key(&KeyId::parse("unreadable").expect("id"))
                .unwrap_err()
                .to_string()
                .contains("failed to open ephemeral private key")
        );
        assert!(
            store
                .load_key(&KeyId::parse("oversized").expect("id"))
                .unwrap_err()
                .to_string()
                .contains("failed to read ephemeral private key")
        );
        assert!(
            store
                .load_key(&KeyId::parse("corrupted").expect("id"))
                .unwrap_err()
                .to_string()
                .contains("failed to parse ephemeral private key")
        );
        assert!(matches!(
            store
                .load_key(&KeyId::parse("dir").expect("id"))
                .unwrap_err(),
            KeyStoreError::NotARegularFile(_)
        ));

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

        // Symlinked key_dir itself must be refused across all operations.
        let dir_link = tmp.path().join("keys-link");
        std::os::unix::fs::symlink(&key_dir, &dir_link).expect("dir symlink");
        let link_store = FsKeyStore::new(dir_link);
        let err = link_store.load_active().unwrap_err();
        assert!(matches!(err, KeyStoreError::NotADirectory(_)));
        assert!(err.to_string().contains("not a directory"));
        assert!(err.source().is_none());
        assert!(matches!(
            link_store.load_key(&valid_id).unwrap_err(),
            KeyStoreError::NotADirectory(_)
        ));
        assert!(matches!(
            link_store.save_blob(&valid_id, "SEALED").unwrap_err(),
            KeyStoreError::NotADirectory(_)
        ));
        assert!(matches!(
            link_store.burn(&valid_id).unwrap_err(),
            KeyStoreError::NotADirectory(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_blobs_dir_never_deletes_external_files_on_reap_or_burn() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let victim_dir = tmp.path().join("victim");
        fs::create_dir(&victim_dir).expect("mkdir victim");
        fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o700)).expect("chmod victim");
        let victim_file = victim_dir.join("important.txt");
        let victim_sealed = victim_dir.join("unrelated.sealed");
        fs::write(&victim_file, "precious").expect("write victim");
        fs::write(&victim_sealed, "precious-sealed").expect("write victim sealed");

        let store = FsKeyStore::new(key_dir.clone());
        let (sk, pk) = PrivateKey::generate();
        let id = store.store(&pk, &sk).expect("store");

        // Replace keys/blobs with a symlink to victim_dir.
        symlink(&victim_dir, key_dir.join("blobs")).expect("symlink blobs");

        // Reaping during load_active and store must NEVER follow the symlink or delete victim files.
        assert_eq!(store.load_active().expect("load active").len(), 1);
        let (sk2, pk2) = PrivateKey::generate();
        store.store(&pk2, &sk2).expect("store 2");
        assert!(victim_file.exists(), "victim file must never be deleted");
        assert!(
            victim_sealed.exists(),
            "victim .sealed file must never be deleted"
        );

        // load_blob, save_blob, and burn must all refuse symlinked blobs/.
        let blob_id = BlobId::from_key_id(id.clone());
        assert!(matches!(
            store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::NotADirectory(_)
        ));
        assert!(matches!(
            store.save_blob(&id, "SEALED").unwrap_err(),
            KeyStoreError::NotADirectory(_)
        ));
        assert!(matches!(
            store.burn(&id).unwrap_err(),
            KeyStoreError::NotADirectory(_)
        ));
        assert!(victim_file.exists());
        assert!(victim_sealed.exists());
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
        assert_eq!(sealed_key_id(Path::new("/")), None);
        assert_eq!(
            sealed_key_id(Path::new(OsStr::from_bytes(b"\xff.sealed"))),
            None
        );

        // Helper unit tests for concurrent-delete NotFound and BoundedReadError::Io preservation.
        let bid = BlobId::from_key_id(KeyId::parse("k1").expect("id"));
        let not_found_err = map_blob_open_err(
            &bid,
            PathBuf::from("/tmp/k1.sealed"),
            io::Error::new(io::ErrorKind::NotFound, "gone"),
        );
        assert!(matches!(not_found_err, KeyStoreError::BlobNotFound(_)));

        let io_read_err = map_bounded_read_err(
            PathBuf::from("/tmp/k1.sealed"),
            "failed to read saved blob file",
            BoundedReadError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
        );
        assert!(matches!(
            io_read_err,
            KeyStoreError::Io { ref source, .. } if source.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn blob_id_parse_and_save_load_burn_lifecycle() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir.clone());
        let (sk, pk) = PrivateKey::generate();
        let key_id = KeyId::from_public_key(&pk);
        let blob_id = BlobId::from_key_id(key_id.clone());

        assert!(BlobId::has_prefix(&blob_id.to_string()));
        assert!(!BlobId::has_prefix("not-a-blob"));
        assert_eq!(BlobId::parse(&blob_id.to_string()).expect("parse"), blob_id);
        for bad in ["", "other:blob:abc", "susu:blob:", "susu:blob:../evil"] {
            let err = BlobId::parse(bad).unwrap_err();
            assert!(matches!(err, KeyStoreError::InvalidBlobId));
            assert!(err.source().is_none());
            assert!(err.to_string().contains("invalid saved blob identifier"));
        }

        // Oversized blob is rejected before touching disk.
        let huge = "A".repeat(MAX_BLOB_FILE_BYTES + 1);
        let size_err = store.save_blob(&key_id, &huge).unwrap_err();
        assert!(matches!(
            size_err,
            KeyStoreError::BlobTooLarge {
                limit: MAX_BLOB_FILE_BYTES
            }
        ));
        assert!(size_err.source().is_none());
        assert!(
            size_err
                .to_string()
                .contains("exceeds maximum allowed size")
        );
        assert!(!key_dir.exists());

        // Loading or saving before key_dir exists fails cleanly without creating directories.
        let err = store.load_blob(&blob_id).unwrap_err();
        assert!(matches!(err, KeyStoreError::BlobNotFound(_)));
        assert!(err.source().is_none());
        assert!(err.to_string().contains("not found"));

        let err = store.save_blob(&key_id, "SEALED_DATA").unwrap_err();
        assert!(matches!(err, KeyStoreError::KeyNotFound(_)));
        assert!(err.source().is_none());
        assert!(err.to_string().contains("no active ephemeral key"));
        assert!(!key_dir.exists(), "failed save must not create key_dir");

        // Store key, save blob, reject duplicate save, load blob, then burn both.
        store.store(&pk, &sk).expect("store key");
        let saved_id = store.save_blob(&key_id, "SEALED_DATA").expect("save blob");
        assert_eq!(saved_id, blob_id);

        let dup_err = store.save_blob(&key_id, "OTHER").unwrap_err();
        assert!(matches!(dup_err, KeyStoreError::BlobAlreadyExists(_)));
        assert!(dup_err.source().is_none());
        assert!(dup_err.to_string().contains("already saved"));

        assert_eq!(
            store.load_blob(&saved_id).expect("load blob"),
            "SEALED_DATA"
        );
        let blob_path = key_dir
            .join("blobs")
            .join(format!("{}.sealed", key_id.as_str()));
        assert!(blob_path.exists());

        store.burn(&key_id).expect("burn");
        assert!(!blob_path.exists());
        assert!(matches!(
            store.load_blob(&saved_id).unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));
    }

    #[test]
    fn blob_reaping_removes_orphaned_and_expired_blobs_while_preserving_strays() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let clock_val = Arc::new(Mutex::new(SystemTime::now()));
        let clock_ref = Arc::clone(&clock_val);
        let store = FsKeyStore::with_ttl_and_clock(key_dir.clone(), DEFAULT_KEY_TTL, move || {
            *clock_ref.lock().expect("clock lock")
        });

        let (sk1, pk1) = PrivateKey::generate();
        let key_id1 = store.store(&pk1, &sk1).expect("store 1");
        let blob_id1 = store.save_blob(&key_id1, "SEALED_1").expect("save 1");
        let blob_path1 = key_dir
            .join("blobs")
            .join(format!("{}.sealed", key_id1.as_str()));

        let (sk2, pk2) = PrivateKey::generate();
        let key_id2 = store.store(&pk2, &sk2).expect("store 2");
        let blob_id2 = store.save_blob(&key_id2, "SEALED_2").expect("save 2");
        let blob_path2 = key_dir
            .join("blobs")
            .join(format!("{}.sealed", key_id2.as_str()));

        // Stray non-.sealed file and directory in blobs/ must never be deleted.
        let stray_path = key_dir.join("blobs").join("stray.txt");
        fs::write(&stray_path, "stray").expect("write stray");
        let sub_dir = key_dir.join("blobs").join("nested.sealed");
        fs::create_dir(&sub_dir).expect("mkdir nested.sealed");

        // Deleting key 2 externally orphans blob 2 -> reaped on next load_blob.
        fs::remove_file(key_dir.join(format!("{}.pem", key_id2.as_str()))).expect("rm key 2");
        assert!(matches!(
            store.load_blob(&blob_id2).unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));
        assert!(!blob_path2.exists(), "orphaned blob must be reaped");
        assert!(blob_path1.exists(), "active blob must remain");

        // Advance past TTL: load_blob reaps expired key 1 and blob 1, preserving stray.txt and dir.
        *clock_val.lock().expect("clock lock") = SystemTime::now() + Duration::from_mins(31);
        assert!(matches!(
            store.load_blob(&blob_id1).unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));
        assert!(!blob_path1.exists());
        assert!(stray_path.exists(), "non-.sealed files must not be reaped");
        assert!(sub_dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn blob_store_permission_symlink_and_oversized_guards() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir.clone());
        let (sk, pk) = PrivateKey::generate();
        let key_id = store.store(&pk, &sk).expect("store");

        // Missing blobs dir on load_blob -> BlobNotFound.
        assert!(matches!(
            store
                .load_blob(&BlobId::from_key_id(key_id.clone()))
                .unwrap_err(),
            KeyStoreError::BlobNotFound(_)
        ));

        // Symlink as key file -> NotARegularFile on save_blob.
        let (sk2, pk2) = PrivateKey::generate();
        let key_id2 = KeyId::from_public_key(&pk2);
        let target = tmp.path().join("target.pem");
        fs::write(&target, sk2.to_pkcs8_pem().as_str()).expect("write target");
        symlink(&target, key_dir.join(format!("{}.pem", key_id2.as_str()))).expect("symlink key");
        let sym_err = store.save_blob(&key_id2, "SEALED").unwrap_err();
        assert!(matches!(sym_err, KeyStoreError::NotARegularFile(_)));
        assert!(sym_err.to_string().contains("not a regular file"));
        assert!(sym_err.source().is_none());

        // Save valid blob, then test permission, unreadable, invalid UTF-8, oversized, and symlink guards.
        let blob_id = store.save_blob(&key_id, "SEALED").expect("save");
        let blob_path = key_dir
            .join("blobs")
            .join(format!("{}.sealed", key_id.as_str()));

        // Insecure blob permissions -> InsecurePermissions.
        fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(matches!(
            store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::InsecurePermissions {
                expected_mode: 0o600,
                ..
            }
        ));

        // Unreadable blob (0000) -> Io error on open.
        fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
        assert!(
            store
                .load_blob(&blob_id)
                .unwrap_err()
                .to_string()
                .contains("failed to open saved blob file")
        );

        // Oversized blob file (> MAX_BLOB_FILE_BYTES) -> Io error on read.
        fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        fs::write(&blob_path, vec![b'A'; MAX_BLOB_FILE_BYTES + 1]).expect("write oversized");
        assert!(
            store
                .load_blob(&blob_id)
                .unwrap_err()
                .to_string()
                .contains("failed to read saved blob file")
        );

        // Invalid UTF-8 in blob -> Io error on read.
        fs::write(&blob_path, [0xff, 0xfe]).expect("write invalid utf8");
        assert!(
            store
                .load_blob(&blob_id)
                .unwrap_err()
                .to_string()
                .contains("failed to read saved blob file")
        );

        // Replace blob with symlink -> NotARegularFile.
        fs::remove_file(&blob_path).expect("rm blob");
        symlink(&target, &blob_path).expect("symlink blob");
        assert!(matches!(
            store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::NotARegularFile(_)
        ));

        // Insecure key_dir -> load_blob propagates InsecurePermissions.
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(matches!(
            store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::InsecurePermissions {
                expected_mode: 0o700,
                ..
            }
        ));
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // Insecure blobs/ dir -> load_blob propagates InsecurePermissions.
        let blobs_dir = key_dir.join("blobs");
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(matches!(
            store.load_blob(&blob_id).unwrap_err(),
            KeyStoreError::InsecurePermissions {
                expected_mode: 0o700,
                ..
            }
        ));
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // Unsearchable blobs/ dir -> load_blob fails inspecting blob file.
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
        assert!(
            store
                .load_blob(&blob_id)
                .unwrap_err()
                .to_string()
                .contains("failed to inspect saved blob file")
        );
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    #[cfg(unix)]
    #[test]
    fn save_blob_and_burn_handle_insecure_and_readonly_permissions() {
        let tmp = TempDir::new().expect("tempdir");
        let key_dir = tmp.path().join("keys");
        let store = FsKeyStore::new(key_dir.clone());
        let (sk3, pk3) = PrivateKey::generate();
        let key_id3 = store.store(&pk3, &sk3).expect("store 3");
        let (sk4, pk4) = PrivateKey::generate();
        let key_id4 = store.store(&pk4, &sk4).expect("store 4");

        // Saving for a missing key inside an existing key_dir must not create blobs/.
        let (_, missing_pk) = PrivateKey::generate();
        let missing_id = KeyId::from_public_key(&missing_pk);
        assert!(matches!(
            store.save_blob(&missing_id, "SEALED").unwrap_err(),
            KeyStoreError::KeyNotFound(_)
        ));
        assert!(!key_dir.join("blobs").exists());

        // Read-only blobs/ dir (0500) -> save_blob fails with Io error.
        let blobs_dir = key_dir.join("blobs");
        fs::create_dir(&blobs_dir).expect("mkdir blobs");
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
        assert!(
            store
                .save_blob(&key_id3, "SEALED")
                .unwrap_err()
                .to_string()
                .contains("failed to write sealed blob file")
        );
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // Save blob for key 3, make blobs/ read-only, then burn -> fails removing saved blob.
        store.save_blob(&key_id3, "SEALED_3").expect("save 3");
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
        assert!(
            store
                .burn(&key_id3)
                .unwrap_err()
                .to_string()
                .contains("failed to remove saved sealed blob")
        );
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // Unsearchable key_dir -> save_blob and load_key report inspect error instead of KeyNotFound.
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
        assert!(
            store
                .save_blob(&key_id4, "SEALED")
                .unwrap_err()
                .to_string()
                .contains("failed to inspect ephemeral private key")
        );
        assert!(
            store
                .load_key(&key_id4)
                .unwrap_err()
                .to_string()
                .contains("failed to inspect ephemeral private key")
        );
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // World-readable key file (0644) -> InsecurePermissions on save_blob and load_key.
        let key4_path = key_dir.join(format!("{}.pem", key_id4.as_str()));
        fs::set_permissions(&key4_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        for err in [
            store.save_blob(&key_id4, "SEALED").unwrap_err(),
            store.load_key(&key_id4).unwrap_err(),
        ] {
            assert!(matches!(
                err,
                KeyStoreError::InsecurePermissions {
                    expected_mode: 0o600,
                    ..
                }
            ));
        }

        // Read-only key_dir when blobs/ does not exist -> save_blob fails creating blob directory.
        fs::set_permissions(&key4_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        fs::remove_dir_all(&blobs_dir).expect("rm blobs");
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
        assert!(
            store
                .save_blob(&key_id4, "SEALED")
                .unwrap_err()
                .to_string()
                .contains("failed to create blob directory")
        );
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
}
