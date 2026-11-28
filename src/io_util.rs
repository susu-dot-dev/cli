//! Shared bounded-read and atomic private-file I/O helpers.
//!
//! Centralizing these primitives ensures every secret-handling path in `susu`
//! enforces explicit memory bounds, `0600` creation permissions, fsync durability,
//! and cleanup of partial files on error.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;

use zeroize::Zeroizing;

/// Maximum attempts to find a non-colliding sibling temp filename during atomic replace.
const MAX_TEMP_ATTEMPTS: usize = 8;

/// Error returned by [`read_bounded_to_string`] and [`read_bounded_to_zeroizing_string`].
#[derive(Debug)]
#[non_exhaustive]
pub enum BoundedReadError {
    /// The input exceeded the configured byte limit.
    TooLarge {
        /// Maximum allowed length in bytes.
        limit: usize,
    },
    /// The input was not valid UTF-8.
    InvalidUtf8,
    /// An underlying I/O error occurred while reading.
    Io(io::Error),
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => {
                write!(f, "input exceeds maximum allowed size of {limit} bytes")
            }
            Self::InvalidUtf8 => f.write_str("input is not valid UTF-8"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for BoundedReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::TooLarge { .. } | Self::InvalidUtf8 => None,
        }
    }
}

/// Reads at most `max_bytes` from `reader` and decodes them as UTF-8.
///
/// Reads up to `max_bytes + 1` bytes so oversized inputs are detected without
/// unbounded allocation.
///
/// # Errors
///
/// Returns [`BoundedReadError`] if the input exceeds `max_bytes`, is not valid UTF-8,
/// or reading from `reader` fails.
pub fn read_bounded_to_string(
    reader: &mut dyn Read,
    max_bytes: usize,
) -> Result<String, BoundedReadError> {
    let buf = read_bounded_bytes(reader, max_bytes)?;
    String::from_utf8(buf).map_err(|_| BoundedReadError::InvalidUtf8)
}

/// Reads at most `max_bytes` from `reader` into zeroizing UTF-8 memory.
///
/// # Errors
///
/// Returns [`BoundedReadError`] if the input exceeds `max_bytes`, is not valid UTF-8,
/// or reading from `reader` fails.
pub fn read_bounded_to_zeroizing_string(
    reader: &mut dyn Read,
    max_bytes: usize,
) -> Result<Zeroizing<String>, BoundedReadError> {
    let mut buf = Zeroizing::new(read_bounded_bytes(reader, max_bytes)?);
    let bytes = std::mem::take(&mut *buf);
    String::from_utf8(bytes).map(Zeroizing::new).map_err(|err| {
        let _zeroized = Zeroizing::new(err.into_bytes());
        BoundedReadError::InvalidUtf8
    })
}

fn read_bounded_bytes(
    reader: &mut dyn Read,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let take_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(take_limit)
        .read_to_end(&mut buf)
        .map_err(BoundedReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(BoundedReadError::TooLarge { limit: max_bytes });
    }
    Ok(buf)
}

/// Atomically creates a new `0600` file at `path` (`create_new`), writes `data`,
/// and `sync_all`s it. Removes the partial file if writing or syncing fails.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` already exists or creating, writing, or syncing
/// the file fails.
pub fn write_private_file_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let file = open_private_new(path)?;
    write_or_cleanup(path, data, file, |mut f, bytes| {
        f.write_all(bytes).and_then(|()| f.sync_all())
    })
}

/// Atomically writes `data` to `path` with mode `0600`, replacing any existing
/// file or symlink at `path` via a private sibling temp file + `sync_all` + `rename`.
///
/// Removes the temporary file if any step fails.
///
/// # Errors
///
/// Returns an [`io::Error`] if creating, writing, syncing, or renaming the temporary
/// file fails.
pub fn write_private_file_atomic_replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = parent_dir(path);
    let (tmp_path, file) = create_unique_sibling(parent, &mut unique_temp_path)?;
    write_or_cleanup(&tmp_path, data, file, |mut f, bytes| {
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .and_then(|()| fs::rename(&tmp_path, path))
    })
}

fn open_private_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

fn create_unique_sibling(
    parent: &Path,
    make_path: &mut dyn FnMut(&Path) -> PathBuf,
) -> io::Result<(PathBuf, fs::File)> {
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let candidate = make_path(parent);
        match open_private_new(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary file",
    ))
}

fn write_or_cleanup<T, F>(
    cleanup_path: &Path,
    data: &[u8],
    writer: T,
    write_fn: F,
) -> io::Result<()>
where
    F: FnOnce(T, &[u8]) -> io::Result<()>,
{
    if let Err(err) = write_fn(writer, data) {
        let _ = fs::remove_file(cleanup_path);
        return Err(err);
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn unique_temp_path(parent: &Path) -> PathBuf {
    let (_, nonce_pk) = crate::seal::PrivateKey::generate();
    let mut suffix = String::with_capacity(24);
    for &byte in nonce_pk.as_bytes().iter().take(12) {
        let _ = fmt::Write::write_fmt(&mut suffix, format_args!("{byte:02x}"));
    }
    parent.join(format!(".susu-tmp-{suffix}"))
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::io::Cursor;

    use tempfile::TempDir;

    use super::*;

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
        }
    }

    #[test]
    fn bounded_read_accepts_exact_limit_and_rejects_oversized_and_invalid_utf8() {
        let mut exact = Cursor::new(b"12345");
        assert_eq!(
            read_bounded_to_string(&mut exact, 5).expect("exact limit"),
            "12345"
        );

        let mut exact_z = Cursor::new(b"12345");
        assert_eq!(
            read_bounded_to_zeroizing_string(&mut exact_z, 5)
                .expect("exact zeroizing")
                .as_str(),
            "12345"
        );

        let mut too_big = Cursor::new(b"123456");
        let err = read_bounded_to_string(&mut too_big, 5).unwrap_err();
        assert!(matches!(err, BoundedReadError::TooLarge { limit: 5 }));
        assert!(err.to_string().contains("5 bytes"));
        assert!(err.source().is_none());

        let mut bad_utf8 = Cursor::new(b"\xff\xfe");
        let err = read_bounded_to_string(&mut bad_utf8, 10).unwrap_err();
        assert!(matches!(err, BoundedReadError::InvalidUtf8));
        assert!(err.to_string().contains("UTF-8"));
        assert!(err.source().is_none());

        let mut bad_utf8_z = Cursor::new(b"\xff\xfe");
        let err = read_bounded_to_zeroizing_string(&mut bad_utf8_z, 10).unwrap_err();
        assert!(matches!(err, BoundedReadError::InvalidUtf8));

        let mut failing = FailingReader;
        let err = read_bounded_to_string(&mut failing, 10).unwrap_err();
        assert!(matches!(err, BoundedReadError::Io(_)));
        assert!(err.to_string().contains("broken"));
        assert!(err.source().is_some());
    }

    #[test]
    fn create_unique_sibling_retries_on_collision_and_fails_when_exhausted() {
        let tmp = TempDir::new().expect("tempdir");
        let existing = tmp.path().join("taken");
        fs::write(&existing, "x").expect("write taken");

        let mut attempts = 0usize;
        let (path, _file) = create_unique_sibling(tmp.path(), &mut |p| {
            attempts += 1;
            if attempts == 1 {
                p.join("taken")
            } else {
                p.join("free")
            }
        })
        .expect("succeeds on second attempt");
        assert_eq!(path, tmp.path().join("free"));

        let err = create_unique_sibling(tmp.path(), &mut |p| p.join("taken")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn write_or_cleanup_removes_partial_file_on_error() {
        let tmp = TempDir::new().expect("tempdir");
        let partial = tmp.path().join("partial.bin");
        fs::write(&partial, "half").expect("write partial");

        let err = write_or_cleanup(&partial, b"data", (), |(), _| {
            Err(io::Error::other("disk full"))
        })
        .unwrap_err();
        assert!(err.to_string().contains("disk full"));
        assert!(!partial.exists(), "partial file must be removed");
    }

    #[test]
    fn parent_dir_handles_bare_and_nested_paths() {
        assert_eq!(parent_dir(Path::new("secret.txt")), Path::new("."));
        assert_eq!(
            parent_dir(Path::new("/tmp/a/secret.txt")),
            Path::new("/tmp/a")
        );
    }
}
