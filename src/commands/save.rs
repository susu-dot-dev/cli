//! Library logic for `susu save`.
//!
//! Validates a recipient public key and sealed secret blob, persists the blob
//! under the key store's managed `blobs/` directory, and returns an opaque
//! [`BlobId`] (`susu:blob:<KeyId>`).

use std::fmt;

use crate::cli::SaveArgs;
use crate::keystore::{BlobId, BlobWriter, KeyId, KeyStoreError};
use crate::seal::{PublicKey, SealError, SealedSecret};

/// Errors returned by [`run_save`].
#[derive(Debug)]
#[non_exhaustive]
pub enum SaveError {
    /// No sealed secret was provided on the command line or stdin.
    EmptyInput,
    /// The recipient public key could not be decoded.
    InvalidPublicKey(SealError),
    /// The sealed secret blob could not be parsed.
    InvalidSealed(SealError),
    /// Storing the sealed blob in the key store failed.
    KeyStore(KeyStoreError),
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("no sealed secret provided"),
            Self::InvalidPublicKey(err) => write!(f, "invalid recipient public key: {err}"),
            Self::InvalidSealed(err) => write!(f, "invalid sealed secret: {err}"),
            Self::KeyStore(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SaveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPublicKey(err) | Self::InvalidSealed(err) => Some(err),
            Self::KeyStore(err) => Some(err),
            Self::EmptyInput => None,
        }
    }
}

/// Validates `args` (reading stdin when `args.sealed` is `None`) and saves the sealed
/// blob against the active ephemeral key for `args.public_key`.
///
/// # Errors
///
/// Returns [`SaveError`] if the public key or sealed secret is invalid, the input is
/// empty, no active key exists, or a blob is already saved for that key.
pub fn run_save(
    args: &SaveArgs,
    store: &dyn BlobWriter,
    stdin_text: Option<&str>,
) -> Result<BlobId, SaveError> {
    let public_key =
        PublicKey::decode_recipient(args.public_key.trim()).map_err(SaveError::InvalidPublicKey)?;

    let raw_sealed = args
        .sealed
        .as_deref()
        .map_or_else(|| stdin_text.map_or("", str::trim), str::trim);
    if raw_sealed.is_empty() {
        return Err(SaveError::EmptyInput);
    }

    let _ = SealedSecret::parse(raw_sealed).map_err(SaveError::InvalidSealed)?;
    let key_id = KeyId::from_public_key(&public_key);
    store
        .save_blob(&key_id, raw_sealed)
        .map_err(SaveError::KeyStore)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::error::Error as _;

    use crate::seal::{PrivateKey, seal};

    use super::*;

    struct FakeBlobWriter {
        saved: RefCell<Vec<(KeyId, String)>>,
        fail_save: bool,
    }

    impl FakeBlobWriter {
        fn ok() -> Self {
            Self {
                saved: RefCell::new(Vec::new()),
                fail_save: false,
            }
        }

        fn failing() -> Self {
            Self {
                saved: RefCell::new(Vec::new()),
                fail_save: true,
            }
        }
    }

    impl BlobWriter for FakeBlobWriter {
        fn save_blob(&self, key_id: &KeyId, sealed: &str) -> Result<BlobId, KeyStoreError> {
            if self.fail_save {
                return Err(KeyStoreError::KeyNotFound(key_id.clone()));
            }
            self.saved
                .borrow_mut()
                .push((key_id.clone(), sealed.to_owned()));
            Ok(BlobId::from_key_id(key_id.clone()))
        }
    }

    #[test]
    fn save_validates_trims_and_stores_from_arg_or_stdin() {
        let (_sk, pk) = PrivateKey::generate();
        let pub_str = pk.encode_recipient();
        let sealed = seal(&pk, b"secret").expect("seal");

        let store = FakeBlobWriter::ok();
        let blob_id = run_save(
            &SaveArgs {
                public_key: format!("  {pub_str}\n"),
                sealed: Some(format!("  {sealed}  ")),
            },
            &store,
            None,
        )
        .expect("save from arg");
        assert_eq!(blob_id.to_string(), format!("susu:blob:{pub_str}"));
        assert_eq!(store.saved.borrow()[0].1, sealed);

        let store2 = FakeBlobWriter::ok();
        let blob_id2 = run_save(
            &SaveArgs {
                public_key: pub_str.clone(),
                sealed: None,
            },
            &store2,
            Some(&format!("\n{sealed}\n")),
        )
        .expect("save from stdin");
        assert_eq!(blob_id2.to_string(), format!("susu:blob:{pub_str}"));
        assert_eq!(store2.saved.borrow()[0].1, sealed);
    }

    #[test]
    fn save_rejects_invalid_inputs_table() {
        struct Case {
            name: &'static str,
            public_key: String,
            sealed: Option<String>,
            stdin: Option<&'static str>,
            expected_substr: &'static str,
            expect_source: bool,
        }

        let (_sk, pk) = PrivateKey::generate();
        let pub_str = pk.encode_recipient();
        let sealed = seal(&pk, b"secret").expect("seal");

        let cases = [
            Case {
                name: "invalid_pubkey",
                public_key: "bad-pub".to_owned(),
                sealed: Some(sealed.clone()),
                stdin: None,
                expected_substr: "invalid recipient public key",
                expect_source: true,
            },
            Case {
                name: "empty_pubkey",
                public_key: String::new(),
                sealed: Some(sealed),
                stdin: None,
                expected_substr: "invalid recipient public key",
                expect_source: true,
            },
            Case {
                name: "whitespace_only_stdin",
                public_key: pub_str.clone(),
                sealed: None,
                stdin: Some("   \n"),
                expected_substr: "no sealed secret provided",
                expect_source: false,
            },
            Case {
                name: "missing_stdin_and_arg",
                public_key: pub_str.clone(),
                sealed: None,
                stdin: None,
                expected_substr: "no sealed secret provided",
                expect_source: false,
            },
            Case {
                name: "whitespace_only_arg",
                public_key: pub_str.clone(),
                sealed: Some("  \t  ".to_owned()),
                stdin: None,
                expected_substr: "no sealed secret provided",
                expect_source: false,
            },
            Case {
                name: "malformed_sealed_arg",
                public_key: pub_str.clone(),
                sealed: Some("not-base64!".to_owned()),
                stdin: None,
                expected_substr: "invalid sealed secret",
                expect_source: true,
            },
            Case {
                name: "blob_id_rejected_as_sealed",
                public_key: pub_str.clone(),
                sealed: Some(format!("susu:blob:{pub_str}")),
                stdin: None,
                expected_substr: "invalid sealed secret",
                expect_source: true,
            },
        ];

        for case in cases {
            let store = FakeBlobWriter::ok();
            let err = run_save(
                &SaveArgs {
                    public_key: case.public_key,
                    sealed: case.sealed,
                },
                &store,
                case.stdin,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains(case.expected_substr),
                "case '{}': expected '{}' in '{err}'",
                case.name,
                case.expected_substr
            );
            assert_eq!(
                err.source().is_some(),
                case.expect_source,
                "case '{}'",
                case.name
            );
            assert!(
                store.saved.borrow().is_empty(),
                "case '{}': failed save must not write to store",
                case.name
            );
        }
    }

    #[test]
    fn save_propagates_store_error() {
        let (_sk, pk) = PrivateKey::generate();
        let pub_str = pk.encode_recipient();
        let sealed = seal(&pk, b"secret").expect("seal");

        let err = run_save(
            &SaveArgs {
                public_key: pub_str,
                sealed: Some(sealed),
            },
            &FakeBlobWriter::failing(),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SaveError::KeyStore(KeyStoreError::KeyNotFound(_))
        ));
        assert!(err.source().is_some());
        assert!(err.to_string().contains("no active ephemeral key"));
    }
}
