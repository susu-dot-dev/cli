//! Library logic for `susu keygen`.

use std::fmt;

use crate::keystore::{KeyStoreError, KeyWriter};
use crate::seal::PrivateKey;

/// Errors returned by [`run_keygen`].
#[derive(Debug)]
#[non_exhaustive]
pub enum KeygenError {
    /// Storing the generated ephemeral private key failed.
    Store(KeyStoreError),
}

impl fmt::Display for KeygenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for KeygenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
        }
    }
}

/// Generates a fresh ephemeral X25519 key pair, persists the private key in `store`,
/// and returns the 44-character `authsu` base64url recipient public key.
///
/// # Errors
///
/// Returns [`KeygenError::Store`] if the private key cannot be saved.
pub fn run_keygen(store: &dyn KeyWriter) -> Result<String, KeygenError> {
    let (private_key, public_key) = PrivateKey::generate();
    store
        .store(&public_key, &private_key)
        .map_err(KeygenError::Store)?;
    Ok(public_key.encode_recipient())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::error::Error as _;
    use std::io;
    use std::path::PathBuf;

    use crate::keystore::KeyId;
    use crate::seal::PublicKey;

    use super::*;

    struct FakeKeyWriter {
        stored: RefCell<Vec<(String, PublicKey)>>,
        fail_store: bool,
    }

    impl FakeKeyWriter {
        fn ok() -> Self {
            Self {
                stored: RefCell::new(Vec::new()),
                fail_store: false,
            }
        }

        fn failing() -> Self {
            Self {
                stored: RefCell::new(Vec::new()),
                fail_store: true,
            }
        }
    }

    impl KeyWriter for FakeKeyWriter {
        fn store(&self, public_key: &PublicKey, key: &PrivateKey) -> Result<KeyId, KeyStoreError> {
            if self.fail_store {
                return Err(KeyStoreError::Io {
                    context: "disk full",
                    path: PathBuf::from("/fake/key.pem"),
                    source: io::Error::other("no space left"),
                });
            }
            let encoded = public_key.encode_recipient();
            assert_eq!(key.public_key(), *public_key);
            self.stored.borrow_mut().push((encoded, public_key.clone()));
            Ok(KeyId::from_public_key(public_key))
        }
    }

    #[test]
    fn keygen_stores_private_key_and_returns_valid_recipient() {
        let store = FakeKeyWriter::ok();
        let recipient = run_keygen(&store).expect("keygen succeeds");

        assert_eq!(recipient.len(), 44);
        let decoded = PublicKey::decode_recipient(&recipient).expect("valid recipient");
        let stored = store.stored.borrow();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].0, recipient);
        assert_eq!(stored[0].1, decoded);
    }

    #[test]
    fn keygen_propagates_store_error() {
        let store = FakeKeyWriter::failing();
        let err = run_keygen(&store).unwrap_err();
        assert!(err.to_string().contains("disk full"));
        assert!(err.source().is_some());
        assert_ne!(format!("{err:?}"), "");
    }
}
