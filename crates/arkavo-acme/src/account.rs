//! The account credentials file.
//!
//! The format is this crate's own, so the code that signs account requests can
//! change without changing the file.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::files;

const VERSION: u32 = 1;
const MAX_ACCOUNT_FILE_BYTES: u64 = 64 * 1024;
/// JWS algorithm of the account key this increment creates (RFC 7518 ES256).
pub(crate) const ES256: &str = "ES256";

/// What the account file holds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredAccount {
    version: u32,
    /// Directory URL the account was created at.
    pub(crate) directory: String,
    /// Account URL (the JWS `kid`).
    pub(crate) account_url: String,
    /// JWS algorithm of the account key.
    pub(crate) key_algorithm: String,
    /// Account private key: PKCS#8 DER, base64url without padding.
    key_pkcs8: String,
}

impl StoredAccount {
    pub(crate) fn new(directory: &str, account_url: &str, key_pkcs8_der: &[u8]) -> Self {
        Self {
            version: VERSION,
            directory: directory.to_owned(),
            account_url: account_url.to_owned(),
            key_algorithm: ES256.to_owned(),
            key_pkcs8: URL_SAFE_NO_PAD.encode(key_pkcs8_der),
        }
    }

    /// The account private key as PKCS#8 DER.
    pub(crate) fn key_pkcs8_der(&self, path: &Path) -> Result<Vec<u8>, Error> {
        URL_SAFE_NO_PAD
            .decode(&self.key_pkcs8)
            .map_err(|_| account_error(path, "key_pkcs8 is not base64url".into()))
    }

    /// Reads the account for `directory`. `None` when the file does not exist.
    ///
    /// An account created at another directory URL is an error, not a reason to
    /// create a second account or to send this key to a different server.
    pub(crate) fn load(path: &Path, directory: &str) -> Result<Option<Self>, Error> {
        if !files::check_target(path)? {
            return Ok(None);
        }
        let bytes = files::read_private(path, MAX_ACCOUNT_FILE_BYTES)?;
        let stored: Self = serde_json::from_slice(&bytes)
            .map_err(|err| account_error(path, format!("not a valid account file: {err}")))?;
        if stored.version != VERSION {
            return Err(account_error(
                path,
                format!("unsupported version {}", stored.version),
            ));
        }
        if stored.key_algorithm != ES256 {
            return Err(account_error(
                path,
                format!("unsupported key algorithm {}", stored.key_algorithm),
            ));
        }
        if stored.directory != directory {
            return Err(account_error(
                path,
                format!(
                    "belongs to {}, not {directory}; use another --account-file for this server",
                    stored.directory
                ),
            ));
        }
        Ok(Some(stored))
    }

    /// Writes the file with mode 0600, in one step.
    pub(crate) fn save(&self, path: &Path) -> Result<(), Error> {
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| account_error(path, format!("encoding: {err}")))?;
        bytes.push(b'\n');
        files::write_atomic(path, &bytes, files::PRIVATE_MODE)
    }
}

fn account_error(path: &Path, reason: String) -> Error {
    Error::Account {
        path: path.to_path_buf(),
        reason,
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::StoredAccount;
    use crate::error::Error;

    const DIRECTORY: &str = "https://ra.example.test/acme/directory";
    const ACCOUNT: &str = "https://ra.example.test/acme/acct/1";

    fn reason(result: Result<Option<StoredAccount>, Error>) -> String {
        match result {
            Err(Error::Account { reason, .. }) => reason,
            Err(other) => panic!("unexpected error {other}"),
            Ok(_) => panic!("expected an error"),
        }
    }

    #[test]
    fn round_trip_with_mode_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("account.json");
        assert!(
            StoredAccount::load(&path, DIRECTORY)
                .expect("load")
                .is_none()
        );
        StoredAccount::new(DIRECTORY, ACCOUNT, &[1, 2, 3])
            .save(&path)
            .expect("save");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        let loaded = StoredAccount::load(&path, DIRECTORY)
            .expect("load")
            .expect("present");
        assert_eq!(loaded.account_url, ACCOUNT);
        assert_eq!(loaded.directory, DIRECTORY);
        assert_eq!(loaded.key_algorithm, "ES256");
        assert_eq!(loaded.key_pkcs8_der(&path).expect("key"), [1, 2, 3]);
    }

    #[test]
    fn another_directory_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("account.json");
        StoredAccount::new(DIRECTORY, ACCOUNT, &[1])
            .save(&path)
            .expect("save");
        let text = reason(StoredAccount::load(
            &path,
            "https://other.example.test/directory",
        ));
        assert!(text.contains("belongs to https://ra.example.test/acme/directory"));
    }

    #[test]
    fn readable_by_others_or_symlinked_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("account.json");
        StoredAccount::new(DIRECTORY, ACCOUNT, &[1])
            .save(&path)
            .expect("save");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(matches!(
            StoredAccount::load(&path, DIRECTORY),
            Err(Error::UnsafeFile { reason, .. }) if reason == "mode must be 0600"
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(matches!(
            StoredAccount::load(&link, DIRECTORY),
            Err(Error::UnsafeFile { reason, .. }) if reason == "is a symbolic link"
        ));
    }

    #[test]
    fn malformed_unknown_version_and_unknown_algorithm_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("account.json");
        let write = |text: &str| {
            crate::files::write_atomic(&path, text.as_bytes(), 0o600).expect("write");
        };
        write("{");
        assert!(reason(StoredAccount::load(&path, DIRECTORY)).contains("not a valid account file"));
        let good = serde_json::json!({
            "version": 1, "directory": DIRECTORY, "account_url": ACCOUNT,
            "key_algorithm": "ES256", "key_pkcs8": "AQ",
        });
        let mut version = good.clone();
        version["version"] = 2.into();
        write(&version.to_string());
        assert_eq!(
            reason(StoredAccount::load(&path, DIRECTORY)),
            "unsupported version 2"
        );
        let mut algorithm = good.clone();
        algorithm["key_algorithm"] = "ML-DSA-44".into();
        write(&algorithm.to_string());
        assert_eq!(
            reason(StoredAccount::load(&path, DIRECTORY)),
            "unsupported key algorithm ML-DSA-44"
        );
        let mut extra = good.clone();
        extra["surprise"] = true.into();
        write(&extra.to_string());
        assert!(reason(StoredAccount::load(&path, DIRECTORY)).contains("not a valid account file"));
        write(&good.to_string());
        assert!(
            StoredAccount::load(&path, DIRECTORY)
                .expect("load")
                .is_some()
        );
    }
}
