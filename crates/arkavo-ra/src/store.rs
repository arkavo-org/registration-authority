//! SQLite state for accounts, orders, authorizations, challenges, and nonces.
//!
//! The database file, and its WAL and shared-memory files, are mode `0600` and
//! symlinks are refused. Newly created parent directories are mode `0700`.
//! `orders.profile` is the CA wire name. `orders.serial` is the CA-reported
//! serial because the returned PEM is not parsed. Challenge tokens are stored
//! and are not written to tracing.

use std::collections::{HashMap, VecDeque};
use std::fs::{OpenOptions, Permissions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use crate::ari::AriCertId;
use crate::util::try_unix_now_i64;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    jwk_thumbprint TEXT NOT NULL UNIQUE,
    jwk_json TEXT NOT NULL,
    status TEXT NOT NULL,
    contacts_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    status TEXT NOT NULL,
    profile TEXT NOT NULL,
    identifiers_json TEXT NOT NULL,
    csr_der BLOB,
    issuance_id TEXT,
    certificate_pem TEXT,
    landmark_certificate_pem TEXT,
    serial TEXT,
    not_before INTEGER,
    not_after INTEGER,
    expires INTEGER NOT NULL,
    error_type TEXT,
    error_detail TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS orders_account_created ON orders(account_id, created_at);
CREATE TABLE IF NOT EXISTS authorizations (
    id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES orders(id),
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    status TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY,
    authz_id TEXT NOT NULL REFERENCES authorizations(id),
    type TEXT NOT NULL,
    token TEXT NOT NULL,
    status TEXT NOT NULL,
    validated_at INTEGER,
    error_type TEXT,
    error_detail TEXT
);
CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nonces_expires ON nonces(expires);
CREATE TABLE IF NOT EXISTS ca_calls (
    id INTEGER PRIMARY KEY,
    order_id TEXT,
    request_sha256 TEXT NOT NULL,
    issuance_id TEXT,
    http_status INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ca_calls_created ON ca_calls(created_at);
CREATE TABLE IF NOT EXISTS issued_certificates (
    cert_id TEXT PRIMARY KEY,
    issuer_aki BLOB NOT NULL,
    serial_der BLOB NOT NULL,
    order_id TEXT NOT NULL UNIQUE REFERENCES orders(id),
    account_id TEXT NOT NULL REFERENCES accounts(id),
    not_before INTEGER NOT NULL,
    not_after INTEGER NOT NULL,
    UNIQUE(issuer_aki, serial_der)
);
CREATE TABLE IF NOT EXISTS order_replaces (
    order_id TEXT PRIMARY KEY REFERENCES orders(id),
    cert_id TEXT NOT NULL REFERENCES issued_certificates(cert_id)
);
CREATE INDEX IF NOT EXISTS order_replaces_cert ON order_replaces(cert_id);
";

const ORDER_TTL: i64 = 7 * 24 * 60 * 60;
const NONCE_TTL: i64 = 60 * 60;
const NONCE_CLOCK_SKEW: i64 = 5;
const ORDER_WINDOW: i64 = 60 * 60;
const ORDER_LIMIT: i64 = 10;
const DEFAULT_MAX_NONCES: usize = 100_000;
const MAX_RETIRED_NONCE_GENS: usize = 2;
const NONCE_BYTES_LEN: usize = 8 + 16 + 16;

struct NonceGeneration {
    key: hmac::Key,
    spent: HashMap<[u8; 16], i64>,
    max_expires: i64,
}

impl NonceGeneration {
    fn new() -> Result<Self, StoreError> {
        Ok(Self {
            key: random_hmac_key()?,
            spent: HashMap::new(),
            max_expires: 0,
        })
    }
}

struct NonceState {
    active: NonceGeneration,
    retired: VecDeque<NonceGeneration>,
    max_spent: usize,
}

impl NonceState {
    fn new(max_spent: usize) -> Result<Self, StoreError> {
        Ok(Self {
            active: NonceGeneration::new()?,
            retired: VecDeque::new(),
            max_spent: max_spent.max(1),
        })
    }
}

fn random_hmac_key() -> Result<hmac::Key, StoreError> {
    let mut secret = [0u8; 32];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| StoreError::Rng)?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &secret))
}

const EXPIRED_ORDER_ERROR: &str = "urn:ietf:params:acme:error:orderNotReady";
const EXPIRED_AUTHZ_ERROR: &str = "urn:ietf:params:acme:error:unauthorized";

const ORDER_COLS: &str = "o.id, o.account_id, o.status, o.profile, o.identifiers_json, o.csr_der, o.issuance_id, o.certificate_pem, o.landmark_certificate_pem, o.serial, o.not_before, o.not_after, o.expires, o.error_type, o.error_detail, o.created_at, r.cert_id";

/// Failure opening or updating the database.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite returned an error.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    /// The connection mutex was poisoned.
    #[error("storage lock poisoned")]
    Poison,
    /// The database file could not be created or locked down.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The process RNG failed.
    #[error("randomness failed")]
    Rng,
    /// The system clock is unavailable or before the Unix epoch.
    #[error("system clock unavailable")]
    Clock,
    /// A stored JSON value could not be read back.
    #[error("stored record is unreadable")]
    Data,
    /// SQLite WAL checkpoint could not complete because another reader held a lock.
    #[error("WAL checkpoint busy")]
    WalBusy,
}

/// Opened registration-authority database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
    nonces: Arc<Mutex<NonceState>>,
}

/// Account row.
#[derive(Clone, Debug)]
pub struct AccountRow {
    /// ACME account id (URL path segment).
    pub id: String,
    /// RFC 7638 / RFC 9964 thumbprint, base64url.
    pub thumbprint: String,
    /// Canonical public JWK JSON.
    pub jwk_json: String,
    /// `valid` or `deactivated`.
    pub status: String,
    /// JSON array of contact URIs.
    pub contacts_json: String,
    /// Unix seconds.
    pub created_at: i64,
}

/// Order row. `profile` is `mtc-tls-server`.
#[derive(Clone, Debug)]
pub struct OrderRow {
    /// Order id.
    pub id: String,
    /// Owning account id.
    pub account_id: String,
    /// ACME order status.
    pub status: String,
    /// CA wire profile name.
    pub profile: String,
    /// JSON array of lower-case DNS names.
    pub identifiers_json: String,
    /// PKCS#10 DER saved at finalize.
    pub csr_der: Option<Vec<u8>>,
    /// CA issuance handle.
    pub issuance_id: Option<String>,
    /// PEM returned by the CA.
    pub certificate_pem: Option<String>,
    /// Landmark-relative PEM returned by the CA once a covering landmark exists.
    pub landmark_certificate_pem: Option<String>,
    /// CA serial (`0x` hex), not parsed from the PEM.
    pub serial: Option<String>,
    /// Certificate notBefore, Unix seconds.
    pub not_before: Option<i64>,
    /// Certificate notAfter, Unix seconds.
    pub not_after: Option<i64>,
    /// Order expiry, Unix seconds.
    pub expires: i64,
    /// ACME problem type when invalid.
    pub error_type: Option<String>,
    /// ACME problem detail when invalid.
    pub error_detail: Option<String>,
    /// Insertion time, Unix seconds. Counts toward the rolling hour limit.
    pub created_at: i64,
    /// Optional `RFC 9773` §5 predecessor `certID` replaced by this order.
    pub replaces: Option<String>,
}

/// Issued certificate data recorded when an order transitions to `valid`.
pub struct IssuedOrderCert<'a> {
    /// Standalone MTC certificate PEM.
    pub pem: &'a str,
    /// Optional landmark-relative MTC PEM if already available from the CA.
    pub landmark_pem: Option<&'a str>,
    /// CA serial (`0x`-prefixed hex).
    pub serial: &'a str,
    /// Certificate `notBefore`, Unix seconds.
    pub not_before: Option<u64>,
    /// Certificate `notAfter`, Unix seconds.
    pub not_after: Option<u64>,
    /// Extracted `RFC 9773` ARI identifier (`(issuer_aki, serial_der)`).
    pub ari_id: Option<&'a AriCertId>,
}

/// Issued certificate ARI metadata keyed by `(issuer_aki, serial_der)`.
///
/// Never indexes full outer `Certificate` DER (`PLANTS-09` §12.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCertRow {
    /// Canonical `RFC 9773` §4.1 `certID`.
    pub cert_id: String,
    /// Raw `AKI.keyIdentifier` octets.
    pub issuer_aki: Vec<u8>,
    /// Minimal positive DER `INTEGER` value octets of `serialNumber`.
    pub serial_der: Vec<u8>,
    /// Originating order id.
    pub order_id: String,
    /// Owning account id.
    pub account_id: String,
    /// Certificate `notBefore`, Unix seconds.
    pub not_before: i64,
    /// Certificate `notAfter`, Unix seconds.
    pub not_after: i64,
}

impl OrderRow {
    /// DNS names stored for this order.
    ///
    /// # Errors
    /// Returns [`StoreError::Data`] when `identifiers_json` is not a string array.
    pub fn names(&self) -> Result<Vec<String>, StoreError> {
        serde_json::from_str(&self.identifiers_json).map_err(|_| StoreError::Data)
    }
}

/// One challenge belonging to an authorization (`http-01`, `dns-01`, or `tls-alpn-01`).
pub struct ChallengeSummary {
    /// Challenge id.
    pub id: String,
    /// Challenge type (`http-01`, `dns-01`, `tls-alpn-01`).
    pub kind: String,
    /// Challenge status.
    pub status: String,
    /// Challenge token. Not safe to log.
    pub token: String,
    /// Validation time, Unix seconds.
    pub validated_at: Option<i64>,
    /// Challenge problem type.
    pub error_type: Option<String>,
    /// Challenge problem detail.
    pub error_detail: Option<String>,
}

impl std::fmt::Debug for ChallengeSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeSummary")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// One authorization and its challenges (`http-01`, `dns-01`, `tls-alpn-01`).
pub struct AuthzView {
    /// Authorization id.
    pub id: String,
    /// Lower-case DNS name.
    pub name: String,
    /// Authorization status.
    pub status: String,
    /// Authorization expiry, Unix seconds.
    pub expires: i64,
    /// Order id.
    pub order_id: String,
    /// Order expiry, Unix seconds.
    pub order_expires: i64,
    /// Account id.
    pub account_id: String,
    /// Challenges offered for this authorization (`http-01` first).
    pub challenges: Vec<ChallengeSummary>,
}

impl std::fmt::Debug for AuthzView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthzView")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("status", &self.status)
            .field("challenge_count", &self.challenges.len())
            .finish_non_exhaustive()
    }
}

/// Challenge joined to its authorization and order.
pub struct ChallengeView {
    /// Challenge id.
    pub challenge_id: String,
    /// Challenge type (`http-01`, `dns-01`, `tls-alpn-01`).
    pub challenge_type: String,
    /// Challenge token. Not safe to log.
    pub token: String,
    /// Challenge status.
    pub challenge_status: String,
    /// Validation time.
    pub validated_at: Option<i64>,
    /// Problem type.
    pub error_type: Option<String>,
    /// Problem detail.
    pub error_detail: Option<String>,
    /// Authorization id.
    pub authz_id: String,
    /// Authorization status.
    pub authz_status: String,
    /// Authorization expiry, Unix seconds.
    pub authz_expires: i64,
    /// DNS name.
    pub name: String,
    /// Order id.
    pub order_id: String,
    /// Order status.
    pub order_status: String,
    /// Order expiry, Unix seconds.
    pub order_expires: i64,
    /// Account id.
    pub account_id: String,
}

impl std::fmt::Debug for ChallengeView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeView")
            .field("challenge_id", &self.challenge_id)
            .field("challenge_type", &self.challenge_type)
            .field("authz_id", &self.authz_id)
            .field("name", &self.name)
            .field("challenge_status", &self.challenge_status)
            .finish_non_exhaustive()
    }
}

/// A DNS name, the DCV method that validated it, and when validation succeeded.
#[derive(Clone, Debug)]
pub struct ValidatedName {
    /// Lower-case DNS name.
    pub value: String,
    /// Validation method (`http-01`, `dns-01`, `tls-alpn-01`).
    pub method: String,
    /// Unix seconds.
    pub validated_at: i64,
}

/// Result of inserting an order inside the rate-limit transaction.
pub enum InsertOrder {
    /// The order, authorizations, and challenges were inserted.
    Created(CreatedOrder),
    /// The account already has 10 orders in the rolling hour.
    RateLimited,
    /// `replaces` referenced an unknown certificate.
    ReplacesNotFound,
    /// `replaces` referenced a certificate owned by another account.
    ReplacesUnauthorized,
    /// `replaces` certificate shares no DNS identifier with the new order.
    ReplacesMismatch,
    /// `replaces` certificate is already replaced by another non-invalid order (`RFC 9773` §5).
    AlreadyReplaced,
}

/// Ids allocated for a new order.
pub struct CreatedOrder {
    /// Order id.
    pub id: String,
    /// Expiry, Unix seconds.
    pub expires: i64,
    /// Authorization ids, one per DNS name.
    pub authz_ids: Vec<String>,
}

/// How a challenge attempt ended.
pub enum ChallengeMark {
    /// The key authorization matched.
    Valid { at: i64 },
    /// Validation failed. `error_type` is an ACME problem type.
    Invalid { error_type: String, detail: String },
}

/// Outcome of an atomic account key change.
pub enum KeyChangeOutcome {
    /// The account key was replaced.
    Updated,
    /// Another account already holds the requested new key.
    Conflict { existing_account_id: String },
    /// The old key is no longer the account key, or the account is not `valid`.
    Stale,
}

/// Outcome of atomically claiming a `pending` challenge for validation.
pub enum ClaimChallenge {
    /// Challenge transitioned `pending -> processing` and caller owns validation.
    Claimed(ChallengeView),
    /// Challenge and authorization are already `valid`.
    AlreadyValid(ChallengeView),
    /// Another request is already validating this challenge (`status = processing`).
    AlreadyProcessing(ChallengeView),
    /// Challenge/authorization/order had expired and was marked `invalid`.
    Expired,
    /// Challenge/authorization/order is not in `pending` state.
    NotPending,
}

/// Outcome of atomically claiming a `ready` order for finalization.
pub enum ClaimFinalize {
    /// Order transitioned `ready -> processing`, CSR saved, and validated names returned.
    Claimed(Vec<ValidatedName>),
    /// Order or one of its authorizations had expired and was marked `invalid`.
    Expired,
    /// Order was not in `ready` state (e.g., concurrent finalize already claimed it).
    NotReady(String),
    /// Retry after a transient CA transport error presented a different CSR than the
    /// one already submitted under this order's `request_id`.
    CsrMismatch,
}

impl Store {
    /// Opens or creates the database, refuses symlinks, enforces `0o700` on newly
    /// created parent directories and `0o600` on DB/WAL/SHM files, enables WAL,
    /// and applies the schema.
    ///
    /// # Errors
    /// Returns an error on symlink, permission, I/O, or SQLite failures.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_private_dir_all(parent)?;
        }
        precreate_private(path)?;
        // Pre-create SQLite WAL sidecar files with mode 0600 before enabling
        // WAL mode so they are never transiently created with a wider umask.
        for suffix in ["-wal", "-shm"] {
            precreate_private(&sibling(path, suffix))?;
        }
        restrict_private(path)?;
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Data);
        }
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        ensure_orders_column(&conn, "landmark_certificate_pem", "TEXT")?;
        // Reset any challenges left in `processing` by an abrupt prior process exit.
        conn.execute(
            "UPDATE challenges SET status = 'pending' WHERE status = 'processing'",
            [],
        )?;
        let nonces = Arc::new(Mutex::new(NonceState::new(DEFAULT_MAX_NONCES)?));
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_path_buf(),
            nonces,
        };
        store.restrict()?;
        Ok(store)
    }

    /// Runs a blocking SQLite operation on Tokio's blocking thread pool so async
    /// worker threads are not stalled on the database mutex or disk I/O.
    pub(crate) async fn blocking<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let store = self.clone();
        tokio::task::spawn_blocking(move || f(&store))
            .await
            .map_err(|_| StoreError::Poison)?
    }

    #[cfg(test)]
    pub(crate) fn with_max_nonces(self, cap: usize) -> Self {
        if let Ok(mut guard) = self.nonces.lock() {
            guard.max_spent = cap.max(1);
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn nonce_count(&self) -> Result<i64, StoreError> {
        let guard = self.nonces.lock().map_err(|_| StoreError::Poison)?;
        let total = guard
            .active
            .spent
            .len()
            .saturating_add(guard.retired.iter().map(|g| g.spent.len()).sum());
        Ok(i64::try_from(total).unwrap_or(i64::MAX))
    }

    #[cfg(test)]
    pub(crate) fn set_order_expires_for_test(
        &self,
        order_id: &str,
        expires: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET expires = ?1 WHERE id = ?2",
            params![expires, order_id],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_authz_expires_for_test(
        &self,
        authz_id: &str,
        expires: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE authorizations SET expires = ?1 WHERE id = ?2",
            params![expires, authz_id],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_order_not_after_for_test(
        &self,
        order_id: &str,
        not_after: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET not_after = ?1 WHERE id = ?2",
            params![not_after, order_id],
        )?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::Poison)
    }

    fn restrict(&self) -> Result<(), StoreError> {
        restrict_private(&self.path)?;
        Ok(())
    }

    /// Lightweight readiness check verifying SQLite is reachable and responsive.
    ///
    /// # Errors
    /// Returns an error if the database lock is poisoned or SQLite fails.
    pub fn check_ready(&self) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let one: i64 = conn.query_row("SELECT 1", [], |row| row.get(0))?;
        if one != 1 {
            return Err(StoreError::Data);
        }
        Ok(())
    }

    /// Flushes and truncates the SQLite WAL cleanly during graceful shutdown.
    ///
    /// # Errors
    /// Returns an error if the database lock is poisoned, checkpointing fails,
    /// or file permissions cannot be verified.
    pub fn checkpoint_wal(&self) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let (busy, _log_frames, _checkpointed): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        drop(conn);
        self.restrict()?;
        if busy != 0 {
            return Err(StoreError::WalBusy);
        }
        Ok(())
    }

    /// Mints a fresh HMAC-authenticated nonce without touching SQLite or disk.
    ///
    /// Issuing nonces is lock-free with respect to the SQLite connection and
    /// never evicts live nonces under unauthenticated `new-nonce` floods.
    ///
    /// # Errors
    /// Returns an error when the clock, RNG, or nonce state lock fails.
    pub fn issue_nonce(&self) -> Result<String, StoreError> {
        let now = now_i64()?;
        let expires_i64 = now.saturating_add(NONCE_TTL);
        let expires = u64::try_from(expires_i64).map_err(|_| StoreError::Clock)?;
        let mut id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| StoreError::Rng)?;
        let mut msg = [0u8; 24];
        msg[..8].copy_from_slice(&expires.to_be_bytes());
        msg[8..].copy_from_slice(&id);
        let tag = {
            let mut guard = self.nonces.lock().map_err(|_| StoreError::Poison)?;
            guard.active.max_expires = guard.active.max_expires.max(expires_i64);
            hmac::sign(&guard.active.key, &msg)
        };
        let mut raw = [0u8; NONCE_BYTES_LEN];
        raw[..24].copy_from_slice(&msg);
        raw[24..].copy_from_slice(&tag.as_ref()[..16]);
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    /// Verifies and single-use consumes an HMAC-authenticated nonce without
    /// writing to SQLite.
    ///
    /// Because the HMAC key is process-ephemeral, process restarts automatically
    /// invalidate all prior nonces. When the active generation's spent set
    /// reaches `max_spent`, the active `(key, spent)` generation is retired
    /// into a bounded queue (`MAX_RETIRED_NONCE_GENS`) while a fresh active key
    /// is installed. Outstanding live nonces held by other clients therefore
    /// remain valid across rotations without weakening single-use replay
    /// protection or allowing unbounded memory growth.
    ///
    /// # Errors
    /// Returns an error when the clock, RNG, or nonce state lock fails.
    /// `Ok(false)` is an unknown, forged, expired, or replayed nonce.
    pub fn consume_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let now = now_i64()?;
        let Ok(raw) = URL_SAFE_NO_PAD.decode(nonce.as_bytes()) else {
            return Ok(false);
        };
        if raw.len() != NONCE_BYTES_LEN {
            return Ok(false);
        }
        let mut exp_bytes = [0u8; 8];
        exp_bytes.copy_from_slice(&raw[..8]);
        let Ok(expires) = i64::try_from(u64::from_be_bytes(exp_bytes)) else {
            return Ok(false);
        };
        if expires <= now || expires > now.saturating_add(NONCE_TTL + NONCE_CLOCK_SKEW) {
            return Ok(false);
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&raw[8..24]);
        let presented_tag = &raw[24..40];

        let mut guard = self.nonces.lock().map_err(|_| StoreError::Poison)?;
        guard.retired.retain(|entry| entry.max_expires > now);

        let active_tag = hmac::sign(&guard.active.key, &raw[..24]);
        if verify_slices_are_equal(&active_tag.as_ref()[..16], presented_tag).is_ok() {
            if guard.active.spent.contains_key(&id) {
                return Ok(false);
            }
            guard.active.spent.insert(id, expires);
            guard.active.max_expires = guard.active.max_expires.max(expires);
            if guard.active.spent.len() >= guard.max_spent {
                // Prune expired entries before deciding whether to retire the active key.
                guard.active.spent.retain(|_, exp| *exp > now);
                if guard.active.spent.len() >= guard.max_spent {
                    let retired = std::mem::replace(&mut guard.active, NonceGeneration::new()?);
                    guard.retired.push_back(retired);
                    while guard.retired.len() > MAX_RETIRED_NONCE_GENS {
                        guard.retired.pop_front();
                    }
                }
            }
            return Ok(true);
        }

        let matched_idx = guard.retired.iter().rposition(|entry| {
            let tag = hmac::sign(&entry.key, &raw[..24]);
            verify_slices_are_equal(&tag.as_ref()[..16], presented_tag).is_ok()
        });
        let Some(idx) = matched_idx else {
            return Ok(false);
        };
        let retired_cap = guard.max_spent.saturating_mul(2);
        let drop_gen = {
            let Some(entry) = guard.retired.get_mut(idx) else {
                return Ok(false);
            };
            if entry.spent.contains_key(&id) {
                return Ok(false);
            }
            if entry.spent.len() >= retired_cap {
                entry.spent.retain(|_, exp| *exp > now);
            }
            if entry.spent.len() >= retired_cap {
                true
            } else {
                entry.spent.insert(id, expires);
                false
            }
        };
        if drop_gen {
            guard.retired.remove(idx);
        }
        Ok(true)
    }

    /// Returns the account for this thumbprint, or inserts one.
    ///
    /// The boolean is `true` when the row was created.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn insert_account(
        &self,
        thumbprint: &str,
        jwk_json: &str,
        contacts_json: &str,
    ) -> Result<(AccountRow, bool), StoreError> {
        let now = now_i64()?;
        let conn = self.lock()?;
        if let Some(row) = account_by_thumb(&conn, thumbprint)? {
            return Ok((row, false));
        }
        let id = new_id()?;
        conn.execute(
            "INSERT INTO accounts (id, jwk_thumbprint, jwk_json, status, contacts_json, created_at) VALUES (?1, ?2, ?3, 'valid', ?4, ?5)",
            params![id, thumbprint, jwk_json, contacts_json, now],
        )?;
        let row = account_by_id(&conn, &id)?.ok_or(StoreError::Data)?;
        Ok((row, true))
    }

    /// Loads an account by id.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn account_by_id(&self, id: &str) -> Result<Option<AccountRow>, StoreError> {
        let conn = self.lock()?;
        account_by_id(&conn, id)
    }

    /// Loads an account by thumbprint.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn account_by_thumbprint(
        &self,
        thumbprint: &str,
    ) -> Result<Option<AccountRow>, StoreError> {
        let conn = self.lock()?;
        account_by_thumb(&conn, thumbprint)
    }

    /// Sets account status.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn set_account_status(&self, id: &str, status: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE accounts SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        Ok(())
    }

    /// Replaces contact URIs.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn set_account_contacts(&self, id: &str, contacts_json: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE accounts SET contacts_json = ?1 WHERE id = ?2",
            params![contacts_json, id],
        )?;
        Ok(())
    }

    /// Atomically replaces the account key after a key change.
    ///
    /// Changes nothing unless `old_thumbprint` is still the account key and the
    /// account is `valid`. Another request may have changed either since the
    /// caller checked the old key's signature.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn set_account_key(
        &self,
        id: &str,
        old_thumbprint: &str,
        thumbprint: &str,
        jwk_json: &str,
    ) -> Result<KeyChangeOutcome, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(other) = account_by_thumb(&tx, thumbprint)?
            && other.id != id
        {
            return Ok(KeyChangeOutcome::Conflict {
                existing_account_id: other.id,
            });
        }
        let changed = tx.execute(
            "UPDATE accounts SET jwk_thumbprint = ?1, jwk_json = ?2
             WHERE id = ?3 AND jwk_thumbprint = ?4 AND status = 'valid'",
            params![thumbprint, jwk_json, id, old_thumbprint],
        )?;
        if changed != 1 {
            return Ok(KeyChangeOutcome::Stale);
        }
        tx.commit()?;
        Ok(KeyChangeOutcome::Updated)
    }

    /// Inserts an order if the account is under the rolling limit and any
    /// `RFC 9773` §5 `replaces` reference is valid and unreplaced.
    ///
    /// # Errors
    /// Returns an error when the clock, database, permissions, or RNG fail.
    pub fn insert_order(
        &self,
        account_id: &str,
        profile: &str,
        names: &[String],
        replaces: Option<&AriCertId>,
    ) -> Result<InsertOrder, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut mutated = false;
        let mut replaces_cert_id: Option<String> = None;
        if let Some(rep) = replaces {
            let pred: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT c.cert_id, c.account_id, o.identifiers_json
                     FROM issued_certificates c
                     JOIN orders o ON o.id = c.order_id
                     WHERE c.issuer_aki = ?1 AND c.serial_der = ?2",
                    params![rep.aki, rep.serial_der],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let Some((cert_id, pred_account_id, pred_identifiers_json)) = pred else {
                return Ok(InsertOrder::ReplacesNotFound);
            };
            if pred_account_id != account_id {
                return Ok(InsertOrder::ReplacesUnauthorized);
            }
            let pred_names: Vec<String> =
                serde_json::from_str(&pred_identifiers_json).map_err(|_| StoreError::Data)?;
            if !names
                .iter()
                .any(|name| pred_names.iter().any(|p| p == name))
            {
                return Ok(InsertOrder::ReplacesMismatch);
            }
            // Expire any stale pending/ready order previously claiming replacement
            // so expired un-polled orders do not block renewal (`RFC 9773` §5).
            let prior_orders = {
                let mut stmt =
                    tx.prepare("SELECT order_id FROM order_replaces WHERE cert_id = ?1")?;
                let rows = stmt.query_map(params![cert_id], |row| row.get::<_, String>(0))?;
                let mut ids = Vec::new();
                for row in rows {
                    ids.push(row?);
                }
                ids
            };
            for prior_id in prior_orders {
                if expire_order_tx(&tx, &prior_id, now)? {
                    mutated = true;
                }
            }
            let active_replacement: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM order_replaces r
                     JOIN orders o ON o.id = r.order_id
                     WHERE r.cert_id = ?1 AND o.status != 'invalid'
                     LIMIT 1",
                    params![cert_id],
                    |row| row.get(0),
                )
                .optional()?;
            if active_replacement.is_some() {
                if mutated {
                    tx.commit()?;
                }
                return Ok(InsertOrder::AlreadyReplaced);
            }
            replaces_cert_id = Some(cert_id);
        }
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM orders WHERE account_id = ?1 AND created_at >= ?2",
            params![account_id, now - ORDER_WINDOW],
            |row| row.get(0),
        )?;
        if count >= ORDER_LIMIT {
            if mutated {
                tx.commit()?;
            }
            return Ok(InsertOrder::RateLimited);
        }
        let id = new_id()?;
        let expires = now + ORDER_TTL;
        let identifiers = serde_json::to_string(names).map_err(|_| StoreError::Data)?;
        tx.execute(
            "INSERT INTO orders (id, account_id, status, profile, identifiers_json, expires, created_at) VALUES (?1, ?2, 'pending', ?3, ?4, ?5, ?6)",
            params![id, account_id, profile, identifiers, expires, now],
        )?;
        if let Some(cert_id) = replaces_cert_id {
            tx.execute(
                "INSERT INTO order_replaces (order_id, cert_id) VALUES (?1, ?2)",
                params![id, cert_id],
            )?;
        }
        let mut authz_ids = Vec::new();
        for name in names {
            let authz_id = new_id()?;
            tx.execute(
                "INSERT INTO authorizations (id, order_id, identifier_type, identifier_value, status, expires) VALUES (?1, ?2, 'dns', ?3, 'pending', ?4)",
                params![authz_id, id, name, expires],
            )?;
            for kind in ["http-01", "dns-01", "tls-alpn-01"] {
                let challenge_id = new_id()?;
                let token = random_token()?;
                tx.execute(
                    "INSERT INTO challenges (id, authz_id, type, token, status) VALUES (?1, ?2, ?3, ?4, 'pending')",
                    params![challenge_id, authz_id, kind, token],
                )?;
            }
            authz_ids.push(authz_id);
        }
        tx.commit()?;
        Ok(InsertOrder::Created(CreatedOrder {
            id,
            expires,
            authz_ids,
        }))
    }

    /// Loads an order, enforcing expiry against the current time (marking expired
    /// `pending`/`ready` orders and authorizations `invalid`).
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn order(&self, id: &str) -> Result<Option<OrderRow>, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _ = expire_order_tx(&tx, id, now)?;
        let row = order_by_id(&tx, id)?;
        tx.commit()?;
        Ok(row)
    }

    /// Order URLs' ids for an account, oldest first.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn order_ids(&self, account_id: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id FROM orders WHERE account_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![account_id], |row| row.get(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Authorization ids for an order, by DNS name.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn authz_ids(&self, order_id: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id FROM authorizations WHERE order_id = ?1 ORDER BY identifier_value ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![order_id], |row| row.get(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Loads an authorization and its challenge, enforcing expiry against the
    /// current time.
    ///
    /// # Errors
    /// Returns an error when the clock, permissions, or database fail.
    pub fn authz(&self, id: &str) -> Result<Option<AuthzView>, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(view) = authz_by_id(&tx, id)? else {
            return Ok(None);
        };
        let mutated = expire_order_tx(&tx, &view.order_id, now)?;
        let fresh = if mutated {
            authz_by_id(&tx, id)?
        } else {
            Some(view)
        };
        tx.commit()?;
        Ok(fresh)
    }

    /// Loads a challenge with its authorization and order, enforcing expiry
    /// against the current time.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn challenge(&self, id: &str) -> Result<Option<ChallengeView>, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(view) = challenge_by_id(&tx, id)? else {
            return Ok(None);
        };
        let mutated = expire_order_tx(&tx, &view.order_id, now)?;
        let fresh = if mutated {
            challenge_by_id(&tx, id)?
        } else {
            Some(view)
        };
        tx.commit()?;
        Ok(fresh)
    }

    /// Atomically transitions a `pending` challenge to `processing` so concurrent
    /// POST requests to the same challenge cannot run duplicate DCV/MPIC fan-outs.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn claim_challenge(&self, id: &str) -> Result<ClaimChallenge, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(view) = challenge_by_id(&tx, id)? else {
            return Ok(ClaimChallenge::NotPending);
        };
        let expired = expire_order_tx(&tx, &view.order_id, now)?;
        let Some(current) = challenge_by_id(&tx, id)? else {
            tx.commit()?;
            return Ok(ClaimChallenge::NotPending);
        };
        if expired || current.authz_expires <= now || current.order_expires <= now {
            tx.commit()?;
            return Ok(ClaimChallenge::Expired);
        }
        if current.challenge_status == "valid" && current.authz_status == "valid" {
            tx.commit()?;
            return Ok(ClaimChallenge::AlreadyValid(current));
        }
        if current.authz_status != "pending" || current.order_status != "pending" {
            tx.commit()?;
            return Ok(ClaimChallenge::NotPending);
        }
        if current.challenge_status == "processing" {
            tx.commit()?;
            return Ok(ClaimChallenge::AlreadyProcessing(current));
        }
        if current.challenge_status != "pending" {
            tx.commit()?;
            return Ok(ClaimChallenge::NotPending);
        }
        let updated = tx.execute(
            "UPDATE challenges SET status = 'processing' WHERE id = ?1 AND status = 'pending'",
            params![id],
        )?;
        if updated != 1 {
            let fresh = challenge_by_id(&tx, id)?;
            tx.commit()?;
            return Ok(match fresh {
                Some(v) if v.challenge_status == "processing" => {
                    ClaimChallenge::AlreadyProcessing(v)
                }
                Some(v) if v.challenge_status == "valid" && v.authz_status == "valid" => {
                    ClaimChallenge::AlreadyValid(v)
                }
                _ => ClaimChallenge::NotPending,
            });
        }
        let claimed = challenge_by_id(&tx, id)?.ok_or(StoreError::Data)?;
        tx.commit()?;
        Ok(ClaimChallenge::Claimed(claimed))
    }

    /// Reverts a `processing` challenge back to `pending` (e.g. when remote MPIC
    /// vantages are transiently unreachable or the request task was dropped before
    /// recording a verdict).
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn revert_challenge_pending(&self, challenge_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE challenges SET status = 'pending' WHERE id = ?1 AND status = 'processing'",
            params![challenge_id],
        )?;
        Ok(())
    }

    /// Marks a challenge and cascades authorization and order status.
    ///
    /// Re-checks expiry inside the transaction so a record that expired during
    /// DCV fails closed and is marked `invalid` instead of becoming
    /// `valid`/`ready`. Returns `Ok(false)` when the record was expired or no
    /// longer `pending`/`processing`.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn mark_challenge(
        &self,
        view: &ChallengeView,
        mark: ChallengeMark,
    ) -> Result<bool, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = expire_order_tx(&tx, &view.order_id, now)?;
        let Some(current) = challenge_by_id(&tx, &view.challenge_id)? else {
            tx.commit()?;
            return Ok(false);
        };
        if expired
            || current.authz_expires <= now
            || current.order_expires <= now
            || !matches!(current.challenge_status.as_str(), "pending" | "processing")
            || current.authz_status != "pending"
            || current.order_status != "pending"
        {
            // Release a `processing` challenge if a sibling challenge or authz
            // deactivation completed first so it never stays stranded in `processing`.
            if current.challenge_status == "processing" {
                tx.execute(
                    "UPDATE challenges SET status = 'pending' WHERE id = ?1 AND status = 'processing'",
                    params![view.challenge_id],
                )?;
            }
            tx.commit()?;
            return Ok(false);
        }
        match &mark {
            ChallengeMark::Valid { at } => {
                tx.execute(
                    "UPDATE challenges SET status = 'valid', validated_at = ?1, error_type = NULL, error_detail = NULL WHERE id = ?2 AND status IN ('pending', 'processing')",
                    params![at, view.challenge_id],
                )?;
                tx.execute(
                    "UPDATE authorizations SET status = 'valid' WHERE id = ?1 AND status = 'pending' AND expires > ?2",
                    params![view.authz_id, now],
                )?;
                let incomplete: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM authorizations WHERE order_id = ?1 AND (status != 'valid' OR expires <= ?2)",
                    params![view.order_id, now],
                    |row| row.get(0),
                )?;
                if incomplete == 0 {
                    tx.execute(
                        "UPDATE orders SET status = 'ready', error_type = NULL, error_detail = NULL WHERE id = ?1 AND status = 'pending' AND expires > ?2",
                        params![view.order_id, now],
                    )?;
                }
            }
            ChallengeMark::Invalid { error_type, detail } => {
                tx.execute(
                    "UPDATE challenges SET status = 'invalid', validated_at = NULL, error_type = ?1, error_detail = ?2 WHERE id = ?3",
                    params![error_type, detail, view.challenge_id],
                )?;
                tx.execute(
                    "UPDATE authorizations SET status = 'invalid' WHERE id = ?1",
                    params![view.authz_id],
                )?;
                tx.execute(
                    "UPDATE orders SET status = 'invalid', error_type = ?1, error_detail = ?2 WHERE id = ?3 AND status IN ('pending', 'ready', 'processing')",
                    params![error_type, detail, view.order_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Sets an unexpired authorization to deactivated.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn deactivate_authz(&self, authz_id: &str, order_id: &str) -> Result<bool, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _ = expire_order_tx(&tx, order_id, now)?;
        let updated = tx.execute(
            "UPDATE authorizations SET status = 'deactivated' WHERE id = ?1 AND status IN ('pending', 'valid') AND expires > ?2",
            params![authz_id, now],
        )?;
        if updated == 1 {
            tx.execute(
                "UPDATE challenges SET status = 'pending' WHERE authz_id = ?1 AND status = 'processing'",
                params![authz_id],
            )?;
            tx.execute(
                "UPDATE orders SET status = 'invalid', error_type = ?1, error_detail = 'deactivated' WHERE id = ?2 AND status IN ('pending', 'ready')",
                params!["urn:ietf:params:acme:error:unauthorized", order_id],
            )?;
        }
        tx.commit()?;
        Ok(updated == 1)
    }

    /// Atomically transitions a `ready`, unexpired order to `processing`, stores
    /// the accepted CSR, and returns its validated names.
    ///
    /// Guards against concurrent duplicate `/finalize` races on the same order
    /// so CSR bytes cannot be overwritten mid-flight and the CA is called at
    /// most once. When retrying after a transient CA transport error (where
    /// `csr_der` was preserved), rejects a differing CSR with
    /// [`ClaimFinalize::CsrMismatch`] so the CA's idempotent deduplication key
    /// never sees a conflicting body.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn claim_finalize(&self, order_id: &str, csr: &[u8]) -> Result<ClaimFinalize, StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = expire_order_tx(&tx, order_id, now)?;
        let Some(order) = order_by_id(&tx, order_id)? else {
            tx.commit()?;
            return Ok(ClaimFinalize::NotReady("missing".to_string()));
        };
        if expired || order.expires <= now {
            tx.commit()?;
            return Ok(ClaimFinalize::Expired);
        }
        if order.status != "ready" {
            tx.commit()?;
            return Ok(ClaimFinalize::NotReady(order.status));
        }
        if let Some(prev_csr) = order.csr_der.as_deref()
            && prev_csr != csr
        {
            tx.commit()?;
            return Ok(ClaimFinalize::CsrMismatch);
        }
        let total_authzs: i64 = tx.query_row(
            "SELECT COUNT(*) FROM authorizations WHERE order_id = ?1",
            params![order_id],
            |row| row.get(0),
        )?;
        let validated = validated_names_tx(&tx, order_id, now)?;
        if i64::try_from(validated.len()).unwrap_or(-1) != total_authzs || validated.is_empty() {
            tx.commit()?;
            return Ok(ClaimFinalize::NotReady("pending".to_string()));
        }
        let updated = tx.execute(
            "UPDATE orders SET status = 'processing', csr_der = ?1 WHERE id = ?2 AND status = 'ready' AND expires > ?3",
            params![csr, order_id, now],
        )?;
        tx.commit()?;
        if updated != 1 {
            return Ok(ClaimFinalize::NotReady("processing".to_string()));
        }
        Ok(ClaimFinalize::Claimed(validated))
    }

    /// Records the CA issuance handle on a `processing` order.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn set_issuance_id(&self, order_id: &str, issuance_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET issuance_id = ?1 WHERE id = ?2 AND status = 'processing'",
            params![issuance_id, order_id],
        )?;
        Ok(())
    }

    /// Records an issued certificate and indexes its ARI metadata by
    /// `(issuer_aki, serial_der)` (never by outer `Certificate` DER).
    ///
    /// # Errors
    /// Returns an error when the clock, permissions, or the database fail.
    pub fn set_valid(&self, order_id: &str, cert: IssuedOrderCert<'_>) -> Result<(), StoreError> {
        let now = now_i64()?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let nb = opt_i64(cert.not_before);
        let na = opt_i64(cert.not_after);
        tx.execute(
            "UPDATE orders SET status = 'valid', certificate_pem = ?1, landmark_certificate_pem = COALESCE(?2, landmark_certificate_pem), serial = ?3, not_before = ?4, not_after = ?5, error_type = NULL, error_detail = NULL WHERE id = ?6",
            params![cert.pem, cert.landmark_pem, cert.serial, nb, na, order_id],
        )?;
        if let Some(id) = cert.ari_id
            && let Some(account_id) = tx
                .query_row(
                    "SELECT account_id FROM orders WHERE id = ?1",
                    params![order_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
        {
            let eff_nb = nb.unwrap_or(now);
            let eff_na = na.unwrap_or_else(|| eff_nb.saturating_add(ORDER_TTL));
            let cert_id = id.encode();
            tx.execute(
                "INSERT INTO issued_certificates (cert_id, issuer_aki, serial_der, order_id, account_id, not_before, not_after)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(cert_id) DO UPDATE SET
                     order_id = excluded.order_id,
                     account_id = excluded.account_id,
                     not_before = excluded.not_before,
                     not_after = excluded.not_after",
                params![
                    cert_id,
                    id.aki,
                    id.serial_der,
                    order_id,
                    account_id,
                    eff_nb,
                    eff_na
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Persists the landmark-relative MTC PEM for a `valid` order (`PLANTS-09` §9.1).
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn set_landmark_cert(&self, order_id: &str, landmark_pem: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET landmark_certificate_pem = ?1 WHERE id = ?2 AND status = 'valid'",
            params![landmark_pem, order_id],
        )?;
        Ok(())
    }

    /// Looks up ARI metadata by `(issuer_aki, serial_der)` (`RFC 9773` §4.1).
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn issued_cert_by_aki_serial(
        &self,
        issuer_aki: &[u8],
        serial_der: &[u8],
    ) -> Result<Option<IssuedCertRow>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT cert_id, issuer_aki, serial_der, order_id, account_id, not_before, not_after
             FROM issued_certificates
             WHERE issuer_aki = ?1 AND serial_der = ?2",
            params![issuer_aki, serial_der],
            |row| {
                Ok(IssuedCertRow {
                    cert_id: row.get(0)?,
                    issuer_aki: row.get(1)?,
                    serial_der: row.get(2)?,
                    order_id: row.get(3)?,
                    account_id: row.get(4)?,
                    not_before: row.get(5)?,
                    not_after: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Marks a non-valid order invalid.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn set_invalid(
        &self,
        order_id: &str,
        error_type: &str,
        detail: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET status = 'invalid', error_type = ?1, error_detail = ?2 WHERE id = ?3 AND status != 'valid'",
            params![error_type, detail, order_id],
        )?;
        Ok(())
    }

    /// Puts a `processing` order with no recorded CA `issuance_id` back to `ready`
    /// and clears `csr_der` so the client can retry with a corrected CSR after
    /// an explicit CSR rejection.
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn revert_ready(&self, order_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET status = 'ready', csr_der = NULL, error_type = NULL, error_detail = NULL WHERE id = ?1 AND status = 'processing' AND issuance_id IS NULL",
            params![order_id],
        )?;
        Ok(())
    }

    /// Puts a `processing` order with no recorded CA `issuance_id` back to `ready`
    /// while preserving `csr_der` so a client retry after a transient CA transport
    /// failure must resubmit the identical CSR (matching CA idempotency deduplication).
    ///
    /// # Errors
    /// Returns an error when the database fails.
    pub fn revert_ready_keeping_csr(&self, order_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE orders SET status = 'ready', error_type = NULL, error_detail = NULL WHERE id = ?1 AND status = 'processing' AND issuance_id IS NULL",
            params![order_id],
        )?;
        Ok(())
    }

    /// Returns `processing` orders that have a saved `csr_der` but no `issuance_id`
    /// (e.g. interrupted by process restart or shutdown drain abort).
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn stuck_processing_orders(&self) -> Result<Vec<OrderRow>, StoreError> {
        let now = now_i64()?;
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {ORDER_COLS}
             FROM orders o
             LEFT JOIN order_replaces r ON r.order_id = o.id
             WHERE o.status = 'processing'
               AND o.issuance_id IS NULL
               AND o.csr_der IS NOT NULL
               AND o.expires > ?1
             ORDER BY o.created_at ASC
             LIMIT 100"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![now], order_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns validated names for an order (used to rebuild an identical CA
    /// `IssueRequest` when recovering an interrupted `processing` finalize).
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn validated_names(&self, order_id: &str) -> Result<Vec<ValidatedName>, StoreError> {
        let now = now_i64()?;
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT a.identifier_value, c.type, c.validated_at
             FROM authorizations a
             JOIN challenges c ON c.authz_id = a.id
             WHERE a.order_id = ?1
               AND a.status = 'valid'
               AND a.expires > ?2
               AND c.status = 'valid'
               AND c.validated_at IS NOT NULL
             ORDER BY a.identifier_value ASC",
        )?;
        let rows = stmt.query_map(params![order_id, now], |row| {
            Ok(ValidatedName {
                value: row.get(0)?,
                method: row.get(1)?,
                validated_at: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Prunes expired/invalid orders, their authorizations/challenges/replaces,
    /// old `ca_calls`, and expired ARI certificate rows older than
    /// `retention_secs` past expiry to prevent unbounded SQLite growth.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn prune_expired(&self, retention_secs: i64) -> Result<usize, StoreError> {
        let now = now_i64()?;
        let cutoff = now.saturating_sub(retention_secs.max(0));
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // First mark any overdue pending/ready/unsubmitted-processing orders invalid.
        tx.execute(
            "UPDATE orders
             SET status = 'invalid', error_type = ?1, error_detail = 'order expired'
             WHERE (status IN ('pending', 'ready') OR (status = 'processing' AND issuance_id IS NULL))
               AND expires <= ?2",
            params![EXPIRED_ORDER_ERROR, now],
        )?;
        // Clean legacy SQLite nonces table if any rows remain from older versions.
        tx.execute("DELETE FROM nonces WHERE expires <= ?1", params![now])?;
        // Delete expired ARI entries older than retention.
        let mut removed = tx.execute(
            "DELETE FROM issued_certificates
             WHERE not_after <= ?1
               AND cert_id NOT IN (SELECT cert_id FROM order_replaces)",
            params![cutoff],
        )?;
        // Delete old CA audit records. A valid order keeps only the accepted
        // submission (202), so status polling cannot grow the table for good.
        removed += tx.execute(
            "DELETE FROM ca_calls
             WHERE created_at <= ?1
               AND NOT (http_status = 202 AND order_id IN (
                   SELECT id FROM orders WHERE status = 'valid'
               ))",
            params![cutoff],
        )?;
        // Delete child rows of expired invalid orders before deleting the orders themselves.
        removed += tx.execute(
            "DELETE FROM order_replaces
             WHERE order_id IN (SELECT id FROM orders WHERE status = 'invalid' AND expires <= ?1)",
            params![cutoff],
        )?;
        removed += tx.execute(
            "DELETE FROM challenges
             WHERE authz_id IN (
                 SELECT a.id FROM authorizations a
                 JOIN orders o ON o.id = a.order_id
                 WHERE o.status = 'invalid' AND o.expires <= ?1
             )",
            params![cutoff],
        )?;
        removed += tx.execute(
            "DELETE FROM authorizations
             WHERE order_id IN (SELECT id FROM orders WHERE status = 'invalid' AND expires <= ?1)",
            params![cutoff],
        )?;
        removed += tx.execute(
            "DELETE FROM orders
             WHERE status = 'invalid'
               AND expires <= ?1
               AND id NOT IN (SELECT order_id FROM issued_certificates)",
            params![cutoff],
        )?;
        tx.commit()?;
        Ok(removed)
    }

    /// Records the hash of a CA request body.
    ///
    /// # Errors
    /// Returns an error when the clock or database fail.
    pub fn record_ca_call(
        &self,
        order_id: &str,
        request_sha256: &str,
        issuance_id: Option<&str>,
        http_status: i64,
    ) -> Result<(), StoreError> {
        let now = now_i64()?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO ca_calls (order_id, request_sha256, issuance_id, http_status, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![order_id, request_sha256, issuance_id, http_status, now],
        )?;
        Ok(())
    }
}

fn now_i64() -> Result<i64, StoreError> {
    try_unix_now_i64().ok_or(StoreError::Clock)
}

fn expire_order_tx(tx: &Transaction<'_>, order_id: &str, now: i64) -> Result<bool, StoreError> {
    let mut mutated = false;
    let expired_order: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM orders o
             WHERE o.id = ?1
               AND (
                   o.status IN ('pending', 'ready')
                   OR (o.status = 'processing' AND o.issuance_id IS NULL)
               )
               AND (
                   o.expires <= ?2
                   OR EXISTS (SELECT 1 FROM authorizations a WHERE a.order_id = o.id AND a.expires <= ?2)
               )",
            params![order_id, now],
            |row| row.get(0),
        )
        .optional()?;
    if expired_order.is_some() {
        let changed = tx.execute(
            "UPDATE orders SET status = 'invalid', error_type = ?1, error_detail = 'order expired'
             WHERE id = ?2
               AND (status IN ('pending', 'ready') OR (status = 'processing' AND issuance_id IS NULL))",
            params![EXPIRED_ORDER_ERROR, order_id],
        )?;
        if changed > 0 {
            mutated = true;
        }
        let changed = tx.execute(
            "UPDATE authorizations SET status = 'invalid' WHERE order_id = ?1 AND (status = 'pending' OR (status = 'valid' AND expires <= ?2))",
            params![order_id, now],
        )?;
        if changed > 0 {
            mutated = true;
        }
        let changed = tx.execute(
            "UPDATE challenges SET status = 'invalid', error_type = ?1, error_detail = 'authorization expired'
             WHERE authz_id IN (SELECT id FROM authorizations WHERE order_id = ?2) AND status IN ('pending', 'processing')",
            params![EXPIRED_AUTHZ_ERROR, order_id],
        )?;
        if changed > 0 {
            mutated = true;
        }
    } else {
        // Expire any stale pending authorization even if the order already moved to invalid.
        let changed = tx.execute(
            "UPDATE authorizations SET status = 'invalid' WHERE order_id = ?1 AND status = 'pending' AND expires <= ?2",
            params![order_id, now],
        )?;
        if changed > 0 {
            mutated = true;
            tx.execute(
                "UPDATE challenges SET status = 'invalid', error_type = ?1, error_detail = 'authorization expired'
                 WHERE authz_id IN (SELECT id FROM authorizations WHERE order_id = ?2 AND status = 'invalid') AND status IN ('pending', 'processing')",
                params![EXPIRED_AUTHZ_ERROR, order_id],
            )?;
        }
    }
    Ok(mutated)
}

fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "database parent directory must not be a symlink",
                ));
            }
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "database parent path is not a directory",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                create_private_dir_all(parent)?;
            }
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    std::fs::set_permissions(dir, Permissions::from_mode(0o700))?;
                    Ok(())
                }
                Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = std::fs::symlink_metadata(dir)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "database parent path is invalid",
                        ));
                    }
                    Ok(())
                }
                Err(create_err) => Err(create_err),
            }
        }
        Err(err) => Err(err),
    }
}

fn precreate_private(path: &Path) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

fn restrict_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let targets = [
            path.to_path_buf(),
            sibling(path, "-wal"),
            sibling(path, "-shm"),
        ];
        for target in &targets {
            let mut opts = OpenOptions::new();
            opts.read(true).custom_flags(libc::O_NOFOLLOW);
            match opts.open(target) {
                Ok(file) => {
                    if !file.metadata()?.is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "database path is not a regular file",
                        ));
                    }
                    file.set_permissions(Permissions::from_mode(0o600))?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn random_token() -> Result<String, StoreError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StoreError::Rng)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn new_id() -> Result<String, StoreError> {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StoreError::Rng)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    for (idx, byte) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn opt_i64(value: Option<u64>) -> Option<i64> {
    value.and_then(|v| i64::try_from(v).ok())
}

fn account_by_id(conn: &Connection, id: &str) -> Result<Option<AccountRow>, StoreError> {
    conn.query_row(
        "SELECT id, jwk_thumbprint, jwk_json, status, contacts_json, created_at FROM accounts WHERE id = ?1",
        params![id],
        account_from_row,
    )
    .optional()
    .map_err(StoreError::from)
}

fn account_by_thumb(conn: &Connection, thumb: &str) -> Result<Option<AccountRow>, StoreError> {
    conn.query_row(
        "SELECT id, jwk_thumbprint, jwk_json, status, contacts_json, created_at FROM accounts WHERE jwk_thumbprint = ?1",
        params![thumb],
        account_from_row,
    )
    .optional()
    .map_err(StoreError::from)
}

fn order_by_id(conn: &Connection, id: &str) -> Result<Option<OrderRow>, StoreError> {
    let sql = format!(
        "SELECT {ORDER_COLS} FROM orders o LEFT JOIN order_replaces r ON r.order_id = o.id WHERE o.id = ?1"
    );
    conn.query_row(&sql, params![id], order_from_row)
        .optional()
        .map_err(StoreError::from)
}

fn authz_by_id(conn: &Connection, id: &str) -> Result<Option<AuthzView>, StoreError> {
    let header: Option<(String, String, String, i64, String, i64, String)> = conn
        .query_row(
            "SELECT a.id, a.identifier_value, a.status, a.expires, a.order_id, o.expires, o.account_id
             FROM authorizations a
             JOIN orders o ON o.id = a.order_id
             WHERE a.id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((id, name, status, expires, order_id, order_expires, account_id)) = header else {
        return Ok(None);
    };
    let mut stmt = conn.prepare(
        "SELECT id, type, status, token, validated_at, error_type, error_detail
         FROM challenges
         WHERE authz_id = ?1
         ORDER BY CASE type WHEN 'http-01' THEN 0 WHEN 'dns-01' THEN 1 WHEN 'tls-alpn-01' THEN 2 ELSE 3 END, id ASC",
    )?;
    let rows = stmt.query_map(params![id], |row| {
        Ok(ChallengeSummary {
            id: row.get(0)?,
            kind: row.get(1)?,
            status: row.get(2)?,
            token: row.get(3)?,
            validated_at: row.get(4)?,
            error_type: row.get(5)?,
            error_detail: row.get(6)?,
        })
    })?;
    let mut challenges = Vec::new();
    for row in rows {
        challenges.push(row?);
    }
    Ok(Some(AuthzView {
        id,
        name,
        status,
        expires,
        order_id,
        order_expires,
        account_id,
        challenges,
    }))
}

fn challenge_by_id(conn: &Connection, id: &str) -> Result<Option<ChallengeView>, StoreError> {
    conn.query_row(
        "SELECT c.id, c.type, c.token, c.status, c.validated_at, c.error_type, c.error_detail, a.id, a.status, a.expires, a.identifier_value, o.id, o.status, o.expires, o.account_id
         FROM challenges c
         JOIN authorizations a ON a.id = c.authz_id
         JOIN orders o ON o.id = a.order_id
         WHERE c.id = ?1",
        params![id],
        challenge_from_row,
    )
    .optional()
    .map_err(StoreError::from)
}

fn validated_names_tx(
    conn: &Connection,
    order_id: &str,
    now: i64,
) -> Result<Vec<ValidatedName>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT a.identifier_value, c.type, c.validated_at
         FROM authorizations a
         JOIN challenges c ON c.authz_id = a.id
         WHERE a.order_id = ?1 AND a.status = 'valid' AND c.status = 'valid' AND a.expires > ?2",
    )?;
    let rows = stmt.query_map(params![order_id, now], |row| {
        Ok(ValidatedName {
            value: row.get(0)?,
            method: row.get(1)?,
            validated_at: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
        })
    })?;
    let mut names = Vec::new();
    for row in rows {
        names.push(row?);
    }
    Ok(names)
}

fn account_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRow> {
    Ok(AccountRow {
        id: row.get(0)?,
        thumbprint: row.get(1)?,
        jwk_json: row.get(2)?,
        status: row.get(3)?,
        contacts_json: row.get(4)?,
        created_at: row.get(5)?,
    })
}

fn order_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OrderRow> {
    Ok(OrderRow {
        id: row.get(0)?,
        account_id: row.get(1)?,
        status: row.get(2)?,
        profile: row.get(3)?,
        identifiers_json: row.get(4)?,
        csr_der: row.get(5)?,
        issuance_id: row.get(6)?,
        certificate_pem: row.get(7)?,
        landmark_certificate_pem: row.get(8)?,
        serial: row.get(9)?,
        not_before: row.get(10)?,
        not_after: row.get(11)?,
        expires: row.get(12)?,
        error_type: row.get(13)?,
        error_detail: row.get(14)?,
        created_at: row.get(15)?,
        replaces: row.get(16)?,
    })
}

fn ensure_orders_column(conn: &Connection, name: &str, sql_type: &str) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA table_info(orders)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let col_name: String = row.get(1)?;
        if col_name == name {
            return Ok(());
        }
    }
    drop(rows);
    drop(stmt);
    conn.execute(
        &format!("ALTER TABLE orders ADD COLUMN {name} {sql_type}"),
        [],
    )?;
    Ok(())
}

fn challenge_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChallengeView> {
    Ok(ChallengeView {
        challenge_id: row.get(0)?,
        challenge_type: row.get(1)?,
        token: row.get(2)?,
        challenge_status: row.get(3)?,
        validated_at: row.get(4)?,
        error_type: row.get(5)?,
        error_detail: row.get(6)?,
        authz_id: row.get(7)?,
        authz_status: row.get(8)?,
        authz_expires: row.get(9)?,
        name: row.get(10)?,
        order_id: row.get(11)?,
        order_status: row.get(12)?,
        order_expires: row.get(13)?,
        account_id: row.get(14)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{ChallengeMark, ClaimFinalize, InsertOrder, KeyChangeOutcome, Store};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn open_sets_0700_parent_dir_and_rejects_symlinks() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let nested_parent = dir.path().join("state").join("ra");
        let db = nested_parent.join("ra.db");
        let _store = Store::open(&db).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            let parent_mode = std::fs::metadata(&nested_parent)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700);
            let db_mode = std::fs::metadata(&db)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(db_mode, 0o600);

            // Symlink at DB path must be refused.
            let target = dir.path().join("real.db");
            std::fs::write(&target, b"").map_err(|e| e.to_string())?;
            let link = dir.path().join("link.db");
            std::os::unix::fs::symlink(&target, &link).map_err(|e| e.to_string())?;
            assert!(Store::open(&link).is_err());

            // Symlink at parent dir must be refused.
            let real_dir = dir.path().join("real_dir");
            std::fs::create_dir(&real_dir).map_err(|e| e.to_string())?;
            let link_dir = dir.path().join("link_dir");
            std::os::unix::fs::symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;
            assert!(Store::open(&link_dir.join("ra.db")).is_err());

            // Symlink at -wal sidecar must be refused.
            let wal_db = dir.path().join("wal_test.db");
            let wal_target = dir.path().join("evil_wal");
            std::fs::write(&wal_target, b"").map_err(|e| e.to_string())?;
            let wal_link = dir.path().join("wal_test.db-wal");
            std::os::unix::fs::symlink(&wal_target, &wal_link).map_err(|e| e.to_string())?;
            assert!(Store::open(&wal_db).is_err());
        }
        Ok(())
    }

    #[test]
    fn nonce_cap_bounds_table_and_evicts_oldest() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let store = Store::open(&dir.path().join("ra.db"))
            .map_err(|e| e.to_string())?
            .with_max_nonces(3);
        // Issuing many nonces does not write to storage or evict live nonces.
        let n1 = store.issue_nonce().map_err(|e| e.to_string())?;
        let n2 = store.issue_nonce().map_err(|e| e.to_string())?;
        let n3 = store.issue_nonce().map_err(|e| e.to_string())?;
        let n4 = store.issue_nonce().map_err(|e| e.to_string())?;
        let n5 = store.issue_nonce().map_err(|e| e.to_string())?;
        assert_eq!(store.nonce_count().map_err(|e| e.to_string())?, 0);

        // Consuming 3 nonces saturates gen 0 and retires it while rotating active key.
        assert!(store.consume_nonce(&n1).map_err(|e| e.to_string())?);
        assert!(!store.consume_nonce(&n1).map_err(|e| e.to_string())?);
        assert!(store.consume_nonce(&n2).map_err(|e| e.to_string())?);
        assert!(store.consume_nonce(&n3).map_err(|e| e.to_string())?);
        assert_eq!(store.nonce_count().map_err(|e| e.to_string())?, 3);

        // Outstanding live nonce `n4` from retired gen 0 STILL succeeds across rotation,
        // while replaying `n1` or `n4` is still rejected.
        assert!(store.consume_nonce(&n4).map_err(|e| e.to_string())?);
        assert!(!store.consume_nonce(&n4).map_err(|e| e.to_string())?);
        assert!(!store.consume_nonce(&n1).map_err(|e| e.to_string())?);

        // Drive two more full generations to evict gen 0 beyond MAX_RETIRED_NONCE_GENS (2).
        for _ in 0..2 {
            for _ in 0..3 {
                let g = store.issue_nonce().map_err(|e| e.to_string())?;
                assert!(store.consume_nonce(&g).map_err(|e| e.to_string())?);
            }
        }
        // Gen 0 was evicted once 2 newer generations retired; neither n5 nor n1 can be used.
        assert!(!store.consume_nonce(&n5).map_err(|e| e.to_string())?);
        assert!(!store.consume_nonce(&n1).map_err(|e| e.to_string())?);

        // Newly issued nonces under the current active key work normally.
        let fresh = store.issue_nonce().map_err(|e| e.to_string())?;
        assert!(store.consume_nonce(&fresh).map_err(|e| e.to_string())?);
        assert!(!store.consume_nonce(&fresh).map_err(|e| e.to_string())?);
        Ok(())
    }

    #[test]
    fn key_change_needs_the_current_key_and_a_valid_account() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let store = Store::open(&dir.path().join("ra.db")).map_err(|e| e.to_string())?;
        let (acct, _) = store
            .insert_account("old", r#"{"kty":"EC"}"#, "[]")
            .map_err(|e| e.to_string())?;
        let change = |old: &str, new: &str| {
            store
                .set_account_key(&acct.id, old, new, r#"{"kty":"EC"}"#)
                .map_err(|e| e.to_string())
        };
        let current = || -> Result<String, String> {
            Ok(store
                .account_by_id(&acct.id)
                .map_err(|e| e.to_string())?
                .ok_or("account")?
                .thumbprint)
        };

        // Two changes were both signed by "old" while it was still current. The
        // owner's lands first, so the other one must not replace it.
        assert!(matches!(change("old", "owner")?, KeyChangeOutcome::Updated));
        assert!(matches!(change("old", "other")?, KeyChangeOutcome::Stale));
        assert_eq!(current()?, "owner");

        // An account deactivated in the meantime keeps its key.
        store
            .set_account_status(&acct.id, "deactivated")
            .map_err(|e| e.to_string())?;
        assert!(matches!(change("owner", "next")?, KeyChangeOutcome::Stale));
        assert_eq!(current()?, "owner");
        Ok(())
    }

    #[test]
    fn claim_finalize_is_atomic_and_enforces_expiry() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let store = Store::open(&dir.path().join("ra.db")).map_err(|e| e.to_string())?;
        let (acct, _) = store
            .insert_account("thumb1", r#"{"kty":"EC"}"#, "[]")
            .map_err(|e| e.to_string())?;
        let InsertOrder::Created(order) = store
            .insert_order(&acct.id, "mtc-tls-server", &["a.test".to_string()], None)
            .map_err(|e| e.to_string())?
        else {
            return Err("unexpected rate limit".into());
        };
        let authz = store
            .authz(&order.authz_ids[0])
            .map_err(|e| e.to_string())?
            .ok_or("authz")?;
        let chall = store
            .challenge(&authz.challenges[0].id)
            .map_err(|e| e.to_string())?
            .ok_or("chall")?;
        assert!(
            store
                .mark_challenge(&chall, ChallengeMark::Valid { at: 1_700_000_000 })
                .map_err(|e| e.to_string())?
        );

        // First claim wins and saves CSR; second claim fails with NotReady("processing").
        assert!(matches!(
            store
                .claim_finalize(&order.id, b"csr-first")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::Claimed(_)
        ));
        assert!(matches!(
            store
                .claim_finalize(&order.id, b"csr-second")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::NotReady(ref status) if status == "processing"
        ));
        let row = store
            .order(&order.id)
            .map_err(|e| e.to_string())?
            .ok_or("order")?;
        assert_eq!(row.csr_der.as_deref(), Some(b"csr-first".as_slice()));

        // Reverting without issuance_id succeeds; setting issuance_id locks out revert.
        store.revert_ready(&order.id).map_err(|e| e.to_string())?;
        assert!(matches!(
            store
                .claim_finalize(&order.id, b"csr-retry")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::Claimed(_)
        ));
        store
            .set_issuance_id(&order.id, "iss-1")
            .map_err(|e| e.to_string())?;
        store.revert_ready(&order.id).map_err(|e| e.to_string())?;
        let locked = store
            .order(&order.id)
            .map_err(|e| e.to_string())?
            .ok_or("order")?;
        assert_eq!(locked.status, "processing");
        assert_eq!(locked.csr_der.as_deref(), Some(b"csr-retry".as_slice()));

        // Expired ready order transitions to invalid and cannot be claimed.
        let InsertOrder::Created(exp_order) = store
            .insert_order(&acct.id, "mtc-tls-server", &["b.test".to_string()], None)
            .map_err(|e| e.to_string())?
        else {
            return Err("unexpected rate limit".into());
        };
        let exp_authz = store
            .authz(&exp_order.authz_ids[0])
            .map_err(|e| e.to_string())?
            .ok_or("authz")?;
        let exp_chall = store
            .challenge(&exp_authz.challenges[0].id)
            .map_err(|e| e.to_string())?
            .ok_or("chall")?;
        assert!(
            store
                .mark_challenge(&exp_chall, ChallengeMark::Valid { at: 1_700_000_000 })
                .map_err(|e| e.to_string())?
        );
        store
            .set_order_expires_for_test(&exp_order.id, 1)
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            store
                .claim_finalize(&exp_order.id, b"csr-exp")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::Expired
        ));
        let exp_row = store
            .order(&exp_order.id)
            .map_err(|e| e.to_string())?
            .ok_or("exp_order")?;
        assert_eq!(exp_row.status, "invalid");
        Ok(())
    }

    #[test]
    fn claim_challenge_processing_lock_csr_preservation_and_prune_expired() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let store = Store::open(&dir.path().join("ra.db")).map_err(|e| e.to_string())?;
        let (acct, _) = store
            .insert_account("thumb-lock", r#"{"kty":"EC"}"#, "[]")
            .map_err(|e| e.to_string())?;
        let InsertOrder::Created(order) = store
            .insert_order(&acct.id, "mtc-tls-server", &["lock.test".to_string()], None)
            .map_err(|e| e.to_string())?
        else {
            return Err("unexpected rate limit".into());
        };
        let authz = store
            .authz(&order.authz_ids[0])
            .map_err(|e| e.to_string())?
            .ok_or("authz")?;
        let cid = &authz.challenges[0].id;

        // First claim acquires processing lock; second concurrent claim sees AlreadyProcessing.
        let claimed = match store.claim_challenge(cid).map_err(|e| e.to_string())? {
            super::ClaimChallenge::Claimed(v) => v,
            _ => return Err("expected Claimed".into()),
        };
        assert_eq!(claimed.challenge_status, "processing");
        assert!(matches!(
            store.claim_challenge(cid).map_err(|e| e.to_string())?,
            super::ClaimChallenge::AlreadyProcessing(_)
        ));
        // Revert to pending and re-claim works (transient MPIC retry path).
        store
            .revert_challenge_pending(cid)
            .map_err(|e| e.to_string())?;
        let reclaimed = match store.claim_challenge(cid).map_err(|e| e.to_string())? {
            super::ClaimChallenge::Claimed(v) => v,
            _ => return Err("expected re-Claimed".into()),
        };
        assert!(
            store
                .mark_challenge(&reclaimed, ChallengeMark::Valid { at: 1_700_000_000 })
                .map_err(|e| e.to_string())?
        );

        // Transport-error revert keeps csr_der and rejects mismatched CSR on retry.
        assert!(matches!(
            store
                .claim_finalize(&order.id, b"csr-orig")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::Claimed(_)
        ));
        store
            .revert_ready_keeping_csr(&order.id)
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            store
                .claim_finalize(&order.id, b"csr-different")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::CsrMismatch
        ));
        assert!(matches!(
            store
                .claim_finalize(&order.id, b"csr-orig")
                .map_err(|e| e.to_string())?,
            ClaimFinalize::Claimed(_)
        ));
        // Stuck processing order is listed for recovery.
        let stuck = store.stuck_processing_orders().map_err(|e| e.to_string())?;
        assert_eq!(stuck.len(), 1);
        assert_eq!(stuck[0].id, order.id);

        // Expiring and pruning removes old invalid orders, authzs, and challenges.
        store
            .set_order_expires_for_test(&order.id, 1)
            .map_err(|e| e.to_string())?;
        let removed = store.prune_expired(60).map_err(|e| e.to_string())?;
        assert!(removed > 0);
        assert!(store.order(&order.id).map_err(|e| e.to_string())?.is_none());
        Ok(())
    }

    #[test]
    #[allow(clippy::expect_used, clippy::panic)]
    fn prune_drops_old_status_calls_of_valid_orders_and_keeps_the_submission() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let (account, _) = store
            .insert_account("thumb-calls", r#"{"kty":"EC"}"#, "[]")
            .expect("account");
        let InsertOrder::Created(order) = store
            .insert_order(&account.id, "mtc-tls-server", &["calls.test".into()], None)
            .expect("order")
        else {
            panic!("unexpected rate limit");
        };
        store
            .lock()
            .expect("lock")
            .execute("UPDATE orders SET status = 'valid'", [])
            .expect("valid");
        let add = |status, age| {
            store
                .record_ca_call(&order.id, "sha", Some("iss"), status)
                .expect("record");
            store
                .lock()
                .expect("lock")
                .execute(
                    "UPDATE ca_calls SET created_at = created_at - ?1
                     WHERE id = (SELECT MAX(id) FROM ca_calls)",
                    [age],
                )
                .expect("age");
        };
        add(202, 1_000);
        add(200, 1_000);
        add(503, 1_000);
        add(200, 0);
        store.prune_expired(60).expect("prune");
        let conn = store.lock().expect("lock");
        let mut statement = conn
            .prepare("SELECT http_status FROM ca_calls ORDER BY id")
            .expect("prepare");
        let left: Vec<i64> = statement
            .query_map([], |row| row.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(left, [202, 200]);
    }
}
