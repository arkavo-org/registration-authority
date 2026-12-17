//! The configuration directory.
//!
//! ```text
//! <config-dir>/                          0700
//!   .lock                                exclusive lock for a run
//!   accounts/<sha256 of issuer>/<type>/  0700
//!     account_key.pem                    0600
//!     account.json                       0600
//!   archive/<cert-name>/<NNNN>/          0700
//!     privkey.pem                        0600
//!     fullchain.pem                      0644
//!     lineage.json                       0644
//!   live/<cert-name> -> ../archive/<cert-name>/<NNNN>
//! ```
//!
//! A key and its chain are published as one version directory. The only
//! step that changes what a reader of `live/<cert-name>/` sees is one
//! `rename` of a symlink, so a failure at any earlier step leaves the
//! previous pair in place.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{SHA256, digest};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fsx;
use crate::keys::{AccountKey, AccountKeyType};
use crate::url::AcmeUrl;

const PRIVATE_DIR: u32 = 0o700;
const PRIVATE_FILE: u32 = 0o600;
const PUBLIC_FILE: u32 = 0o644;
const MAX_KEY_FILE: u64 = 64 * 1024;
const MAX_META_FILE: u64 = 64 * 1024;

/// File name of the subscriber key in a version directory.
pub const KEY_FILE: &str = "privkey.pem";
/// File name of the certificate chain in a version directory.
pub const CHAIN_FILE: &str = "fullchain.pem";
/// File name of the lineage record in a version directory.
pub const LINEAGE_FILE: &str = "lineage.json";

const ACCOUNT_KEY_FILE: &str = "account_key.pem";
const ACCOUNT_META_FILE: &str = "account.json";
const STAGING_PREFIX: &str = ".staging-";
const TEMPORARY_LINK_PREFIX: &str = ".tmp-";

/// The configuration directory, locked for one run.
#[derive(Debug)]
pub struct ConfigDir {
    path: PathBuf,
    root: OwnedFd,
    _lock: File,
}

impl ConfigDir {
    /// Opens the directory, creating it with mode 0700 if it is missing, and
    /// takes the run lock without waiting.
    ///
    /// # Errors
    /// Fails if the directory is a symlink, is not owned by the running
    /// user, is writable by group or others, or another run holds the lock.
    pub fn open_locked(path: &Path) -> Result<Self> {
        let describe = || format!("the configuration directory {}", path.display());
        // The last component is created and opened relative to its parent
        // in one place, so there is no moment between "is it there?" and
        // "create it" for someone else to use. A directory that already
        // exists is checked and never changed.
        let root = match path.file_name() {
            Some(leaf) => {
                let leaf = leaf.to_str().ok_or_else(|| {
                    Error::Usage(format!("the name of {} is not UTF-8", describe()))
                })?;
                let parent = match path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent,
                    _ => Path::new("."),
                };
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(PRIVATE_DIR)
                    .create(parent)
                    .map_err(|err| {
                        Error::io(format!("cannot create the parent of {}", describe()), err)
                    })?;
                let parent = fsx::open_dir(parent, true).map_err(|err| {
                    Error::io(format!("cannot open the parent of {}", describe()), err)
                })?;
                fsx::ensure_dir_at(&parent, leaf, PRIVATE_DIR)
            }
            // `.`, `..` or `/`: a directory that is there already, and is
            // only opened.
            None => fsx::open_dir(path, false),
        }
        .map_err(|err| Error::io(format!("cannot open {}", describe()), err))?;
        fsx::check_private_dir(&root, &describe())?;
        let lock = rustix::fs::openat(
            &root,
            ".lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map(File::from)
        .map_err(|err| Error::io("cannot open the lock file", err))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(Error::Store(format!(
                    "another certark run is using {}",
                    path.display()
                )));
            }
            Err(std::fs::TryLockError::Error(err)) => {
                return Err(Error::io("cannot lock the configuration directory", err));
            }
        }
        Ok(Self {
            path: path.to_owned(),
            root,
            _lock: lock,
        })
    }

    /// The directory's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path of the stable directory for a certificate name.
    #[must_use]
    pub fn live_path(&self, cert_name: &str) -> PathBuf {
        self.path.join("live").join(cert_name)
    }

    fn private_subdir(&self, parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
        let fd = fsx::ensure_dir_at(parent, name, PRIVATE_DIR)
            .map_err(|err| Error::io(format!("cannot open the `{name}` directory"), err))?;
        fsx::check_private_dir(&fd, &format!("the `{name}` directory"))?;
        Ok(fd)
    }

    /// The accounts of one issuer, named by the SHA-256 of its canonical
    /// directory URL. Issuers never share an account key.
    ///
    /// # Errors
    /// Fails if a directory cannot be created or is not private.
    pub fn accounts(&self, server: &AcmeUrl) -> Result<AccountDir> {
        let accounts = self.private_subdir(&self.root, "accounts")?;
        let issuer = arkavo_ca_api::keys::hex_lower(
            digest(&SHA256, server.canonical().as_bytes()).as_ref(),
        );
        let dir = self.private_subdir(&accounts, &issuer)?;
        Ok(AccountDir {
            dir,
            directory: server.canonical(),
        })
    }

    /// The versions of one certificate name. `cert_name` must have passed
    /// [`crate::names::validate_cert_name`].
    ///
    /// # Errors
    /// Fails if a directory cannot be created or is not private.
    pub fn lineage(&self, cert_name: &str) -> Result<Lineage> {
        crate::names::validate_cert_name(cert_name)?;
        let archive_root = self.private_subdir(&self.root, "archive")?;
        let archive = self.private_subdir(&archive_root, cert_name)?;
        let live = self.private_subdir(&self.root, "live")?;
        Ok(Lineage {
            name: cert_name.to_owned(),
            archive,
            live,
        })
    }
}

/// What certark records about an account.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountMeta {
    /// Canonical directory URL of the issuer.
    pub directory: String,
    /// The account URL, exactly as the server returned it.
    pub account_url: String,
    /// The account key type.
    pub key_type: String,
}

/// The accounts held for one issuer, one per key type.
#[derive(Debug)]
pub struct AccountDir {
    dir: OwnedFd,
    directory: String,
}

impl AccountDir {
    /// Key types with a registered account: a key and its record.
    ///
    /// # Errors
    /// Fails if a directory cannot be inspected.
    pub fn registered_key_types(&self) -> Result<Vec<AccountKeyType>> {
        self.key_types_with(&[ACCOUNT_KEY_FILE, ACCOUNT_META_FILE])
    }

    /// Key types that have an account key on disk, registered or not. A
    /// key without a record is what a run leaves when the server refuses
    /// the registration or the run stops before the answer.
    ///
    /// # Errors
    /// Fails if a directory cannot be inspected.
    pub fn existing_key_types(&self) -> Result<Vec<AccountKeyType>> {
        self.key_types_with(&[ACCOUNT_KEY_FILE])
    }

    fn key_types_with(&self, files: &[&str]) -> Result<Vec<AccountKeyType>> {
        let mut found = Vec::new();
        for key_type in AccountKeyType::ALL {
            let slot = match fsx::open_dir_at(&self.dir, key_type.as_str()) {
                Ok(slot) => slot,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(Error::io("cannot open an account directory", err)),
            };
            let mut complete = true;
            for file in files {
                complete &= fsx::entry_kind_at(&slot, file)
                    .map_err(|err| Error::io("cannot inspect an account directory", err))?
                    .is_some();
            }
            if complete {
                found.push(key_type);
            }
        }
        Ok(found)
    }

    /// The account of one key type.
    ///
    /// # Errors
    /// Fails if the directory cannot be created or is not private.
    pub fn slot(&self, key_type: AccountKeyType) -> Result<AccountSlot> {
        let dir = fsx::ensure_dir_at(&self.dir, key_type.as_str(), PRIVATE_DIR)
            .map_err(|err| Error::io("cannot open the account directory", err))?;
        fsx::check_private_dir(&dir, "the account directory")?;
        Ok(AccountSlot {
            dir,
            key_type,
            directory: self.directory.clone(),
        })
    }
}

/// One account: a key file and, once registered, its record.
#[derive(Debug)]
pub struct AccountSlot {
    dir: OwnedFd,
    key_type: AccountKeyType,
    directory: String,
}

impl AccountSlot {
    /// The key type of this account.
    #[must_use]
    pub fn key_type(&self) -> AccountKeyType {
        self.key_type
    }

    /// Canonical directory URL of the issuer.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// Loads the account key, if there is one.
    ///
    /// # Errors
    /// Fails if the file is a symlink, is accessible by group or others, or
    /// is not a key of this type.
    pub fn load_key(&self) -> Result<Option<AccountKey>> {
        // A run stopped between linking the key into place and removing
        // its temporary name leaves a second name for it. Best effort: a
        // read-only directory must not stop the key being read.
        let _ = fsx::remove_leftovers(
            &self.dir,
            &fsx::temporary_prefix(ACCOUNT_KEY_FILE),
            FileType::RegularFile,
        );
        let Some(pem) =
            fsx::read_private_file_at(&self.dir, ACCOUNT_KEY_FILE, MAX_KEY_FILE, "the account key")?
        else {
            return Ok(None);
        };
        AccountKey::from_pkcs8_pem(self.key_type, &pem).map(Some)
    }

    /// Writes a new account key with mode 0600. Never replaces a key, and
    /// never leaves part of one: a full disk must not leave a file that
    /// every later run fails to parse.
    ///
    /// # Errors
    /// Fails if a key file already exists or cannot be written.
    pub fn save_key(&self, key: &AccountKey) -> Result<()> {
        let pem = key.to_pkcs8_pem()?;
        fsx::create_complete_file_at(&self.dir, ACCOUNT_KEY_FILE, PRIVATE_FILE, pem.as_bytes())
            .map_err(|err| Error::io("cannot write the account key", err))
    }

    /// Loads the account record, if the account is registered.
    ///
    /// # Errors
    /// Fails if the record is unreadable or belongs to another issuer.
    pub fn load_meta(&self) -> Result<Option<AccountMeta>> {
        let Some(text) = fsx::read_private_file_at(
            &self.dir,
            ACCOUNT_META_FILE,
            MAX_META_FILE,
            "the account record",
        )?
        else {
            return Ok(None);
        };
        let meta: AccountMeta = serde_json::from_str(&text)
            .map_err(|_| Error::Store("the account record is not valid".into()))?;
        if meta.directory != self.directory || meta.key_type != self.key_type.as_str() {
            return Err(Error::Store(
                "the account record belongs to another issuer or key type".into(),
            ));
        }
        Ok(Some(meta))
    }

    /// Writes the account record through one rename.
    ///
    /// # Errors
    /// Fails if the record cannot be written.
    pub fn save_meta(&self, account_url: &AcmeUrl) -> Result<()> {
        let meta = AccountMeta {
            directory: self.directory.clone(),
            account_url: account_url.as_str().to_owned(),
            key_type: self.key_type.as_str().to_owned(),
        };
        let text = serde_json::to_vec_pretty(&meta)
            .map_err(|_| Error::Store("cannot encode the account record".into()))?;
        fsx::replace_file_at(&self.dir, ACCOUNT_META_FILE, PRIVATE_FILE, &text)
            .map_err(|err| Error::io("cannot write the account record", err))
    }
}

/// What certark records beside a key and chain.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineageMeta {
    /// Canonical directory URL of the issuer.
    pub directory: String,
    /// The ACME profile.
    pub profile: String,
    /// The subscriber key type.
    pub key_type: String,
    /// The certificate's names, in request order.
    pub names: Vec<String>,
    /// The leaf's `notAfter`, RFC 3339. Informational: `certificates` reads
    /// the expiry from the certificate itself.
    pub not_after: String,
}

/// The versions of one certificate name and its `live` link.
#[derive(Debug)]
pub struct Lineage {
    name: String,
    archive: OwnedFd,
    live: OwnedFd,
}

impl Lineage {
    /// The version `live/<cert-name>` points to, if it exists.
    ///
    /// # Errors
    /// Fails if the entry is not a link certark made.
    pub fn current_version(&self) -> Result<Option<String>> {
        match fsx::entry_kind_at(&self.live, &self.name)
            .map_err(|err| Error::io("cannot inspect the live link", err))?
        {
            None => return Ok(None),
            Some(FileType::Symlink) => {}
            Some(_) => return Err(self.foreign_live()),
        }
        let target = rustix::fs::readlinkat(&self.live, self.name.as_str(), Vec::new())
            .map_err(|err| Error::io("cannot read the live link", err))?;
        let target = target.to_str().map_err(|_| self.foreign_live())?;
        let version = target
            .strip_prefix(&format!("../archive/{}/", self.name))
            .filter(|version| is_version(version))
            .ok_or_else(|| self.foreign_live())?;
        Ok(Some(version.to_owned()))
    }

    fn foreign_live(&self) -> Error {
        Error::Store(format!(
            "live/{} exists and is not a link certark created; move it away first",
            self.name
        ))
    }

    /// The record of the version that is live, if any.
    ///
    /// # Errors
    /// Fails if the live link or the record is not usable.
    pub fn current_meta(&self) -> Result<Option<LineageMeta>> {
        let Some(version) = self.current_version()? else {
            return Ok(None);
        };
        let dir = fsx::open_dir_at(&self.archive, &version)
            .map_err(|err| Error::io("cannot open the live version", err))?;
        let fd = rustix::fs::openat(
            &dir,
            LINEAGE_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| Error::io("cannot open the lineage record", err))?;
        let meta = serde_json::from_reader(io::Read::take(File::from(fd), MAX_META_FILE))
            .map_err(|_| Error::Store("the lineage record is not valid".into()))?;
        Ok(Some(meta))
    }

    /// Starts a new version: removes what an interrupted run left behind,
    /// creates a staging directory and writes the subscriber key into it
    /// with mode 0600.
    ///
    /// # Errors
    /// Fails if the staging directory or the key file cannot be created.
    pub fn stage(&self, key_pem: &str) -> Result<Staging> {
        self.remove_leftovers()?;
        let name = format!(
            "{STAGING_PREFIX}{}",
            fsx::random_suffix().map_err(|err| Error::io("cannot name a staging directory", err))?
        );
        rustix::fs::mkdirat(&self.archive, name.as_str(), Mode::RWXU)
            .map_err(|err| Error::io("cannot create a staging directory", err))?;
        let staging = Staging {
            archive: self
                .archive
                .try_clone()
                .map_err(|err| Error::io("cannot open the archive directory", err))?,
            dir: fsx::open_dir_at(&self.archive, &name)
                .map_err(|err| Error::io("cannot open the staging directory", err))?,
            name,
            published: false,
        };
        rustix::fs::fchmod(&staging.dir, Mode::RWXU)
            .map_err(|err| Error::io("cannot set the staging directory mode", err))?;
        fsx::write_new_file_at(&staging.dir, KEY_FILE, PRIVATE_FILE, key_pem.as_bytes())
            .map_err(|err| Error::io("cannot write the private key", err))?;
        Ok(staging)
    }

    fn remove_leftovers(&self) -> Result<()> {
        let io_error = |err| Error::io("cannot clean up after an interrupted run", err);
        // Only a directory with a name `stage` makes is removed.
        for entry in fsx::list_dir(&self.archive).map_err(io_error)? {
            if fsx::is_temporary_name(&entry, STAGING_PREFIX)
                && fsx::entry_kind_at(&self.archive, &entry).map_err(io_error)?
                    == Some(FileType::Directory)
            {
                fsx::remove_flat_dir_at(&self.archive, &entry).map_err(io_error)?;
            }
        }
        // One run at a time holds the lock, so a temporary link is a
        // leftover. Only a symlink with a name `switch` makes is removed.
        for entry in fsx::list_dir(&self.live).map_err(io_error)? {
            if fsx::is_temporary_name(&entry, TEMPORARY_LINK_PREFIX)
                && fsx::entry_kind_at(&self.live, &entry).map_err(io_error)?
                    == Some(FileType::Symlink)
            {
                rustix::fs::unlinkat(&self.live, entry.as_str(), AtFlags::empty())
                    .map_err(|err| io_error(err.into()))?;
            }
        }
        Ok(())
    }

    fn versions(&self) -> Result<Vec<(u64, String)>> {
        let mut versions: Vec<(u64, String)> = fsx::list_dir(&self.archive)
            .map_err(|err| Error::io("cannot list the archive directory", err))?
            .into_iter()
            .filter(|name| is_version(name))
            .filter_map(|name| name.parse::<u64>().ok().map(|number| (number, name)))
            .collect();
        versions.sort();
        Ok(versions)
    }

    /// Points `live/<cert-name>` at a published version. This is the one
    /// step readers can observe: a temporary symlink is renamed over the
    /// link, and the directory is synced.
    ///
    /// # Errors
    /// Fails, leaving the previous link in place, if the link cannot be
    /// replaced or `live/<cert-name>` is not a link certark created. An
    /// error always means the previous pair is still live.
    pub fn switch(&self, published: &Published) -> Result<()> {
        // Refuses a foreign file or directory at the link's name.
        let _ = self.current_version()?;
        // The temporary name does not include the certificate name, so a
        // name of any accepted length fits in one path component.
        let temporary = format!(
            "{TEMPORARY_LINK_PREFIX}{}",
            fsx::random_suffix().map_err(|err| Error::io("cannot name a temporary link", err))?
        );
        let target = format!("../archive/{}/{}", self.name, published.version);
        rustix::fs::symlinkat(target.as_str(), &self.live, temporary.as_str())
            .map_err(|err| Error::io("cannot create the new live link", err))?;
        if let Err(err) =
            rustix::fs::renameat(&self.live, temporary.as_str(), &self.live, self.name.as_str())
        {
            let _ = rustix::fs::unlinkat(&self.live, temporary.as_str(), AtFlags::empty());
            return Err(Error::io("cannot switch the live link", err));
        }
        // The new pair is live from here on, so nothing below may report
        // the switch as failed.
        if let Err(err) = fsx::sync_dir(&self.live) {
            tracing::warn!(
                error = %err,
                "the new certificate is live, but the directory could not be synced to disk"
            );
        }
        Ok(())
    }

    /// Deletes every version except `keep`, so old private keys do not
    /// collect. certark keeps the live version and the one before it.
    ///
    /// # Errors
    /// Fails if a version cannot be removed. The live pair is not affected.
    pub fn prune(&self, keep: &[&str]) -> Result<()> {
        for (_, version) in self.versions()? {
            if !keep.contains(&version.as_str()) {
                fsx::remove_flat_dir_at(&self.archive, &version)
                    .map_err(|err| Error::io("cannot remove an old version", err))?;
            }
        }
        fsx::sync_dir(&self.archive).map_err(|err| Error::io("cannot sync the archive directory", err))
    }

    /// Removes a published version that will not go live.
    ///
    /// # Errors
    /// Fails if the version is the live one or cannot be removed.
    pub fn discard(&self, published: &Published) -> Result<()> {
        if self.current_version()?.as_deref() == Some(published.version()) {
            return Err(Error::Store("the live version cannot be discarded".into()));
        }
        fsx::remove_flat_dir_at(&self.archive, published.version())
            .map_err(|err| Error::io("cannot remove the unused version", err))?;
        fsx::sync_dir(&self.archive).map_err(|err| Error::io("cannot sync the archive directory", err))
    }
}

fn is_version(name: &str) -> bool {
    name.len() >= 4 && name.len() <= 18 && name.bytes().all(|b| b.is_ascii_digit())
}

/// A version being written. Dropping it before [`Staging::publish`] removes
/// it, key included.
#[derive(Debug)]
pub struct Staging {
    archive: OwnedFd,
    dir: OwnedFd,
    name: String,
    published: bool,
}

impl Staging {
    /// Writes the chain and the lineage record beside the key and syncs the
    /// staging directory.
    ///
    /// # Errors
    /// Fails if a file cannot be written.
    pub fn write_chain(&self, chain_pem: &str, meta: &LineageMeta) -> Result<()> {
        fsx::write_new_file_at(&self.dir, CHAIN_FILE, PUBLIC_FILE, chain_pem.as_bytes())
            .map_err(|err| Error::io("cannot write the certificate chain", err))?;
        let record = serde_json::to_vec_pretty(meta)
            .map_err(|_| Error::Store("cannot encode the lineage record".into()))?;
        fsx::write_new_file_at(&self.dir, LINEAGE_FILE, PUBLIC_FILE, &record)
            .map_err(|err| Error::io("cannot write the lineage record", err))?;
        fsx::sync_dir(&self.dir).map_err(|err| Error::io("cannot sync the staging directory", err))
    }

    /// Gives the version its number and syncs the archive directory. The
    /// version is complete on disk but not yet live.
    ///
    /// # Errors
    /// Fails if the directory cannot be renamed.
    pub fn publish(mut self, lineage: &Lineage) -> Result<Published> {
        let next = lineage
            .versions()?
            .last()
            .map_or(1, |(number, _)| number.saturating_add(1));
        let version = format!("{next:04}");
        rustix::fs::renameat(
            &self.archive,
            self.name.as_str(),
            &self.archive,
            version.as_str(),
        )
        .map_err(|err| Error::io("cannot publish the new version", err))?;
        // From here the directory has its number. If the sync fails, `Drop`
        // removes it under that name, so no unused version is left behind.
        self.name.clone_from(&version);
        fsx::sync_dir(&self.archive)
            .map_err(|err| Error::io("cannot sync the archive directory", err))?;
        self.published = true;
        Ok(Published { version })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.published {
            let _ = fsx::remove_flat_dir_at(&self.archive, &self.name);
        }
    }
}

/// A complete version that is not necessarily live yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    version: String,
}

impl Published {
    /// The version's directory name, for example `0003`.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}
