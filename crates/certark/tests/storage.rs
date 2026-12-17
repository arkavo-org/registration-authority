//! The configuration directory: the pair switch, what a reader can see,
//! pruning, and what certark refuses to touch. No network.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use arkavo_ca_api::{MlDsaKey, MlDsaLevel};
use certark::Error;
use certark::keys::{AccountKey, AccountKeyType};
use certark::store::{CHAIN_FILE, ConfigDir, KEY_FILE, Lineage, LineageMeta, Published};
use certark::url::AcmeUrl;
use common::{CertAlgorithm, CertSpec, find_files, mode_of, unix_now};

const NAME: &str = "svc.example.test";

fn meta() -> LineageMeta {
    LineageMeta {
        directory: "https://ra.example.test/acme/directory".into(),
        profile: "mtc".into(),
        key_type: "ml-dsa-65".into(),
        names: vec![NAME.into()],
        not_after: "2030-01-01T00:00:00Z".into(),
    }
}

/// Installs version `n` with recognisable contents.
fn install(lineage: &Lineage, n: u32) -> Published {
    let staging = lineage.stage(&format!("key-{n}")).unwrap();
    staging.write_chain(&format!("chain-{n}"), &meta()).unwrap();
    let published = staging.publish(lineage).unwrap();
    lineage.switch(&published).unwrap();
    published
}

/// What a reader that opens the two stable paths sees.
fn pair(live: &Path) -> (String, String) {
    (
        std::fs::read_to_string(live.join(KEY_FILE)).unwrap(),
        std::fs::read_to_string(live.join(CHAIN_FILE)).unwrap(),
    )
}

fn old_pair() -> (String, String) {
    ("key-1".into(), "chain-1".into())
}

fn staging_dirs(config: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(config.join("archive").join(NAME))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with('.'))
        .collect()
}

#[test]
fn the_pair_changes_in_one_step() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live = config.live_path(NAME);
    assert_eq!(lineage.current_version().unwrap(), None);
    install(&lineage, 1);
    assert_eq!(pair(&live), old_pair());

    // The new key is on disk, in a directory no reader looks at.
    let staging = lineage.stage("key-2").unwrap();
    assert_eq!(pair(&live), old_pair(), "after the new key is written");
    assert_eq!(find_files(dir.path(), KEY_FILE).len(), 2);

    staging.write_chain("chain-2", &meta()).unwrap();
    assert_eq!(pair(&live), old_pair(), "after the new chain is written");

    let published = staging.publish(&lineage).unwrap();
    assert_eq!(published.version(), "0002");
    assert_eq!(
        pair(&live),
        old_pair(),
        "after the version directory is complete"
    );
    assert_eq!(lineage.current_version().unwrap().as_deref(), Some("0001"));

    // One rename of a symlink is the only step a reader can observe.
    lineage.switch(&published).unwrap();
    assert_eq!(pair(&live), ("key-2".into(), "chain-2".into()));
    assert_eq!(lineage.current_version().unwrap().as_deref(), Some("0002"));
    assert_eq!(
        std::fs::read_link(&live).unwrap(),
        Path::new("../archive").join(NAME).join("0002")
    );

    // Modes: the key is private, the chain is not, whatever the umask.
    let version = std::fs::canonicalize(&live).unwrap();
    assert_eq!(mode_of(&version), 0o700);
    assert_eq!(mode_of(&version.join(KEY_FILE)), 0o600);
    assert_eq!(mode_of(&version.join(CHAIN_FILE)), 0o644);
    assert!(staging_dirs(dir.path()).is_empty());
}

#[test]
fn a_run_that_stops_at_any_step_leaves_the_old_pair() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live = config.live_path(NAME);
    install(&lineage, 1);

    // Stopped after the key was written: the error path drops the staging
    // directory, and the new key goes with it.
    drop(lineage.stage("key-2").unwrap());
    assert_eq!(pair(&live), old_pair());
    assert!(staging_dirs(dir.path()).is_empty());
    assert_eq!(find_files(dir.path(), KEY_FILE).len(), 1);

    // Stopped after the chain was written.
    let staging = lineage.stage("key-2").unwrap();
    staging.write_chain("chain-2", &meta()).unwrap();
    drop(staging);
    assert_eq!(pair(&live), old_pair());
    assert!(staging_dirs(dir.path()).is_empty());

    // Killed with a staging directory on disk: `Drop` never ran. The old
    // pair is live, and the next run removes the leftover.
    let staging = lineage.stage("key-2").unwrap();
    staging.write_chain("chain-2", &meta()).unwrap();
    std::mem::forget(staging);
    assert_eq!(staging_dirs(dir.path()).len(), 1);
    assert_eq!(pair(&live), old_pair());
    let staging = lineage.stage("key-3").unwrap();
    assert_eq!(
        staging_dirs(dir.path()).len(),
        1,
        "only the new staging directory"
    );
    drop(staging);

    // Killed between publishing the version and switching: the version is
    // complete but not live.
    let staging = lineage.stage("key-2").unwrap();
    staging.write_chain("chain-2", &meta()).unwrap();
    let unused = staging.publish(&lineage).unwrap();
    assert_eq!(unused.version(), "0002");
    assert_eq!(pair(&live), old_pair());
    assert_eq!(lineage.current_version().unwrap().as_deref(), Some("0001"));

    // The next run takes the next number and removes the unused version.
    let published = install(&lineage, 3);
    assert_eq!(published.version(), "0003");
    lineage.prune(&["0003", "0001"]).unwrap();
    assert_eq!(pair(&live), ("key-3".into(), "chain-3".into()));
    let archive = dir.path().join("archive").join(NAME);
    assert!(archive.join("0001").is_dir());
    assert!(!archive.join("0002").exists());
    assert!(archive.join("0003").is_dir());
}

#[test]
fn a_failed_switch_leaves_the_old_pair() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live = config.live_path(NAME);
    install(&lineage, 1);
    let staging = lineage.stage("key-2").unwrap();
    staging.write_chain("chain-2", &meta()).unwrap();
    let published = staging.publish(&lineage).unwrap();

    // root ignores directory permissions, so this step needs another user.
    if !rustix::process::geteuid().is_root() {
        let live_dir = dir.path().join("live");
        std::fs::set_permissions(&live_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = lineage.switch(&published).unwrap_err();
        std::fs::set_permissions(&live_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(err, Error::Io { .. }), "{err}");
        assert_eq!(pair(&live), old_pair());
        assert_eq!(
            std::fs::read_dir(&live_dir).unwrap().count(),
            1,
            "no temporary link left"
        );
    }

    // Something that is not certark's link at the stable name is not replaced.
    std::fs::remove_file(&live).unwrap();
    std::fs::create_dir(&live).unwrap();
    std::fs::write(live.join("mine"), "keep").unwrap();
    let err = lineage.switch(&published).unwrap_err();
    assert!(matches!(err, Error::Store(_)), "{err}");
    assert_eq!(std::fs::read_to_string(live.join("mine")).unwrap(), "keep");
    std::fs::remove_dir_all(&live).unwrap();
    std::os::unix::fs::symlink("/etc", &live).unwrap();
    let err = lineage.switch(&published).unwrap_err();
    assert!(matches!(err, Error::Store(_)), "{err}");
    assert_eq!(std::fs::read_link(&live).unwrap(), Path::new("/etc"));
}

#[test]
fn old_versions_are_pruned_to_the_current_and_the_previous() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let mut previous: Option<String> = None;
    for n in 1..=4 {
        let published = install(&lineage, n);
        let mut keep = vec![published.version()];
        if let Some(previous) = &previous {
            keep.push(previous);
        }
        lineage.prune(&keep).unwrap();
        previous = Some(published.version().to_owned());
    }
    let mut versions: Vec<String> = std::fs::read_dir(dir.path().join("archive").join(NAME))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    versions.sort();
    assert_eq!(versions, ["0003", "0004"]);
    assert_eq!(find_files(dir.path(), KEY_FILE).len(), 2);
}

/// A reader that resolves the directory once and reads both files from it
/// never sees a mixed pair.
#[test]
fn a_reader_that_resolves_the_directory_once_always_gets_a_pair() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live = config.live_path(NAME);
    install(&lineage, 1);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut reads = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let Ok(version) = std::fs::canonicalize(&live) else {
                    continue;
                };
                // A version this old may have been pruned; a reader starts over.
                let (Ok(key), Ok(chain)) = (
                    std::fs::read_to_string(version.join(KEY_FILE)),
                    std::fs::read_to_string(version.join(CHAIN_FILE)),
                ) else {
                    continue;
                };
                assert_eq!(
                    key.trim_start_matches("key-"),
                    chain.trim_start_matches("chain-"),
                    "a mixed pair was read"
                );
                reads += 1;
            }
            reads
        })
    };
    let mut previous = "0001".to_owned();
    for n in 2..=200 {
        let published = install(&lineage, n);
        lineage.prune(&[published.version(), &previous]).unwrap();
        previous = published.version().to_owned();
    }
    stop.store(true, Ordering::Relaxed);
    assert!(
        reader.join().unwrap() > 0,
        "the reader read at least one pair"
    );
}

/// A reader that opens the two stable paths separately can read across a
/// switch. It detects that by comparing the key with the certificate and
/// reads again, which the README tells readers to do.
#[test]
fn a_reader_that_opens_the_files_separately_checks_and_retries() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live = config.live_path(NAME);
    install(&lineage, 1);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let (mut pairs, mut retries) = (0u32, 0u32);
            while !stop.load(Ordering::Relaxed) {
                let mut attempts = 0;
                loop {
                    attempts += 1;
                    assert!(attempts < 1000, "a matching pair was never read");
                    // A read can also fail outright. On a GitHub macOS
                    // runner one open through the link failed with EINVAL
                    // while this test switched hundreds of times a second;
                    // the cause is not established. A reader treats a
                    // failed read like a mismatch and reads again.
                    let key = std::fs::read_to_string(live.join(KEY_FILE));
                    std::thread::yield_now();
                    let chain = std::fs::read_to_string(live.join(CHAIN_FILE));
                    if let (Ok(key), Ok(chain)) = (key, chain)
                        && key.trim_start_matches("key-") == chain.trim_start_matches("chain-")
                    {
                        break;
                    }
                    retries += 1;
                }
                pairs += 1;
            }
            (pairs, retries)
        })
    };
    let mut previous = "0001".to_owned();
    for n in 2..=200 {
        let published = install(&lineage, n);
        lineage.prune(&[published.version(), &previous]).unwrap();
        previous = published.version().to_owned();
    }
    stop.store(true, Ordering::Relaxed);
    let (pairs, _retries) = reader.join().unwrap();
    assert!(pairs > 0);
}

#[test]
fn hostile_certificate_names_are_refused() {
    let outer = common::private_tempdir();
    let dir = outer.path().join("config");
    let config = ConfigDir::open_locked(&dir).unwrap();
    for name in [
        "",
        ".",
        "..",
        "../escape",
        "a/b",
        "/etc",
        ".hidden",
        "-flag",
        "a b",
        "a\0b",
        "a\nb",
        ".tmp-0123456789abcdef",
        ".staging-0123456789abcdef",
        ".lock",
        "naïve.example",
        &"a".repeat(254),
    ] {
        assert!(config.lineage(name).is_err(), "accepted {name:?}");
    }
    assert!(!outer.path().join("escape").exists());
    let created: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".lock")
        .collect();
    assert!(created.is_empty(), "created {created:?}");
}

#[test]
fn the_configuration_directory_must_be_private_and_unshared() {
    let outer = common::private_tempdir();

    // Created with mode 0700, including missing parents.
    let fresh = outer.path().join("a/b/config");
    let config = ConfigDir::open_locked(&fresh).unwrap();
    assert_eq!(mode_of(&fresh), 0o700);

    // One run at a time.
    let err = ConfigDir::open_locked(&fresh).unwrap_err();
    assert!(err.to_string().contains("another certark run"), "{err}");
    drop(config);
    ConfigDir::open_locked(&fresh).unwrap();

    // Writable by others.
    let loose = outer.path().join("loose");
    std::fs::create_dir(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = ConfigDir::open_locked(&loose).unwrap_err();
    assert!(
        err.to_string().contains("writable by group or others"),
        "{err}"
    );

    // A symlink in place of the directory, or of a directory inside it.
    let target = outer.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = outer.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(ConfigDir::open_locked(&link).is_err());
    let config_path = outer.path().join("config");
    let config = ConfigDir::open_locked(&config_path).unwrap();
    std::os::unix::fs::symlink(&target, config_path.join("archive")).unwrap();
    assert!(config.lineage(NAME).is_err());
    std::os::unix::fs::symlink(&target, config_path.join("accounts")).unwrap();
    let server = AcmeUrl::parse("https://ra.example.test/acme/directory").unwrap();
    assert!(config.accounts(&server).is_err());
    assert_eq!(
        std::fs::read_dir(&target).unwrap().count(),
        0,
        "nothing written through a link"
    );
}

#[test]
fn account_files_are_private_and_per_issuer() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let server = AcmeUrl::parse("https://ra.example.test/acme/directory").unwrap();
    let other = AcmeUrl::parse("https://acme-staging-v02.api.letsencrypt.org/directory").unwrap();
    let accounts = config.accounts(&server).unwrap();
    assert!(accounts.existing_key_types().unwrap().is_empty());

    let slot = accounts.slot(AccountKeyType::Es256).unwrap();
    assert!(slot.load_key().unwrap().is_none());
    let key = AccountKey::generate(AccountKeyType::Es256).unwrap();
    slot.save_key(&key).unwrap();
    assert_eq!(
        accounts.existing_key_types().unwrap(),
        [AccountKeyType::Es256]
    );
    assert!(
        accounts.registered_key_types().unwrap().is_empty(),
        "a key alone is no account"
    );
    let key_path = find_files(dir.path(), "account_key.pem").remove(0);
    assert_eq!(mode_of(&key_path), 0o600);
    assert_eq!(
        slot.load_key().unwrap().unwrap().thumbprint(),
        key.thumbprint()
    );

    // A key is never replaced.
    let second = AccountKey::generate(AccountKeyType::Es256).unwrap();
    assert!(slot.save_key(&second).is_err());
    assert_eq!(
        slot.load_key().unwrap().unwrap().thumbprint(),
        key.thumbprint()
    );

    // The record is written through a rename and is private.
    assert!(slot.load_meta().unwrap().is_none());
    let account_url = AcmeUrl::parse("https://ra.example.test/acme/acct/1").unwrap();
    slot.save_meta(&account_url).unwrap();
    assert_eq!(
        slot.load_meta().unwrap().unwrap().account_url,
        account_url.as_str()
    );
    assert_eq!(
        accounts.registered_key_types().unwrap(),
        [AccountKeyType::Es256]
    );
    assert_eq!(
        mode_of(&find_files(dir.path(), "account.json").remove(0)),
        0o600
    );
    assert_eq!(
        std::fs::read_dir(key_path.parent().unwrap())
            .unwrap()
            .count(),
        2
    );

    // Another issuer has its own directory and no account yet.
    assert!(
        config
            .accounts(&other)
            .unwrap()
            .existing_key_types()
            .unwrap()
            .is_empty()
    );

    // A key file others can read, or a symlink, is refused.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = slot.load_key().unwrap_err();
    assert!(err.to_string().contains("expected mode 0600"), "{err}");
    let moved = dir.path().join("moved.pem");
    std::fs::rename(&key_path, &moved).unwrap();
    std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&moved, &key_path).unwrap();
    let err = slot.load_key().unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");
}

#[test]
fn downloaded_chains_are_checked_against_the_order() {
    let key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let public = key.public_key();
    let names = vec!["a.example.test".to_owned(), "b.example.test".to_owned()];
    let good = CertSpec::mtc(&public.spki_der(), &names);
    let check = |pem: &str| certark::chain::validate(pem, public, &names, SystemTime::now());

    let leaf = check(&good.pem()).unwrap();
    assert!(leaf.is_mtc);
    assert_eq!(leaf.not_after, Duration::from_secs(good.not_after));
    // An issuer certificate after the leaf is fine.
    check(&format!("{}{}", good.pem(), good.pem())).unwrap();

    let refused = |spec: &CertSpec, expected: &str| {
        let err = check(&spec.pem()).unwrap_err();
        assert!(matches!(err, Error::Certificate(_)), "{err}");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in {err}"
        );
    };
    let other_key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    refused(
        &CertSpec::mtc(&other_key.public_key().spki_der(), &names),
        "different key",
    );
    refused(
        &CertSpec::mtc(&public.spki_der(), &names[..1]),
        "exactly the requested names",
    );
    let mut extra = names.clone();
    extra.push("c.example.test".into());
    refused(
        &CertSpec::mtc(&public.spki_der(), &extra),
        "exactly the requested names",
    );
    let mut expired = good.clone();
    expired.not_before = unix_now() - 200;
    expired.not_after = unix_now() - 100;
    refused(&expired, "expired");
    let mut future = good.clone();
    future.not_before = unix_now() + 3600;
    refused(&future, "not valid yet");
    let mut classical = good.clone();
    classical.algorithm = CertAlgorithm::MlDsa65;
    refused(&classical, "not a Merkle Tree Certificate");
    let mut with_null = good.clone();
    with_null.algorithm = CertAlgorithm::MtcProofWithNull;
    refused(&with_null, "not a Merkle Tree Certificate");

    // Anything in the response that is not a certificate.
    let private = key.to_pkcs8_pem().unwrap();
    for pem in [
        format!("{}{}", good.pem(), private.as_str()),
        format!("{}{}", private.as_str(), good.pem()),
        format!(
            "{}-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n",
            good.pem()
        ),
        format!("<html>{}</html>", good.pem()),
        String::new(),
    ] {
        assert!(matches!(check(&pem), Err(Error::Certificate(_))));
    }
}

/// `fixtures/arkavo-ca-mtc.pem` was encoded by `SubscriberCertificate::to_der`
/// in certificate-authority's `mtc` crate (revision 36ec080, the one this
/// workspace pins) for two names and a placeholder ML-DSA-65 public key. Its
/// proof holds placeholder cosignatures. certark's tests cannot build one
/// themselves: that crate depends on a git source `deny.toml` does not allow.
#[test]
fn a_certificate_encoded_by_arkavo_ca_is_recognised() {
    let pem = include_str!("fixtures/arkavo-ca-mtc.pem");
    let certificates = certark::chain::parse_chain(pem).unwrap();
    assert_eq!(certificates.len(), 1);
    let leaf = certark::chain::inspect(&certificates[0]).unwrap();
    assert!(
        leaf.is_mtc,
        "id-alg-mtcProof with absent parameters in both fields"
    );
    assert_eq!(
        leaf.names.iter().map(String::as_str).collect::<Vec<_>>(),
        ["a.example.test", "b.example.test"]
    );
    assert_eq!(
        certark::chain::format_time(leaf.not_before),
        "2026-12-17T00:00:00Z"
    );
    assert_eq!(
        certark::chain::format_time(leaf.not_after),
        "2026-12-24T00:00:00Z"
    );

    // The whole check, at a time inside the validity period.
    let public = arkavo_ca_api::MlDsaPublicKey::from_spki_der(&leaf.spki_der).unwrap();
    assert_eq!(public.level(), MlDsaLevel::L65);
    let names = vec!["a.example.test".to_owned(), "b.example.test".to_owned()];
    let during = SystemTime::UNIX_EPOCH + leaf.not_before + Duration::from_secs(3600);
    certark::chain::validate(pem, &public, &names, during).unwrap();
    let after = SystemTime::UNIX_EPOCH + leaf.not_after + Duration::from_secs(1);
    assert!(certark::chain::validate(pem, &public, &names, after).is_err());
}

/// The case the stress test above only sometimes meets, step by step: the
/// key is opened before a switch and the chain after it.
#[test]
fn a_read_across_a_switch_is_detected_and_repeated() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live = config.live_path(NAME);
    install(&lineage, 1);

    let key = std::fs::read_to_string(live.join(KEY_FILE)).unwrap();
    install(&lineage, 2);
    let chain = std::fs::read_to_string(live.join(CHAIN_FILE)).unwrap();
    assert_eq!(
        (key.as_str(), chain.as_str()),
        ("key-1", "chain-2"),
        "a mixed pair"
    );

    // The reader's check sees the mismatch, and the second read is whole.
    assert_ne!(
        key.trim_start_matches("key-"),
        chain.trim_start_matches("chain-")
    );
    assert_eq!(pair(&live), ("key-2".into(), "chain-2".into()));
}

#[test]
fn the_longest_certificate_name_can_be_switched() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let name = format!("{}.example.test", "a".repeat(240));
    assert_eq!(name.len(), 253);
    let lineage = config.lineage(&name).unwrap();
    install(&lineage, 1);
    install(&lineage, 2);
    assert_eq!(
        pair(&config.live_path(&name)),
        ("key-2".into(), "chain-2".into())
    );
}

#[test]
fn a_partial_account_key_is_not_a_key_and_is_cleaned_up() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let server = AcmeUrl::parse("https://ra.example.test/acme/directory").unwrap();
    let accounts = config.accounts(&server).unwrap();
    let slot = accounts.slot(AccountKeyType::MlDsa65).unwrap();

    // What a run that stopped half way through the write leaves: a partial
    // temporary file, and nothing under the key's name.
    let slot_dir = std::fs::read_dir(dir.path().join("accounts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("ml-dsa-65");
    let partial = slot_dir.join(".account_key.pem.tmp-0123456789abcdef");
    std::fs::write(&partial, "-----BEGIN PRIVATE KEY-----\nMIIB").unwrap();
    assert!(
        accounts.existing_key_types().unwrap().is_empty(),
        "a partial write is not a key"
    );
    assert!(partial.exists(), "nothing has removed it yet");

    // The next run writes a whole key and removes the leftover.
    let key = AccountKey::generate(AccountKeyType::MlDsa65).unwrap();
    slot.save_key(&key).unwrap();
    assert!(!partial.exists());
    assert_eq!(
        slot.load_key().unwrap().unwrap().thumbprint(),
        key.thumbprint()
    );
    let names: Vec<String> = std::fs::read_dir(&slot_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["account_key.pem"]);
    assert_eq!(mode_of(&slot_dir.join("account_key.pem")), 0o600);

    // A second name for the key, left by a run that stopped after linking
    // it, goes when the key is next read. A file that only looks similar
    // is not certark's and stays.
    let second = slot_dir.join(".account_key.pem.tmp-fedcba9876543210");
    std::fs::hard_link(slot_dir.join("account_key.pem"), &second).unwrap();
    let notes = slot_dir.join(".account_key.pem.tmp-notes");
    std::fs::write(&notes, "mine").unwrap();
    slot.load_key().unwrap().unwrap();
    assert!(!second.exists());
    assert!(notes.exists());
}

/// Opening never changes a directory that was already there, whoever it
/// belongs to and wherever the path leads.
#[test]
fn an_existing_configuration_directory_is_checked_and_not_changed() {
    use std::os::unix::fs::PermissionsExt;

    let outer = common::private_tempdir();
    let existing = outer.path().join("existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o750)).unwrap();
    drop(ConfigDir::open_locked(&existing).unwrap());
    assert_eq!(mode_of(&existing), 0o750, "the mode was changed");

    // Reached through a symlinked parent, an existing directory is still
    // only checked: this one is refused, with its mode as it was.
    let shared = outer.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
    std::os::unix::fs::symlink(outer.path(), outer.path().join("link")).unwrap();
    let err = ConfigDir::open_locked(&outer.path().join("link/shared")).unwrap_err();
    assert!(
        err.to_string().contains("writable by group or others"),
        "{err}"
    );
    assert_eq!(mode_of(&shared), 0o775, "the mode was changed");

    // A new directory is private whatever the umask leaves.
    let new = outer.path().join("a/b/new");
    drop(ConfigDir::open_locked(&new).unwrap());
    assert_eq!(mode_of(&new), 0o700);

    // A path with no last name is a directory that is already there.
    std::fs::create_dir(existing.join("sub")).unwrap();
    std::fs::set_permissions(existing.join("sub"), std::fs::Permissions::from_mode(0o755)).unwrap();
    drop(ConfigDir::open_locked(&existing.join("sub/..")).unwrap());
    assert_eq!(mode_of(&existing), 0o750);
    assert!(ConfigDir::open_locked(&outer.path().join("missing/..")).is_err());
}

/// Only what `switch` itself makes is removed as a leftover.
#[test]
fn a_switch_removes_its_own_leftovers_and_nothing_else() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    install(&lineage, 1);
    let live = dir.path().join("live");
    let leftover = live.join(".tmp-0123456789abcdef");
    std::os::unix::fs::symlink("../archive/nowhere", &leftover).unwrap();
    let file = live.join(".tmp-backup");
    std::fs::write(&file, "mine").unwrap();
    let same_shape = live.join(".tmp-fedcba9876543210");
    std::fs::write(&same_shape, "a file, not a link").unwrap();
    let other_link = live.join(".tmp-link");
    std::os::unix::fs::symlink("elsewhere", &other_link).unwrap();
    // The same in the archive: a staging directory of an interrupted run,
    // and a directory that only starts the same way.
    let archive = dir.path().join("archive").join(NAME);
    let stale = archive.join(".staging-0123456789abcdef");
    std::fs::create_dir(&stale).unwrap();
    std::fs::write(stale.join(KEY_FILE), "stale").unwrap();
    let kept = archive.join(".staging-backup");
    std::fs::create_dir(&kept).unwrap();
    std::fs::write(kept.join("notes"), "mine").unwrap();

    install(&lineage, 2);

    assert!(
        leftover.symlink_metadata().is_err(),
        "the leftover link is gone"
    );
    assert!(
        file.exists() && same_shape.exists(),
        "other files are untouched"
    );
    assert!(
        other_link.symlink_metadata().is_ok(),
        "another link is untouched"
    );
    assert!(!stale.exists(), "the stale staging directory is gone");
    assert!(
        kept.join("notes").exists(),
        "another directory is untouched"
    );
    assert_eq!(
        pair(&config.live_path(NAME)),
        ("key-2".into(), "chain-2".into())
    );
}

/// A version that is complete but will not go live is removed without
/// touching the live pair.
#[test]
fn a_published_version_can_be_discarded_before_the_switch() {
    let dir = common::private_tempdir();
    let config = ConfigDir::open_locked(dir.path()).unwrap();
    let lineage = config.lineage(NAME).unwrap();
    let live_version = install(&lineage, 1);

    let staging = lineage.stage("key-2").unwrap();
    staging.write_chain("chain-2", &meta()).unwrap();
    let published = staging.publish(&lineage).unwrap();
    let version = published.version().to_owned();
    lineage.discard(published).unwrap();

    assert_eq!(pair(&config.live_path(NAME)), old_pair());
    let archive = dir.path().join("archive").join(NAME);
    assert!(!archive.join(&version).exists());
    assert!(
        lineage.discard(live_version).is_err(),
        "the live version is refused"
    );
    assert_eq!(pair(&config.live_path(NAME)), old_pair());

    // A version belongs to the certificate name it was published for.
    let other = config.lineage("other.example.test").unwrap();
    let staging = lineage.stage("key-3").unwrap();
    staging.write_chain("chain-3", &meta()).unwrap();
    let published = staging.publish(&lineage).unwrap();
    assert!(other.switch(&published).is_err());
    assert!(other.discard(published).is_err());
    assert_eq!(pair(&config.live_path(NAME)), old_pair());
}

/// No directory that another user could change decides where the
/// configuration directory is.
#[test]
fn a_configuration_directory_reached_through_a_shared_directory_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let outer = common::private_tempdir();
    let set_mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // Whatever the umask made of it.
    set_mode(outer.path(), 0o700);
    let refused = |path: &Path| {
        let err = ConfigDir::open_locked(path).unwrap_err();
        assert!(
            err.to_string().contains("writable by group or others"),
            "{err}"
        );
        assert!(err.to_string().contains("on the way to"), "{err}");
    };

    // Writable by group or by others, and not sticky: anybody with that
    // access can swap what a name in it leads to.
    for mode in [0o777, 0o775, 0o757] {
        let shared = outer.path().join(format!("shared-{mode:o}"));
        std::fs::create_dir(&shared).unwrap();
        set_mode(&shared, mode);
        refused(&shared.join("config"));
        assert!(!shared.join("config").exists(), "nothing was created");
        refused(&shared.join("a/b/config"));
        assert!(!shared.join("a").exists(), "nothing was created");

        // An existing private directory below it is refused all the same.
        set_mode(&shared, 0o700);
        std::fs::create_dir(shared.join("mine")).unwrap();
        set_mode(&shared.join("mine"), 0o700);
        set_mode(&shared, mode);
        refused(&shared.join("mine"));
        refused(&shared.join("mine/below"));
    }

    // A link is followed, and what it leads through is held to the rule.
    let shared = outer.path().join("shared-777");
    symlink(shared.join("mine"), outer.path().join("absolute-link")).unwrap();
    symlink("shared-777/mine", outer.path().join("relative-link")).unwrap();
    refused(&outer.path().join("absolute-link/config"));
    refused(&outer.path().join("relative-link/config"));

    // A link that leads through private directories only is fine.
    std::fs::create_dir_all(outer.path().join("private/inner")).unwrap();
    set_mode(&outer.path().join("private"), 0o755);
    set_mode(&outer.path().join("private/inner"), 0o755);
    symlink(
        outer.path().join("private"),
        outer.path().join("to-private"),
    )
    .unwrap();
    symlink("to-private/inner", outer.path().join("to-inner")).unwrap();
    drop(ConfigDir::open_locked(&outer.path().join("to-inner/config")).unwrap());
    assert_eq!(mode_of(&outer.path().join("private/inner/config")), 0o700);

    // The directory itself may not be a link, and links may not go round.
    let err = ConfigDir::open_locked(&outer.path().join("to-private")).unwrap_err();
    assert!(err.to_string().contains("is a symlink"), "{err}");
    symlink("loop-b", outer.path().join("loop-a")).unwrap();
    symlink("loop-a", outer.path().join("loop-b")).unwrap();
    let err = ConfigDir::open_locked(&outer.path().join("loop-a/config")).unwrap_err();
    assert!(err.to_string().contains("too many symlinks"), "{err}");

    // Something on the way that is not a directory.
    std::fs::write(outer.path().join("file"), "x").unwrap();
    let err = ConfigDir::open_locked(&outer.path().join("file/config")).unwrap_err();
    assert!(err.to_string().contains("is not a directory"), "{err}");
}

/// In a sticky directory such as `/tmp` nobody else can replace an entry
/// that belongs to this user, so such an entry is used; a name that is
/// missing there is created by this user.
#[test]
fn a_sticky_directory_on_the_way_is_accepted_for_this_users_entries() {
    use std::os::unix::fs::PermissionsExt;

    let outer = common::private_tempdir();
    // Whatever the umask made of it.
    std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let sticky = outer.path().join("sticky");
    std::fs::create_dir(&sticky).unwrap();
    std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(
        sticky.metadata().unwrap().permissions().mode() & 0o7777,
        0o1777
    );

    // Missing: created, private.
    drop(ConfigDir::open_locked(&sticky.join("new")).unwrap());
    assert_eq!(mode_of(&sticky.join("new")), 0o700);
    // There already, and this user's: used.
    drop(ConfigDir::open_locked(&sticky.join("new")).unwrap());
    drop(ConfigDir::open_locked(&sticky.join("new/below")).unwrap());
    // An entry of another user in a sticky directory cannot be made here
    // without a second user; `fsx`'s unit test covers the rule for it.
}

/// At the moment of installation a certificate must have started, with no
/// allowance for clock difference, and must have some validity left.
#[test]
fn a_certificate_must_be_usable_at_the_moment_it_is_installed() {
    let key = MlDsaKey::generate(MlDsaLevel::L44).unwrap();
    let public = key.public_key();
    let names = vec!["a.example.test".to_owned()];
    let spec = CertSpec::mtc(&public.spki_der(), &names);
    let pem = spec.pem();
    let at = |seconds: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    let margin = Duration::from_secs(60);
    let check = |now: u64| {
        certark::chain::validate_for_install(&pem, public, &names, at(now), margin)
            .map(|_| ())
            .map_err(|err| err.to_string())
    };

    assert_eq!(check(spec.not_before), Ok(()));
    assert_eq!(check(spec.not_after - 61), Ok(()));
    // The clock moved back to just before the start: the plain check
    // allows that much difference, this one does not.
    assert!(certark::chain::validate(&pem, public, &names, at(spec.not_before - 30)).is_ok());
    assert!(
        check(spec.not_before - 30)
            .unwrap_err()
            .contains("not valid yet")
    );
    assert!(
        check(spec.not_before - 1)
            .unwrap_err()
            .contains("not valid yet")
    );
    // Too little left.
    assert!(
        check(spec.not_after - 60)
            .unwrap_err()
            .contains("expires too soon")
    );
    assert!(
        check(spec.not_after - 1)
            .unwrap_err()
            .contains("expires too soon")
    );
    assert!(check(spec.not_after).unwrap_err().contains("expired"));
}

/// A directory this user may pass through but not list is passed, where
/// the system can open a directory for that alone.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_that_can_be_searched_but_not_read_is_passed() {
    use std::os::unix::fs::PermissionsExt;

    let outer = common::private_tempdir();
    std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let passage = outer.path().join("passage");
    std::fs::create_dir(&passage).unwrap();
    std::fs::create_dir(passage.join("config")).unwrap();
    std::fs::set_permissions(
        passage.join("config"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    // Search and write for the owner, no read: like /home for a user
    // other than root.
    std::fs::set_permissions(&passage, std::fs::Permissions::from_mode(0o300)).unwrap();
    let opened = ConfigDir::open_locked(&passage.join("config"));
    let created = ConfigDir::open_locked(&passage.join("new"));
    std::fs::set_permissions(&passage, std::fs::Permissions::from_mode(0o700)).unwrap();
    opened.unwrap();
    created.unwrap();
    assert_eq!(mode_of(&passage.join("new")), 0o700);
}

/// `certificates` holds the path to the same rule as `certonly`.
#[test]
fn listing_refuses_a_directory_reached_through_a_shared_one() {
    use std::os::unix::fs::PermissionsExt;

    let outer = common::private_tempdir();
    std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let shared = outer.path().join("shared");
    std::fs::create_dir_all(shared.join("config/live")).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = certark::certificates(&shared.join("config"), None).unwrap_err();
    assert!(
        err.to_string().contains("writable by group or others"),
        "{err}"
    );

    // The directory itself must be private too.
    let open = outer.path().join("open");
    std::fs::create_dir_all(open.join("live")).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o770)).unwrap();
    let err = certark::certificates(&open, None).unwrap_err();
    assert!(
        err.to_string().contains("writable by group or others"),
        "{err}"
    );

    // A directory that is not there is an empty list, and stays missing.
    let missing = outer.path().join("missing/config");
    assert!(certark::certificates(&missing, None).unwrap().is_empty());
    assert!(!outer.path().join("missing").exists());
}
