//! certark against `arkavo-ra` running in this process: real post-quantum
//! TLS, the server's real `http-01` client, and a stub CA.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::time::{Duration, SystemTime};

use arkavo_ca_api::{MlDsaKey, MlDsaLevel};
use certark::keys::{AccountKeyType, SubscriberKeyType};
use certark::store::{CHAIN_FILE, KEY_FILE, LINEAGE_FILE};
use certark::{Error, Http01Method, certonly};
use common::{
    CaMode, PORT_80, Ra, RaSetup, StaticServer, find_files, mode_of, pkcs8_private_key_form,
    private_key_der,
};

const NAME: &str = "svc.example.test";

fn leaf_of(live: &Path) -> certark::chain::Leaf {
    let pem = std::fs::read_to_string(live.join(CHAIN_FILE)).unwrap();
    let certificates = certark::chain::parse_chain(&pem).unwrap();
    certark::chain::inspect(&certificates[0]).unwrap()
}

/// The key in `live` belongs to the certificate in `live`.
fn assert_pair_matches(live: &Path) {
    let key_pem = std::fs::read_to_string(live.join(KEY_FILE)).unwrap();
    let key = MlDsaKey::from_pkcs8_der_any(&private_key_der(&key_pem)).unwrap();
    assert_eq!(key.public_key().spki_der(), leaf_of(live).spki_der);
}

fn assert_nothing_installed(config: &Path) {
    assert!(
        find_files(config, KEY_FILE).is_empty(),
        "a private key was left behind"
    );
    assert!(
        find_files(config, CHAIN_FILE).is_empty(),
        "a chain was left behind"
    );
    let live = config.join("live");
    if live.exists() {
        assert_eq!(
            std::fs::read_dir(live).unwrap().count(),
            0,
            "live/ has an entry"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_run_installs_a_matching_pair() {
    let _port = PORT_80.lock().await;
    let mut setup = RaSetup::new(&[NAME]);
    // More `logged` answers than the server polls for inside finalize, so
    // the order is still `processing` when finalize returns.
    setup.logged_polls = 7;
    let ra = Ra::start(setup).await;
    let config = tempfile::tempdir().unwrap();
    let config = config.path().join("certark");

    let issued = certonly(&ra.options(&config, &[NAME])).await.unwrap();

    assert_eq!(issued.cert_name, NAME);
    assert_eq!(issued.names, [NAME]);
    assert_eq!(issued.version, "0001");
    let live = config.join("live").join(NAME);
    assert_eq!(issued.key_path, live.join(KEY_FILE));
    assert_eq!(issued.chain_path, live.join(CHAIN_FILE));

    // Modes: private directories and keys, a world-readable chain.
    assert_eq!(mode_of(&config), 0o700);
    assert_eq!(mode_of(&config.join("archive")), 0o700);
    assert_eq!(mode_of(&config.join("accounts")), 0o700);
    assert_eq!(mode_of(&std::fs::canonicalize(&live).unwrap()), 0o700);
    assert_eq!(
        mode_of(&std::fs::canonicalize(live.join(KEY_FILE)).unwrap()),
        0o600
    );
    assert_eq!(
        mode_of(&std::fs::canonicalize(live.join(CHAIN_FILE)).unwrap()),
        0o644
    );
    let account_keys = find_files(&config.join("accounts"), "account_key.pem");
    let account_records = find_files(&config.join("accounts"), "account.json");
    assert_eq!((account_keys.len(), account_records.len()), (1, 1));
    assert_eq!(mode_of(&account_keys[0]), 0o600);
    assert_eq!(mode_of(&account_records[0]), 0o600);
    assert!(
        account_keys[0].parent().unwrap().ends_with("es256"),
        "ES256 is the default"
    );

    // The subscriber key is PKCS#8 in the RFC 9881 seed form: a
    // context-specific [0] holding 32 bytes.
    let key_pem = std::fs::read_to_string(live.join(KEY_FILE)).unwrap();
    let (choice, length, algorithm) = pkcs8_private_key_form(&key_pem);
    assert_eq!((choice, length), (0x80, 32), "seed form");
    assert_eq!(
        algorithm.to_string(),
        "2.16.840.1.101.3.4.3.18",
        "ML-DSA-65 is the default for the mtc profile"
    );

    // The account key and the subscriber key are different keys.
    let account_pem = std::fs::read_to_string(&account_keys[0]).unwrap();
    assert_ne!(private_key_der(&account_pem), private_key_der(&key_pem));

    // The certificate is an MTC for the key and the name.
    let leaf = leaf_of(&live);
    assert!(leaf.is_mtc);
    assert_eq!(leaf.names.iter().collect::<Vec<_>>(), [NAME]);
    assert_pair_matches(&live);
    assert!(live.join(LINEAGE_FILE).is_file());

    // The server validated over http-01 and asked the CA once.
    assert_eq!(ra.http01.tokens().len(), 1);
    let issues = ra.ca.issues();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].identifiers[0].value, NAME);
    assert!(
        ra.ca.status_polls() > 7,
        "the order was polled while processing"
    );

    // `certificates` reads the expiry from the installed certificate.
    let listed = certark::certificates(&config, None).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, NAME);
    assert_eq!(listed[0].names, [NAME]);
    assert_eq!(listed[0].not_after, Some(leaf.not_after));
    assert_eq!(listed[0].profile.as_deref(), Some("mtc"));
    let text = certark::render_certificates(&listed, SystemTime::now());
    assert!(
        text.contains("Certificate Name: svc.example.test"),
        "{text}"
    );
    assert!(text.contains("(VALID: 6 days)"), "{text}");
    assert!(text.contains(&format!(
        "Private Key Path: {}",
        live.join(KEY_FILE).display()
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_again_reuses_the_account_and_replaces_the_pair() {
    let _port = PORT_80.lock().await;
    let ra = Ra::start(RaSetup::new(&[NAME])).await;
    let config = tempfile::tempdir().unwrap();
    let config = config.path().to_owned();
    let options = ra.options(&config, &[NAME]);
    let live = config.join("live").join(NAME);
    let archive = config.join("archive").join(NAME);

    let first = certonly(&options).await.unwrap();
    let account_key = find_files(&config.join("accounts"), "account_key.pem");
    let account_record = find_files(&config.join("accounts"), "account.json");
    let account_key_before = std::fs::read(&account_key[0]).unwrap();
    let account_before = std::fs::read(&account_record[0]).unwrap();
    let key_one = std::fs::read(live.join(KEY_FILE)).unwrap();

    let second = certonly(&options).await.unwrap();
    assert_eq!(
        (first.version.as_str(), second.version.as_str()),
        ("0001", "0002")
    );
    assert_eq!(
        find_files(&config.join("accounts"), "account_key.pem"),
        account_key
    );
    assert_eq!(std::fs::read(&account_key[0]).unwrap(), account_key_before);
    assert_eq!(std::fs::read(&account_record[0]).unwrap(), account_before);
    let key_two = std::fs::read(live.join(KEY_FILE)).unwrap();
    assert_ne!(key_one, key_two, "each run creates a new subscriber key");
    assert_pair_matches(&live);
    assert_eq!(
        std::fs::read_link(&live).unwrap(),
        Path::new("../archive").join(NAME).join("0002")
    );
    assert!(
        archive.join("0001").is_dir(),
        "the previous version is kept"
    );

    let third = certonly(&options).await.unwrap();
    assert_eq!(third.version, "0003");
    assert_pair_matches(&live);
    assert!(
        !archive.join("0001").exists(),
        "the oldest version is removed"
    );
    assert!(archive.join("0002").is_dir());
    assert!(archive.join("0003").is_dir());
    assert_eq!(
        find_files(&config, KEY_FILE).len(),
        2,
        "two private keys at most"
    );
    assert_eq!(ra.ca.issues().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webroot_run_writes_and_removes_the_challenge_file() {
    let _port = PORT_80.lock().await;
    let ra = Ra::start(RaSetup::new(&[NAME])).await;
    let webroot = tempfile::tempdir().unwrap();
    let _web_server = StaticServer::start(webroot.path()).await;
    let config = tempfile::tempdir().unwrap();
    let mut options = ra.options(config.path(), &[NAME]);
    options.method = Http01Method::Webroot {
        path: webroot.path().to_owned(),
    };

    certonly(&options).await.unwrap();

    assert_pair_matches(&config.path().join("live").join(NAME));
    let challenge_dir = webroot.path().join(".well-known/acme-challenge");
    assert_eq!(
        std::fs::read_dir(challenge_dir).unwrap().count(),
        0,
        "the challenge file was removed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_names_in_one_certificate() {
    let _port = PORT_80.lock().await;
    let names = ["a.example.test", "b.example.test"];
    let ra = Ra::start(RaSetup::new(&names)).await;
    let config = tempfile::tempdir().unwrap();
    let mut options = ra.options(config.path(), &names);
    options.key_type = Some(SubscriberKeyType::MlDsa87);

    let issued = certonly(&options).await.unwrap();

    assert_eq!(
        issued.cert_name, "a.example.test",
        "the first name names the certificate"
    );
    let live = config.path().join("live/a.example.test");
    let leaf = leaf_of(&live);
    assert_eq!(
        leaf.names.iter().map(String::as_str).collect::<Vec<_>>(),
        names
    );
    assert_pair_matches(&live);
    let key_pem = std::fs::read_to_string(live.join(KEY_FILE)).unwrap();
    let (choice, length, algorithm) = pkcs8_private_key_form(&key_pem);
    assert_eq!((choice, length), (0x80, 32));
    assert_eq!(
        algorithm.to_string(),
        "2.16.840.1.101.3.4.3.19",
        "ML-DSA-87"
    );
    assert_eq!(ra.http01.tokens().len(), 2, "one challenge per name");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ml_dsa_account_keys_work_where_the_server_requires_them() {
    let _port = PORT_80.lock().await;
    let mut setup = RaSetup::new(&[NAME]);
    setup.require_pq_account_jws = true;
    let ra = Ra::start(setup).await;

    for (key_type, level) in [
        (AccountKeyType::MlDsa44, MlDsaLevel::L44),
        (AccountKeyType::MlDsa65, MlDsaLevel::L65),
        (AccountKeyType::MlDsa87, MlDsaLevel::L87),
    ] {
        let config = tempfile::tempdir().unwrap();
        let mut options = ra.options(config.path(), &[NAME]);
        options.account_key_type = Some(key_type);
        certonly(&options).await.unwrap();

        let live = config.path().join("live").join(NAME);
        assert_pair_matches(&live);
        let account_keys = find_files(&config.path().join("accounts"), "account_key.pem");
        assert_eq!(account_keys.len(), 1);
        assert!(
            account_keys[0]
                .parent()
                .unwrap()
                .ends_with(key_type.as_str())
        );
        let account_pem = std::fs::read_to_string(&account_keys[0]).unwrap();
        let (choice, length, _) = pkcs8_private_key_form(&account_pem);
        assert_eq!(
            (choice, length),
            (0x80, 32),
            "the account key is in seed form too"
        );
        let account = MlDsaKey::from_pkcs8_der(level, &private_key_der(&account_pem)).unwrap();
        assert_ne!(
            account.public_key().spki_der(),
            leaf_of(&live).spki_der,
            "the account key is not the certificate key"
        );

        // A second run finds the account by its key type without the flag.
        options.account_key_type = None;
        let again = certonly(&options).await.unwrap();
        assert_eq!(again.version, "0002");
        assert_eq!(
            find_files(&config.path().join("accounts"), "account_key.pem"),
            account_keys
        );
    }

    // The default ES256 key is refused there, and the error says why.
    let config = tempfile::tempdir().unwrap();
    let err = certonly(&ra.options(config.path(), &[NAME]))
        .await
        .unwrap_err();
    assert_eq!(err.acme_kind(), Some("badSignatureAlgorithm"), "{err}");
    assert_nothing_installed(config.path());
    assert!(
        find_files(config.path(), "account.json").is_empty(),
        "no account was recorded"
    );

    // The refused key stays on disk without a record. After a run with an
    // ML-DSA key in the same directory, a run without the flag uses the
    // one registered account.
    assert_eq!(find_files(config.path(), "account_key.pem").len(), 1);
    let mut options = ra.options(config.path(), &[NAME]);
    options.account_key_type = Some(AccountKeyType::MlDsa65);
    certonly(&options).await.unwrap();
    assert_eq!(find_files(config.path(), "account_key.pem").len(), 2);
    let again = certonly(&ra.options(config.path(), &[NAME])).await.unwrap();
    assert_eq!(again.version, "0002");
    let records = find_files(config.path(), "account.json");
    assert_eq!(records.len(), 1);
    assert!(records[0].parent().unwrap().ends_with("ml-dsa-65"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_happen_before_an_account_or_order_exists() {
    let _port = PORT_80.lock().await;
    let ra = Ra::start(RaSetup::new(&[NAME])).await;

    // A profile the server does not advertise.
    let config = tempfile::tempdir().unwrap();
    let mut options = ra.options(config.path(), &[NAME]);
    options.profile = Some("mtcshortlived".into());
    let err = certonly(&options).await.unwrap_err();
    assert!(matches!(err, Error::Usage(_)), "{err}");
    assert!(
        err.to_string()
            .contains("does not advertise profile `mtcshortlived`"),
        "{err}"
    );
    assert!(err.to_string().contains("advertised: mtc"), "{err}");
    assert!(find_files(config.path(), "account_key.pem").is_empty());

    // No agreement to the terms of service.
    let mut options = ra.options(config.path(), &[NAME]);
    options.agree_tos = false;
    let err = certonly(&options).await.unwrap_err();
    assert!(matches!(err, Error::Usage(_)), "{err}");
    assert!(err.to_string().contains("--agree-tos"), "{err}");
    assert!(
        err.to_string().contains("https://"),
        "the terms URL is shown: {err}"
    );
    assert!(
        find_files(config.path(), "account_key.pem").is_empty(),
        "no account key"
    );
    assert!(
        find_files(config.path(), "account.json").is_empty(),
        "no account"
    );
    assert_nothing_installed(config.path());
    assert!(ra.http01.tokens().is_empty());
    assert!(ra.ca.issues().is_empty());

    // With agreement the same directory works, and then a different set of
    // names under the same certificate name is refused without an order.
    let options = ra.options(config.path(), &[NAME]);
    certonly(&options).await.unwrap();
    let mut other = ra.options(config.path(), &["other.example.test"]);
    other.cert_name = Some(NAME.into());
    let err = certonly(&other).await.unwrap_err();
    assert!(matches!(err, Error::Usage(_)), "{err}");
    assert!(err.to_string().contains("--cert-name"), "{err}");
    assert_eq!(ra.ca.issues().len(), 1);
    assert_pair_matches(&config.path().join("live").join(NAME));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacceptable_chain_installs_nothing() {
    let _port = PORT_80.lock().await;
    for (mode, expected) in [
        (CaMode::AppendPrivateKey, "not a certificate"),
        (CaMode::WrongName, "exactly the requested names"),
        (CaMode::Expired, "expired"),
        (CaMode::NotMtc, "not a Merkle Tree Certificate"),
    ] {
        let mut setup = RaSetup::new(&[NAME]);
        setup.ca_mode = mode;
        let ra = Ra::start(setup).await;
        let config = tempfile::tempdir().unwrap();
        let err = certonly(&ra.options(config.path(), &[NAME]))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Certificate(_)), "{mode:?}: {err}");
        assert!(err.to_string().contains(expected), "{mode:?}: {err}");
        assert_nothing_installed(config.path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ca_refusal_fails_without_installing() {
    let _port = PORT_80.lock().await;
    let mut setup = RaSetup::new(&[NAME]);
    setup.ca_mode = CaMode::Reject;
    let ra = Ra::start(setup).await;
    let config = tempfile::tempdir().unwrap();
    let err = certonly(&ra.options(config.path(), &[NAME]))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("invalid"), "{err}");
    assert_nothing_installed(config.path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_challenge_is_reported_without_the_token() {
    let _port = PORT_80.lock().await;
    let ra = Ra::start(RaSetup::new(&[NAME])).await;
    let config = tempfile::tempdir().unwrap();
    let mut options = ra.options(config.path(), &[NAME]);
    // Nothing listens on port 80, where the server looks.
    options.method = Http01Method::Standalone {
        address: None,
        port: 0,
    };
    let err = certonly(&options).await.unwrap_err();
    let text = format!("{err} {err:?}");
    let tokens = ra.http01.tokens();
    assert!(!tokens.is_empty(), "the server tried to validate");
    for token in tokens {
        assert!(
            !text.contains(&token),
            "the error shows a challenge token: {text}"
        );
    }
    assert!(text.contains(NAME), "{text}");
    assert_nothing_installed(config.path());
}

/// A certificate that starts a little ahead of this host's clock is
/// installed when its validity starts, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_is_not_installed_before_it_is_valid() {
    let _port = PORT_80.lock().await;
    let mut setup = RaSetup::new(&[NAME]);
    setup.ca_mode = CaMode::StartsSoon;
    let ra = Ra::start(setup).await;
    let config = tempfile::tempdir().unwrap();

    // A watcher notes the moment the live directory appears, which is the
    // switch itself and not the return of `certonly`.
    let live = config.path().join("live").join(NAME);
    let watched = live.clone();
    let watcher = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            if watched.join(CHAIN_FILE).exists() {
                return Some(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap(),
                );
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    });

    certonly(&ra.options(config.path(), &[NAME])).await.unwrap();

    let installed_at = watcher.join().unwrap().expect("the pair was installed");
    let leaf = leaf_of(&live);
    assert!(
        leaf.not_before <= installed_at,
        "installed {:?} before the validity started",
        leaf.not_before - installed_at
    );
}
