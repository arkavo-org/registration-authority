//! The `certark` binary: `--version`, `certificates`, exit codes, and what
//! it prints.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::process::{Command, Output};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use certark::keys::{AccountKey, AccountKeyType};
use certark::store::KEY_FILE;
use common::{HttpsServer, PORT_80, Pki, Ra, RaSetup, find_files, private_key_der, read_tlv};

const NAME: &str = "svc.example.test";

fn certark() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_certark"));
    command
        .env_remove("CERTARK_CONFIG_DIR")
        .env_remove("SSL_CERT_FILE");
    command
}

async fn run(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// `version = "..."` under `[workspace.package]` in the workspace manifest.
fn workspace_version() -> String {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml"))
            .unwrap();
    let package = manifest.split("[workspace.package]").nth(1).unwrap();
    let line = package
        .lines()
        .find(|line| line.starts_with("version"))
        .unwrap();
    line.split('"').nth(1).unwrap().to_owned()
}

#[test]
fn version_prints_the_workspace_version() {
    let version = workspace_version();
    for arguments in [["--version"], ["-V"]] {
        let output = certark().args(arguments).output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("certark {version}\n"),
            "{arguments:?}"
        );
    }
}

#[test]
fn usage_errors_exit_non_zero_before_touching_anything() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    let base = [
        "certonly",
        "--server",
        "https://127.0.0.1:1/directory",
        "-d",
        NAME,
    ];
    for extra in [
        &[][..],
        &["--standalone", "--webroot", "-w", "/tmp"],
        &["--webroot"],
        &["--standalone", "--key-type", "rsa2048"],
        &["--standalone", "--account-key-type", "rs256"],
    ] {
        let output = certark()
            .arg("--config-dir")
            .arg(&config)
            .args(base)
            .args(extra)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{extra:?}");
        assert!(
            !config.exists(),
            "{extra:?} created the configuration directory"
        );
    }
    // Names and URLs certark will not use.
    for arguments in [
        [
            "certonly",
            "--standalone",
            "--server",
            "http://127.0.0.1/directory",
            "-d",
            NAME,
        ],
        [
            "certonly",
            "--standalone",
            "--server",
            "https://127.0.0.1:1/directory",
            "-d",
            "*.example.test",
        ],
        [
            "certonly",
            "--standalone",
            "--server",
            "https://127.0.0.1:1/directory",
            "-d",
            "192.0.2.1",
        ],
    ] {
        let output = certark()
            .arg("--config-dir")
            .arg(&config)
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        assert!(
            !config.exists(),
            "{arguments:?} created the configuration directory"
        );
    }
}

#[test]
fn certificates_reports_an_empty_directory() {
    let dir = tempfile::tempdir().unwrap();
    let output = certark()
        .arg("certificates")
        .env("CERTARK_CONFIG_DIR", dir.path().join("none"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "No certificates found.\n"
    );
    assert!(!dir.path().join("none").exists(), "listing creates nothing");
}

/// Every form in which the bytes of a private key could show up in text.
fn key_material(pem: &str) -> Vec<String> {
    let der = private_key_der(pem);
    let mut forms: Vec<String> = pem
        .lines()
        .filter(|line| !line.starts_with("-----") && line.len() >= 16)
        .map(str::to_owned)
        .collect();
    forms.push(STANDARD.encode(&der));
    // The innermost value: the 32-byte seed, or the EC private scalar.
    let (_, body, _) = read_tlv(&der);
    let (_, _, body) = read_tlv(body);
    let (_, _, body) = read_tlv(body);
    let (_, private_key, _) = read_tlv(body);
    let (tag, inner, _) = read_tlv(private_key);
    let secret = if tag == 0x80 {
        inner.to_vec()
    } else {
        // ECPrivateKey: SEQUENCE { version, OCTET STRING privateKey, ... }.
        let (_, _, rest) = read_tlv(inner);
        read_tlv(rest).1.to_vec()
    };
    assert_eq!(secret.len(), 32);
    forms.push(STANDARD.encode(&secret));
    forms.push(URL_SAFE_NO_PAD.encode(&secret));
    forms.push(arkavo_ca_api::keys::hex_lower(&secret));
    forms.push(format!("{secret:?}"));
    forms
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_secret_is_printed_at_debug_level() {
    let _port = PORT_80.lock().await;
    let ra = Ra::start(RaSetup::new(&[NAME])).await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    let certonly = |extra: &[&str]| {
        let mut command = certark();
        command
            .arg("--config-dir")
            .arg(&config)
            .args(["-v", "certonly", "--server", &ra.directory_url, "--ca-root"])
            .arg(&ra.root_path)
            .args(["--standalone", "-d", NAME, "-m", "ops@example.test"])
            .args(extra);
        command
    };

    // Without agreement: the terms URL, exit 1, no account.
    let refused = run(certonly(&[])).await;
    assert_eq!(refused.status.code(), Some(1));
    let refused_text = text(&refused);
    assert!(refused_text.contains("--agree-tos"), "{refused_text}");
    assert!(refused_text.contains("https://"), "{refused_text}");
    assert!(find_files(&config, "account_key.pem").is_empty());

    // A run that succeeds, and one where validation fails because nothing
    // listens on port 80.
    let success = run(certonly(&["--agree-tos"])).await;
    let success_text = text(&success);
    assert!(success.status.success(), "{success_text}");
    let failure = run(certonly(&["--agree-tos", "--http-01-port", "0"])).await;
    let failure_text = text(&failure);
    assert_eq!(failure.status.code(), Some(1), "{failure_text}");
    assert!(failure_text.contains("certark: "), "{failure_text}");

    // The output is real debug output, not silence.
    assert!(
        success_text.contains("answering the http-01 challenge"),
        "{success_text}"
    );
    assert!(success_text.contains("DEBUG"), "{success_text}");
    assert!(success_text.contains(&format!("Certificate for {NAME} installed")));
    assert!(success_text.contains("check that the key matches the certificate"));

    // Secrets: every token the server asked for, the key authorizations,
    // and both private keys in every encoding.
    let account_pem =
        std::fs::read_to_string(find_files(&config, "account_key.pem").remove(0)).unwrap();
    let thumbprint = AccountKey::from_pkcs8_pem(AccountKeyType::Es256, &account_pem)
        .unwrap()
        .thumbprint();
    let tokens = ra.http01.tokens();
    assert_eq!(tokens.len(), 2, "one challenge per run");
    let mut secrets = key_material(&account_pem);
    for key_file in find_files(&config, KEY_FILE) {
        secrets.extend(key_material(&std::fs::read_to_string(key_file).unwrap()));
    }
    for token in &tokens {
        secrets.push(format!("{token}.{thumbprint}"));
        secrets.push(token.clone());
    }
    for output in [&refused_text, &success_text, &failure_text] {
        for secret in &secrets {
            assert!(
                !output.contains(secret.as_str()),
                "the output shows a secret:\n{output}"
            );
        }
        assert!(!output.contains("PRIVATE KEY"), "{output}");
    }

    // `certificates` lists what was installed.
    let mut list = certark();
    list.arg("--config-dir").arg(&config).arg("certificates");
    let listed = run(list).await;
    let listed_text = String::from_utf8(listed.stdout).unwrap();
    assert!(listed.status.success());
    assert!(
        listed_text.contains(&format!("Certificate Name: {NAME}")),
        "{listed_text}"
    );
    assert!(
        listed_text.contains(&format!("Domains: {NAME}")),
        "{listed_text}"
    );
    assert!(listed_text.contains("Expiry Date: 20"), "{listed_text}");
    assert!(listed_text.contains("(VALID: 6 days)"), "{listed_text}");
    assert!(
        listed_text.contains("Profile: mtc  Key Type: ml-dsa-65"),
        "{listed_text}"
    );
    let mut other = certark();
    other.arg("--config-dir").arg(&config).args([
        "certificates",
        "--cert-name",
        "other.example.test",
    ]);
    assert_eq!(
        String::from_utf8(run(other).await.stdout).unwrap(),
        "No certificates found.\n"
    );
}

/// Without `--ca-root` certark trusts the operating system's roots, which
/// `SSL_CERT_FILE` replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_ca_root_the_system_roots_decide() {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::classical();
    let root = pki.write_root(dir.path());
    let directory = serde_json::json!({
        "newNonce": "https://127.0.0.1:1/nonce",
        "newAccount": "https://127.0.0.1:1/account",
        "newOrder": "https://127.0.0.1:1/order",
        "meta": {"profiles": {"classic": "no MTCs here"}},
    });
    let server = HttpsServer::start(pki.default_server_config(), directory.to_string()).await;
    let certonly = || {
        let mut command = certark();
        command
            .arg("--config-dir")
            .arg(dir.path().join("config"))
            .args([
                "certonly",
                "--server",
                &format!("{}/directory", server.base),
            ])
            .args([
                "--standalone",
                "--http-01-port",
                "0",
                "-d",
                NAME,
                "--agree-tos",
            ]);
        command
    };

    // The test root is not a system root.
    let untrusted = run(certonly()).await;
    assert_eq!(untrusted.status.code(), Some(1));
    assert!(
        text(&untrusted).contains("certark: TLS: "),
        "{}",
        text(&untrusted)
    );

    // With the root in SSL_CERT_FILE the directory is read. Its URLs are on
    // another origin, which certark refuses.
    let mut trusted = certonly();
    trusted.env("SSL_CERT_FILE", &root);
    let trusted = run(trusted).await;
    assert_eq!(trusted.status.code(), Some(1));
    assert!(
        text(&trusted).contains("another origin"),
        "{}",
        text(&trusted)
    );
    assert!(find_files(dir.path(), "account_key.pem").is_empty());
}
