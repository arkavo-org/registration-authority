//! ACME registration authority (`RFC 8555`, `RFC 9773`, `RFC 8737`, `PLANTS-09` §9.2).
//!
//! The RA holds accounts, orders, authorizations, and its own ML-DSA-87 COSE
//! service key. It never loads a CA cosigner, issuer, log-operator, or mirror key.

mod acme;
pub mod admin;
mod ari;
mod ca;
mod cli;
mod csr;
mod dns01;
mod error;
mod http01;
mod jws;
pub mod metrics;
mod mpic;
mod names;
mod serve;
mod store;
mod tai;
mod tls_alpn01;
mod util;
pub mod vantage;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arkavo_ca_api::{MlDsaKey, MlDsaLevel, MlDsaPublicKey, pqtls};
use der::{Decode, Encode};
use rustls_pki_types::CertificateDer;
use tokio::sync::watch;

pub use ari::{AriCertId, AriNotice, AriPolicy};
pub use ca::{
    CaClient, CaError, DEFAULT_CLIENT_KID, HttpCa, derive_ca_audience, validate_ca_audience,
    validate_client_kid,
};
pub use cli::{Cli, ConfigFile, ResolvedConfig};
pub use dns01::{Dns01Error, Dns01Resolver, MapDns01Resolver, UdpTcpDnsResolver};
pub use error::RaError;
pub use http01::{
    Http01Client, Http01Error, Http01Outcome, IpCidr, MapResolver, OverrideResolver, ResolveName,
    SystemResolver, TcpHttp01,
};
pub use metrics::{CaCallOutcome, CaOp, OrderOutcome, RaMetrics, VantageMetrics, VantageOutcome};
pub use mpic::{
    CorroborationOutcome, CorroborationRequest, CorroborationResponse, Corroborator,
    DetailedCorroborationOutcome, MIN_PUBLIC_MPIC_QUORUM, PqMtlsCorroborator,
};
pub use serve::{
    App, MAX_ACME_CONNECTIONS, MAX_ACME_CONNECTIONS_PER_IP, MAX_VANTAGE_CONNECTIONS_PER_IP,
    ShutdownSignals, serve, serve_with_shutdown, shutdown_signal,
};
pub use store::{ChallengeSummary, IssuedCertRow, Store, StoreError};
pub use tai::{
    CertificateProperty, CertificatePropertyList, TaiError, TrustAnchorId, TrustAnchorIdPattern,
};
pub use tls_alpn01::{TcpTlsAlpn01, TlsAlpn01Client, TlsAlpn01Error};

#[cfg(test)]
mod tests;

/// Loads configuration (CLI + optional TOML), validates URLs and pairwise key
/// distinctness, binds the ACME and optional admin listeners, and serves until
/// `SIGTERM`/`SIGINT` with graceful drain and SQLite WAL checkpoint.
///
/// # Errors
/// Returns an error if configuration, keys, the database, TLS, or a listener
/// cannot be validated or started.
pub async fn run(cli: Cli) -> Result<(), RaError> {
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let cfg = ResolvedConfig::from_cli(cli)?;
    let external_base = util::validate_https_base_url(&cfg.external_base, "external_base")?;
    let ca_base = util::validate_https_base_url(&cfg.ca_base, "ca_base")?;

    let cose = MlDsaKey::load_pem_file(&cfg.cose_key)?;
    if cose.level() != MlDsaLevel::L87 {
        return Err(RaError::Config("RA COSE key must be ML-DSA-87".into()));
    }
    let server_chain = pqtls::load_certs(&cfg.server_cert)?;
    let client_chain = pqtls::load_certs(&cfg.client_cert)?;
    let ca_server_roots = pqtls::load_certs(&cfg.ca_server_root)?;
    let mpic_roots = match &cfg.mpic_root {
        Some(path) => Some(pqtls::load_certs(path)?),
        None => None,
    };
    let mpic_client_chain = match &cfg.mpic_client_cert {
        Some(path) => Some(pqtls::load_certs(path)?),
        None => None,
    };
    validate_startup_keys_full(
        cose.public_key(),
        &server_chain,
        &client_chain,
        &ca_server_roots,
        mpic_roots.as_deref(),
        mpic_client_chain.as_deref(),
    )?;

    let server_key = pqtls::load_private_key(&cfg.server_key)?;
    let client_key = pqtls::load_private_key(&cfg.client_key)?;
    let mpic_client_key = match &cfg.mpic_client_key {
        Some(path) => Some(pqtls::load_private_key(path)?),
        None => None,
    };
    let server_tls = serve::server_config_from(server_chain, server_key)?;
    let ca_tls = serve::ca_client_config_from(
        &ca_server_roots,
        client_chain.clone(),
        client_key.clone_key(),
    )?;

    let ca_trust_anchor_id = TrustAnchorId::from_dotted(&cfg.ca_trust_anchor_id)
        .map_err(|_| RaError::Config("invalid ca_trust_anchor_id".into()))?;
    let ari_policy = match &cfg.ari_notices {
        Some(path) => AriPolicy::from_json_file(path)?,
        None => AriPolicy::default(),
    };
    let resolves = parse_resolves(&cfg.resolve)?;
    tracing::info!(
        target: "arkavo_ra",
        client_kid = %cfg.client_kid,
        ca_audience = %cfg.ca_audience,
        "startup.ca_identity"
    );
    let ca = Arc::new(HttpCa::new(
        ca_base,
        cose,
        ca_tls,
        cfg.client_kid,
        cfg.ca_audience,
    )?);
    let store = Store::open(&cfg.sqlite)?;
    let http01 = Arc::new(TcpHttp01::new(OverrideResolver::with_blocked_cidrs(
        resolves.clone(),
        cfg.blocked_cidrs.clone(),
    )));
    let tls_alpn01 = Arc::new(TcpTlsAlpn01::new(OverrideResolver::with_blocked_cidrs(
        resolves,
        cfg.blocked_cidrs,
    )));
    let dns01 = Arc::new(if cfg.dns_resolver.is_empty() {
        UdpTcpDnsResolver::from_system_resolv_conf(cfg.require_dnssec_ad)
    } else {
        UdpTcpDnsResolver::new(cfg.dns_resolver, cfg.require_dnssec_ad)
    });
    let mut app = App::new(
        external_base,
        store.clone(),
        Arc::clone(&ca) as Arc<dyn CaClient>,
        http01,
    )
    .with_dns01(dns01)
    .with_tls_alpn01(tls_alpn01)
    .with_require_pq_account_jws(cfg.require_pq_account_jws)
    .with_ca_trust_anchor_id(ca_trust_anchor_id)
    .with_ari_policy(ari_policy)
    .with_landmark_alternate(cfg.enable_landmark_alternate)
    .with_landmark_retry_after(cfg.landmark_retry_after);

    if !cfg.mpic_vantage.is_empty() {
        let quorum = cfg.mpic_quorum.unwrap_or(cfg.mpic_vantage.len());
        let Some(mpic_roots) = mpic_roots else {
            return Err(RaError::Config(
                "mpic_vantage requires --mpic-root (dedicated vantage trust root)".into(),
            ));
        };
        let (vantage_client_chain, vantage_client_key) =
            match (mpic_client_chain, mpic_client_key) {
                (Some(chain), Some(key)) => (chain, key),
                _ => {
                    tracing::warn!(
                        target: "arkavo_ra",
                        "reusing CA mTLS client certificate for MPIC vantages; configure --mpic-client-cert and --mpic-client-key for separate vantage identity"
                    );
                    (client_chain, client_key)
                }
            };
        let mpic_tls =
            serve::ca_client_config_from(&mpic_roots, vantage_client_chain, vantage_client_key)?;
        let corroborator = PqMtlsCorroborator::new(&cfg.mpic_vantage, quorum, mpic_tls)?;
        app = app.with_corroborator(Arc::new(corroborator));
    } else if cfg.mpic_quorum.is_some() {
        return Err(RaError::Config(
            "mpic_quorum requires at least one --mpic-vantage".into(),
        ));
    }

    let signals = ShutdownSignals::install()?;
    let metrics = app.metrics();
    let listener = std::net::TcpListener::bind(cfg.listen)?;
    let drain_timeout = Duration::from_secs(cfg.shutdown_timeout);
    let (main_shutdown_tx, main_shutdown_rx) = watch::channel(false);
    let (admin_shutdown_tx, admin_shutdown_rx) = watch::channel(false);
    let draining = Arc::new(AtomicBool::new(false));

    let admin_handle = if let Some(admin_addr) = cfg.admin_listen {
        if !admin_addr.ip().is_loopback() {
            tracing::warn!(
                target: "arkavo_ra",
                addr = %admin_addr,
                "admin listener bound to non-loopback address"
            );
        }
        let admin_listener = std::net::TcpListener::bind(admin_addr)?;
        let prober_ca = Arc::clone(&ca) as Arc<dyn CaClient>;
        let prober_metrics = Arc::clone(&metrics);
        let mut prober_shutdown = admin_shutdown_rx.clone();
        let admin_router = admin::ra_admin_router(
            store.clone(),
            ca as Arc<dyn CaClient>,
            metrics,
            Arc::clone(&draining),
            cfg.readyz_require_ca,
        );
        Some(tokio::spawn(async move {
            let prober = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(15));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        _ = prober_shutdown.changed() => break,
                        _ = ticker.tick() => {
                            let started = std::time::Instant::now();
                            let reachable = tokio::select! {
                                biased;
                                _ = prober_shutdown.changed() => break,
                                res = prober_ca.check_ready() => res.is_ok(),
                            };
                            prober_metrics.set_ca_reachable_at(started, reachable);
                        }
                    }
                }
            });
            if let Err(err) =
                admin::serve_admin(admin_listener, admin_router, admin_shutdown_rx, drain_timeout)
                    .await
            {
                tracing::warn!(target: "arkavo_ra", error = %err, "admin.listener_failed");
            }
            let _ = prober.await;
        }))
    } else {
        None
    };

    let maint_app = app.clone();
    let maint_store = store.clone();
    let mut maint_shutdown = main_shutdown_rx.clone();
    let maint_handle = tokio::spawn(async move {
        const EXPIRED_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
        let mut recover_tick = tokio::time::interval(Duration::from_secs(60));
        recover_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune_tick = tokio::time::interval(Duration::from_secs(3600));
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = maint_shutdown.changed() => break,
                _ = recover_tick.tick() => {
                    acme::recover_stuck_orders(&maint_app).await;
                }
                _ = prune_tick.tick() => {
                    match maint_store
                        .blocking(move |s| s.prune_expired(EXPIRED_RETENTION_SECS))
                        .await
                    {
                        Ok(removed) if removed > 0 => {
                            tracing::info!(
                                target: "arkavo_ra",
                                removed,
                                "store.pruned_expired"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                target: "arkavo_ra",
                                error = %err,
                                "store.prune_failed"
                            );
                        }
                    }
                }
            }
        }
    });

    let mut main_task = tokio::spawn(serve_with_shutdown(
        listener,
        server_tls,
        app,
        main_shutdown_rx,
        drain_timeout,
    ));

    let serve_result: Result<(), RaError> = tokio::select! {
        res = &mut main_task => {
            draining.store(true, Ordering::Release);
            let _ = main_shutdown_tx.send(true);
            let _ = admin_shutdown_tx.send(true);
            let _ = maint_handle.await;
            if let Some(admin) = admin_handle {
                let _ = admin.await;
            }
            match res {
                Ok(inner) => inner.map_err(RaError::from),
                Err(err) => Err(RaError::Io(io::Error::other(err.to_string()))),
            }
        }
        sig = signals.wait() => {
            tracing::info!(target: "arkavo_ra", "shutdown.signal_received");
            // Mark draining first so /readyz reports 503 while in-flight ACME
            // requests finish; shut down the admin listener only after drain.
            draining.store(true, Ordering::Release);
            let _ = main_shutdown_tx.send(true);
            let main_res = main_task.await;
            let _ = maint_handle.await;
            let _ = admin_shutdown_tx.send(true);
            if let Some(admin) = admin_handle {
                let _ = admin.await;
            }
            if let Err(err) = sig {
                Err(RaError::from(err))
            } else {
                match main_res {
                    Ok(inner) => inner.map_err(RaError::from),
                    Err(err) => Err(RaError::Io(io::Error::other(err.to_string()))),
                }
            }
        }
    };

    if let Err(err) = store.checkpoint_wal() {
        tracing::warn!(target: "arkavo_ra", error = %err, "shutdown.wal_checkpoint_failed");
        if serve_result.is_ok() && !matches!(err, StoreError::WalBusy) {
            return Err(RaError::Store(err));
        }
    }
    serve_result
}

/// Enforces pairwise key distinctness across the RA COSE identity, ACME TLS
/// server leaf, mTLS client leaf, CA server root(s), and optional MPIC trust
/// root(s) / dedicated MPIC client leaf.
pub(crate) fn validate_startup_keys_full(
    cose_public: &MlDsaPublicKey,
    server_chain: &[CertificateDer<'_>],
    client_chain: &[CertificateDer<'_>],
    ca_server_roots: &[CertificateDer<'_>],
    mpic_roots: Option<&[CertificateDer<'_>]>,
    mpic_client_chain: Option<&[CertificateDer<'_>]>,
) -> Result<(), RaError> {
    let server_leaf = first_cert(server_chain, "server_cert")?;
    let client_leaf = first_cert(client_chain, "client_cert")?;
    if ca_server_roots.is_empty() {
        return Err(RaError::Config("ca_server_root has no certificates".into()));
    }
    let server_spki = certificate_spki(server_leaf, "server_cert")?;
    let client_spki = certificate_spki(client_leaf, "client_cert")?;
    let _ = MlDsaPublicKey::from_spki_der(&server_spki)?;
    let _ = MlDsaPublicKey::from_spki_der(&client_spki)?;
    let mut root_spkis = Vec::with_capacity(ca_server_roots.len());
    for root in ca_server_roots {
        root_spkis.push(certificate_spki(root, "ca_server_root")?);
    }
    let mut mpic_root_spkis = Vec::new();
    if let Some(roots) = mpic_roots {
        if roots.is_empty() {
            return Err(RaError::Config("mpic_root has no certificates".into()));
        }
        for root in roots {
            mpic_root_spkis.push(certificate_spki(root, "mpic_root")?);
        }
    }
    let mpic_client_spki = match mpic_client_chain {
        Some(chain) => {
            let leaf = first_cert(chain, "mpic_client_cert")?;
            let spki = certificate_spki(leaf, "mpic_client_cert")?;
            let _ = MlDsaPublicKey::from_spki_der(&spki)?;
            Some(spki)
        }
        None => None,
    };
    let cose_spki = cose_public.spki_der();
    let mut distinct: Vec<(&str, &[u8])> = vec![
        ("cose_key", cose_spki.as_slice()),
        ("server_cert", server_spki.as_slice()),
        ("client_cert", client_spki.as_slice()),
    ];
    for spki in &root_spkis {
        distinct.push(("ca_server_root", spki.as_slice()));
    }
    for spki in &mpic_root_spkis {
        distinct.push(("mpic_root", spki.as_slice()));
    }
    if let Some(ref spki) = mpic_client_spki {
        distinct.push(("mpic_client_cert", spki.as_slice()));
    }
    require_distinct_spkis(distinct)
}

#[cfg(test)]
pub(crate) fn validate_startup_keys(
    cose_public: &MlDsaPublicKey,
    server_chain: &[CertificateDer<'_>],
    client_chain: &[CertificateDer<'_>],
    ca_server_roots: &[CertificateDer<'_>],
) -> Result<(), RaError> {
    validate_startup_keys_full(
        cose_public,
        server_chain,
        client_chain,
        ca_server_roots,
        None,
        None,
    )
}

/// Refuses to start when any two configured roles share a SubjectPublicKeyInfo.
pub(crate) fn require_distinct_spkis<'a>(
    keys: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), RaError> {
    let mut seen: Vec<(&'a str, &'a [u8])> = Vec::new();
    for (role, spki) in keys {
        if spki.is_empty() {
            return Err(RaError::Config(format!("public key of {role} is empty")));
        }
        if let Some((other, _)) = seen.iter().find(|(_, prev)| *prev == spki) {
            return Err(RaError::Config(format!(
                "public key of {role} is also {other}"
            )));
        }
        seen.push((role, spki));
    }
    Ok(())
}

pub(crate) fn first_cert<'a>(
    chain: &'a [CertificateDer<'_>],
    label: &str,
) -> Result<&'a CertificateDer<'a>, RaError> {
    chain
        .first()
        .ok_or_else(|| RaError::Config(format!("{label} has no certificates")))
}

pub(crate) fn certificate_spki(cert: &CertificateDer<'_>, label: &str) -> Result<Vec<u8>, RaError> {
    let parsed = x509_cert::Certificate::from_der(cert.as_ref())
        .map_err(|_| RaError::Config(format!("{label} is not a valid X.509 certificate")))?;
    parsed
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| RaError::Config(format!("{label} SPKI encoding failed")))
}

pub(crate) fn parse_resolves(
    values: &[String],
) -> Result<std::collections::HashMap<String, std::net::IpAddr>, RaError> {
    let mut overrides = std::collections::HashMap::new();
    for value in values {
        let Some((host, ip)) = value.split_once('=') else {
            return Err(RaError::Config(format!("resolve: {value}")));
        };
        if host.is_empty() {
            return Err(RaError::Config("resolve host".into()));
        }
        let ip = ip
            .parse()
            .map_err(|_| RaError::Config(format!("resolve: {value}")))?;
        if overrides.insert(host.to_ascii_lowercase(), ip).is_some() {
            return Err(RaError::Config(format!("resolve duplicate: {value}")));
        }
    }
    Ok(overrides)
}

#[cfg(test)]
mod startup_tests {
    use arkavo_ca_api::{MlDsaKey, MlDsaLevel};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
    };
    use rustls_pki_types::CertificateDer;

    use super::{require_distinct_spkis, validate_startup_keys};

    fn self_signed_ml_dsa_cert(
        cn: &str,
        key: &KeyPair,
        is_ca: bool,
    ) -> Result<CertificateDer<'static>, String> {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        if is_ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        } else {
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        }
        let cert = params.self_signed(key).map_err(|e| e.to_string())?;
        Ok(CertificateDer::from(cert.der().as_ref().to_vec()))
    }

    #[test]
    fn startup_rejects_shared_and_empty_spkis() -> Result<(), String> {
        let cose = MlDsaKey::generate(MlDsaLevel::L87).map_err(|e| e.to_string())?;
        let server_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let client_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;

        let server_cert = self_signed_ml_dsa_cert("server", &server_key, false)?;
        let client_cert = self_signed_ml_dsa_cert("client", &client_key, false)?;
        let root_cert = self_signed_ml_dsa_cert("root", &root_key, true)?;

        validate_startup_keys(
            cose.public_key(),
            std::slice::from_ref(&server_cert),
            std::slice::from_ref(&client_cert),
            std::slice::from_ref(&root_cert),
        )
        .map_err(|e| e.to_string())?;

        // Sharing server and client leaf key must fail.
        assert!(
            validate_startup_keys(
                cose.public_key(),
                std::slice::from_ref(&server_cert),
                std::slice::from_ref(&server_cert),
                std::slice::from_ref(&root_cert),
            )
            .is_err()
        );

        // Sharing COSE key with CA root must fail.
        let cose_rcgen = KeyPair::from_pkcs8_pem_and_sign_algo(
            &cose.to_pkcs8_pem().map_err(|e| e.to_string())?,
            &PKCS_ML_DSA_87,
        )
        .map_err(|e| e.to_string())?;
        let cose_cert = self_signed_ml_dsa_cert("cose-as-root", &cose_rcgen, true)?;
        assert!(
            validate_startup_keys(
                cose.public_key(),
                std::slice::from_ref(&server_cert),
                std::slice::from_ref(&client_cert),
                std::slice::from_ref(&cose_cert),
            )
            .is_err()
        );

        // MPIC root must be distinct from CA server root, and MPIC client cert
        // must be distinct from CA client cert.
        let mpic_root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
        let mpic_client_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let mpic_root_cert = self_signed_ml_dsa_cert("mpic-root", &mpic_root_key, true)?;
        let mpic_client_cert = self_signed_ml_dsa_cert("mpic-client", &mpic_client_key, false)?;
        super::validate_startup_keys_full(
            cose.public_key(),
            std::slice::from_ref(&server_cert),
            std::slice::from_ref(&client_cert),
            std::slice::from_ref(&root_cert),
            Some(std::slice::from_ref(&mpic_root_cert)),
            Some(std::slice::from_ref(&mpic_client_cert)),
        )
        .map_err(|e| e.to_string())?;
        assert!(
            super::validate_startup_keys_full(
                cose.public_key(),
                std::slice::from_ref(&server_cert),
                std::slice::from_ref(&client_cert),
                std::slice::from_ref(&root_cert),
                Some(std::slice::from_ref(&root_cert)),
                None,
            )
            .is_err()
        );
        assert!(
            super::validate_startup_keys_full(
                cose.public_key(),
                std::slice::from_ref(&server_cert),
                std::slice::from_ref(&client_cert),
                std::slice::from_ref(&root_cert),
                Some(std::slice::from_ref(&mpic_root_cert)),
                Some(std::slice::from_ref(&client_cert)),
            )
            .is_err()
        );

        // Empty SPKI fails.
        assert!(require_distinct_spkis([("cose_key", &[][..])]).is_err());
        Ok(())
    }
}
