//! ACME registration authority (`RFC 8555`, `RFC 9773`, `RFC 8737`, `PLANTS-09` §9.2).
//!
//! The RA holds accounts, orders, authorizations, and its own ML-DSA-87 COSE
//! service key. It never loads a CA cosigner, issuer, log-operator, or mirror key.

mod acme;
mod ari;
mod ca;
mod cli;
mod csr;
mod dns01;
mod error;
mod http01;
mod jws;
mod mpic;
mod names;
mod serve;
mod store;
mod tai;
mod tls_alpn01;
mod util;

use arkavo_ca_api::{MlDsaKey, MlDsaLevel, MlDsaPublicKey, pqtls};
use der::{Decode, Encode};
use rustls_pki_types::CertificateDer;

pub use ari::{AriCertId, AriNotice, AriPolicy};
pub use ca::{CaClient, CaError, HttpCa};
pub use cli::Cli;
pub use dns01::{Dns01Error, Dns01Resolver, MapDns01Resolver, UdpTcpDnsResolver};
pub use error::RaError;
pub use http01::{
    Http01Client, Http01Error, MapResolver, OverrideResolver, ResolveName, SystemResolver,
    TcpHttp01,
};
pub use mpic::{
    CorroborationOutcome, CorroborationRequest, Corroborator, MIN_PUBLIC_MPIC_QUORUM,
    PqMtlsCorroborator,
};
pub use serve::{App, MAX_ACME_CONNECTIONS, serve};
pub use store::{ChallengeSummary, IssuedCertRow, Store, StoreError};
pub use tai::{
    CertificateProperty, CertificatePropertyList, TaiError, TrustAnchorId, TrustAnchorIdPattern,
};
pub use tls_alpn01::{TcpTlsAlpn01, TlsAlpn01Client, TlsAlpn01Error};

#[cfg(test)]
mod tests;

/// Loads configuration, validates URLs and pairwise key distinctness, binds the
/// ACME listener, and serves until it stops.
///
/// # Errors
/// Returns an error if configuration, keys, the database, TLS, or the listener
/// cannot be validated or started.
pub async fn run(cli: Cli) -> Result<(), RaError> {
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let external_base = util::validate_https_base_url(&cli.external_base, "external_base")?;
    let ca_base = util::validate_https_base_url(&cli.ca_base, "ca_base")?;

    let cose = MlDsaKey::load_pem_file(&cli.cose_key)?;
    if cose.level() != MlDsaLevel::L87 {
        return Err(RaError::Config("RA COSE key must be ML-DSA-87".into()));
    }
    let server_chain = pqtls::load_certs(&cli.server_cert)?;
    let client_chain = pqtls::load_certs(&cli.client_cert)?;
    let ca_server_roots = pqtls::load_certs(&cli.ca_server_root)?;
    validate_startup_keys(
        cose.public_key(),
        &server_chain,
        &client_chain,
        &ca_server_roots,
    )?;

    let server_key = pqtls::load_private_key(&cli.server_key)?;
    let client_key = pqtls::load_private_key(&cli.client_key)?;
    let server_tls = serve::server_config_from(server_chain, server_key)?;
    let ca_tls = serve::ca_client_config_from(
        &ca_server_roots,
        client_chain.clone(),
        client_key.clone_key(),
    )?;

    let ca_trust_anchor_id = TrustAnchorId::from_dotted(&cli.ca_trust_anchor_id)
        .map_err(|_| RaError::Config("invalid ca_trust_anchor_id".into()))?;
    let ari_policy = match &cli.ari_notices {
        Some(path) => AriPolicy::from_json_file(path)?,
        None => AriPolicy::default(),
    };
    let resolves = parse_resolves(&cli.resolve)?;
    let ca = std::sync::Arc::new(HttpCa::new(ca_base, cose, ca_tls)?);
    let store = Store::open(&cli.sqlite)?;
    let http01 = std::sync::Arc::new(TcpHttp01::new(OverrideResolver::new(resolves.clone())));
    let tls_alpn01 = std::sync::Arc::new(TcpTlsAlpn01::new(OverrideResolver::new(resolves)));
    let dns01 = std::sync::Arc::new(if cli.dns_resolver.is_empty() {
        UdpTcpDnsResolver::from_system_resolv_conf(cli.require_dnssec_ad)
    } else {
        UdpTcpDnsResolver::new(cli.dns_resolver, cli.require_dnssec_ad)
    });
    if !(1..=serve::MAX_LANDMARK_RETRY_AFTER).contains(&cli.landmark_retry_after) {
        return Err(RaError::Config(format!(
            "landmark_retry_after must be between 1 and {} seconds",
            serve::MAX_LANDMARK_RETRY_AFTER
        )));
    }
    let mut app = App::new(external_base, store, ca, http01)
        .with_dns01(dns01)
        .with_tls_alpn01(tls_alpn01)
        .with_require_pq_account_jws(cli.require_pq_account_jws)
        .with_ca_trust_anchor_id(ca_trust_anchor_id)
        .with_ari_policy(ari_policy)
        .with_landmark_alternate(cli.enable_landmark_alternate)
        .with_landmark_retry_after(cli.landmark_retry_after);

    if !cli.mpic_vantage.is_empty() {
        let quorum = cli.mpic_quorum.unwrap_or(cli.mpic_vantage.len());
        let mpic_roots = match &cli.mpic_root {
            Some(path) => pqtls::load_certs(path)?,
            None => ca_server_roots,
        };
        let mpic_tls = serve::ca_client_config_from(&mpic_roots, client_chain, client_key)?;
        let corroborator = PqMtlsCorroborator::new(&cli.mpic_vantage, quorum, mpic_tls)?;
        app = app.with_corroborator(std::sync::Arc::new(corroborator));
    } else if cli.mpic_quorum.is_some() {
        return Err(RaError::Config(
            "mpic_quorum requires at least one --mpic-vantage".into(),
        ));
    }
    let listener = std::net::TcpListener::bind(cli.listen)?;
    tokio::select! {
        result = serve(listener, server_tls, app) => result?,
        ctrl = tokio::signal::ctrl_c() => {
            ctrl?;
        }
    }
    Ok(())
}

/// Enforces pairwise key distinctness across the RA COSE identity, ACME TLS
/// server leaf, mTLS client leaf, and CA server root(s).
pub(crate) fn validate_startup_keys(
    cose_public: &MlDsaPublicKey,
    server_chain: &[CertificateDer<'_>],
    client_chain: &[CertificateDer<'_>],
    ca_server_roots: &[CertificateDer<'_>],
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
    let cose_spki = cose_public.spki_der();
    let mut distinct: Vec<(&str, &[u8])> = vec![
        ("cose_key", cose_spki.as_slice()),
        ("server_cert", server_spki.as_slice()),
        ("client_cert", client_spki.as_slice()),
    ];
    for spki in &root_spkis {
        distinct.push(("ca_server_root", spki.as_slice()));
    }
    require_distinct_spkis(distinct)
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

fn first_cert<'a>(
    chain: &'a [CertificateDer<'_>],
    label: &str,
) -> Result<&'a CertificateDer<'a>, RaError> {
    chain
        .first()
        .ok_or_else(|| RaError::Config(format!("{label} has no certificates")))
}

fn certificate_spki(cert: &CertificateDer<'_>, label: &str) -> Result<Vec<u8>, RaError> {
    let parsed = x509_cert::Certificate::from_der(cert.as_ref())
        .map_err(|_| RaError::Config(format!("{label} is not a valid X.509 certificate")))?;
    parsed
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| RaError::Config(format!("{label} SPKI encoding failed")))
}

fn parse_resolves(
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

        // Empty SPKI fails.
        assert!(require_distinct_spkis([("cose_key", &[][..])]).is_err());
        Ok(())
    }
}
