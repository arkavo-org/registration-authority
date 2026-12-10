//! PKCS#10 proof-of-possession, subscriber extension hygiene, and dNSName set check.
//!
//! The signature is ML-DSA-44, 65, or 87 over the original `CertReqInfo` bytes.
//! The algorithm identifier must be the RFC 9881 encoding (parameters absent).
//! CSRs requesting CA privileges (`BasicConstraints(cA=TRUE)`,
//! `KeyUsage(keyCertSign|cRLSign)`) or duplicate `SubjectAltName` extensions
//! are rejected before forwarding to the CA.

use std::collections::BTreeSet;

use der::oid::AssociatedOid;
use der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectAltName};
use x509_cert::request::{CertReq, ExtensionReq};

use arkavo_ca_api::MlDsaPublicKey;

use crate::names::normalize_dns;

const MAX_CSR_DER_LEN: usize = 32 * 1024;

/// Why a CSR cannot be forwarded to the CA.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CsrError {
    /// The DER, algorithm, signature, or requested extensions are invalid.
    Shape,
    /// The dNSName set is not exactly the order's identifier set.
    Names,
}

/// Verifies the CSR and requires its dNSName set to equal `expected`.
pub(crate) fn check_csr(
    der: &[u8],
    expected: &BTreeSet<String>,
) -> Result<MlDsaPublicKey, CsrError> {
    if der.is_empty() || der.len() > MAX_CSR_DER_LEN {
        return Err(CsrError::Shape);
    }
    let (req, key) = parse_verified(der)?;
    let names = dns_names(&req)?;
    if &names != expected {
        return Err(CsrError::Names);
    }
    Ok(key)
}

fn parse_verified(der: &[u8]) -> Result<(CertReq, MlDsaPublicKey), CsrError> {
    let info = cert_req_info_der(der).ok_or(CsrError::Shape)?;
    let req = CertReq::from_der(der).map_err(|_| CsrError::Shape)?;
    if req.signature.has_unused_bits() || req.info.public_key.subject_public_key.has_unused_bits() {
        return Err(CsrError::Shape);
    }
    let signature = req.signature.as_bytes().ok_or(CsrError::Shape)?;
    if req.algorithm.parameters.is_some() {
        return Err(CsrError::Shape);
    }
    let spki = req.info.public_key.to_der().map_err(|_| CsrError::Shape)?;
    let key = MlDsaPublicKey::from_spki_der(&spki).map_err(|_| CsrError::Shape)?;
    let alg = req.algorithm.to_der().map_err(|_| CsrError::Shape)?;
    if alg.as_slice() != key.level().algorithm_identifier_der().as_slice() {
        return Err(CsrError::Shape);
    }
    key.verify(info, signature).map_err(|_| CsrError::Shape)?;
    Ok((req, key))
}

fn dns_names(req: &CertReq) -> Result<BTreeSet<String>, CsrError> {
    let mut names = BTreeSet::new();
    let mut saw_san = false;
    for attr in req.info.attributes.iter() {
        if attr.oid != ExtensionReq::OID {
            continue;
        }
        for value in attr.values.iter() {
            let encoded = value.to_der().map_err(|_| CsrError::Shape)?;
            let extensions = ExtensionReq::from_der(&encoded).map_err(|_| CsrError::Shape)?;
            for ext in extensions.0 {
                if ext.extn_id == BasicConstraints::OID {
                    let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                        .map_err(|_| CsrError::Shape)?;
                    if bc.ca {
                        return Err(CsrError::Shape);
                    }
                    continue;
                }
                if ext.extn_id == KeyUsage::OID {
                    let ku = KeyUsage::from_der(ext.extn_value.as_bytes())
                        .map_err(|_| CsrError::Shape)?;
                    if ku.0.contains(KeyUsages::KeyCertSign) || ku.0.contains(KeyUsages::CRLSign) {
                        return Err(CsrError::Shape);
                    }
                    continue;
                }
                if ext.extn_id != SubjectAltName::OID {
                    continue;
                }
                if saw_san {
                    return Err(CsrError::Shape);
                }
                saw_san = true;
                let san = SubjectAltName::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| CsrError::Shape)?;
                for name in san.0 {
                    match name {
                        GeneralName::DnsName(dns) => {
                            let normalized = normalize_dns(dns.as_str()).ok_or(CsrError::Names)?;
                            names.insert(normalized);
                        }
                        _ => return Err(CsrError::Names),
                    }
                }
            }
        }
    }
    if !saw_san {
        return Err(CsrError::Names);
    }
    Ok(names)
}

/// First element of the outer SEQUENCE, the original `CertReqInfo` TLV.
fn cert_req_info_der(der: &[u8]) -> Option<&[u8]> {
    let (tag, content, rest) = split_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (info, _) = tlv(content)?;
    if info.first() != Some(&0x30) {
        return None;
    }
    Some(info)
}

fn tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, content, rest) = split_tlv(input)?;
    let _ = (tag, content);
    let total = input.len().checked_sub(rest.len())?;
    Some(input.split_at(total))
}

fn split_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, len_len) = read_len(input.get(1..)?)?;
    let header = 1 + len_len;
    let total = header.checked_add(len)?;
    if input.len() < total {
        return None;
    }
    let content = input.get(header..total)?;
    let rest = input.get(total..)?;
    Some((tag, content, rest))
}

fn read_len(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 0x80 {
        return Some((usize::from(first), 1));
    }
    if first == 0x80 {
        return None;
    }
    let nbytes = usize::from(first & 0x7f);
    if nbytes == 0 || nbytes > 3 || input.len() < 1 + nbytes {
        return None;
    }
    let mut len = 0usize;
    for byte in input.get(1..1 + nbytes)? {
        len = (len << 8) | usize::from(*byte);
    }
    Some((len, 1 + nbytes))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use arkavo_ca_api::{MlDsaKey, MlDsaLevel};
    use der::asn1::{BitString, Ia5String, OctetString, SetOfVec};
    use der::oid::AssociatedOid;
    use der::{Any, Decode, Encode};
    use rcgen::{
        BasicConstraints as RcBasicConstraints, CertificateParams, DistinguishedName, IsCa,
        KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65,
    };
    use x509_cert::attr::{Attribute, Attributes};
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectAltName};
    use x509_cert::name::Name;
    use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

    use super::{CsrError, check_csr};

    fn signed_csr(exts: Vec<Extension>) -> Result<Vec<u8>, String> {
        let key = MlDsaKey::generate(MlDsaLevel::L65).map_err(|e| e.to_string())?;
        let spki = SubjectPublicKeyInfoOwned::from_der(&key.public_key().spki_der())
            .map_err(|e| e.to_string())?;
        let alg = AlgorithmIdentifierOwned::from_der(&MlDsaLevel::L65.algorithm_identifier_der())
            .map_err(|e| e.to_string())?;
        let ext_req = ExtensionReq(exts);
        let ext_any = Any::from_der(&ext_req.to_der().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let mut values = SetOfVec::new();
        values.insert(ext_any).map_err(|e| e.to_string())?;
        let mut attributes = Attributes::new();
        attributes
            .insert(Attribute {
                oid: ExtensionReq::OID,
                values,
            })
            .map_err(|e| e.to_string())?;
        let info = CertReqInfo {
            version: Version::V1,
            subject: Name::default(),
            public_key: spki,
            attributes,
        };
        let info_der = info.to_der().map_err(|e| e.to_string())?;
        let sig = key.sign(&info_der).map_err(|e| e.to_string())?;
        let req = CertReq {
            info,
            algorithm: alg,
            signature: BitString::from_bytes(&sig).map_err(|e| e.to_string())?,
        };
        req.to_der().map_err(|e| e.to_string())
    }

    fn san_ext(name: &str) -> Result<Extension, String> {
        let san = SubjectAltName(vec![GeneralName::DnsName(
            Ia5String::new(name).map_err(|e| e.to_string())?,
        )]);
        Ok(Extension {
            extn_id: SubjectAltName::OID,
            critical: false,
            extn_value: OctetString::new(san.to_der().map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        })
    }

    #[test]
    fn mldsa65_csr_matches_dns_name() -> Result<(), String> {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let mut params =
            CertificateParams::new(vec!["MTC.Example.Test".into()]).map_err(|e| e.to_string())?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
        let mut expected = BTreeSet::new();
        expected.insert("mtc.example.test".to_string());
        check_csr(csr.der(), &expected).map_err(|_| "csr rejected".to_string())?;
        expected.insert("other.test".to_string());
        if check_csr(csr.der(), &expected).is_ok() {
            return Err("extra name was accepted".into());
        }
        Ok(())
    }

    #[test]
    fn rejects_ca_basic_constraints_and_cert_sign_key_usages() -> Result<(), String> {
        let expected = BTreeSet::from(["mtc.example.test".to_string()]);

        // BasicConstraints(cA=TRUE)
        let bc_ca = Extension {
            extn_id: BasicConstraints::OID,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_der()
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?,
        };
        let csr_ca = signed_csr(vec![san_ext("mtc.example.test")?, bc_ca])?;
        assert_eq!(check_csr(&csr_ca, &expected), Err(CsrError::Shape));

        // BasicConstraints(cA=FALSE) is allowed
        let bc_leaf = Extension {
            extn_id: BasicConstraints::OID,
            critical: false,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()
                .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?,
        };
        let csr_leaf = signed_csr(vec![san_ext("mtc.example.test")?, bc_leaf])?;
        assert!(check_csr(&csr_leaf, &expected).is_ok());

        // KeyUsage(keyCertSign) and KeyUsage(cRLSign)
        for bad_ku in [KeyUsages::KeyCertSign, KeyUsages::CRLSign] {
            let ku_ext = Extension {
                extn_id: KeyUsage::OID,
                critical: true,
                extn_value: OctetString::new(
                    KeyUsage(bad_ku.into())
                        .to_der()
                        .map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?,
            };
            let csr_ku = signed_csr(vec![san_ext("mtc.example.test")?, ku_ext])?;
            assert_eq!(check_csr(&csr_ku, &expected), Err(CsrError::Shape));
        }

        // Duplicate SubjectAltName extension
        let csr_dup_san = signed_csr(vec![
            san_ext("mtc.example.test")?,
            san_ext("mtc.example.test")?,
        ])?;
        assert_eq!(check_csr(&csr_dup_san, &expected), Err(CsrError::Shape));

        // Also check via rcgen with CA flag and KeyCertSign.
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let mut params =
            CertificateParams::new(vec!["mtc.example.test".into()]).map_err(|e| e.to_string())?;
        params.is_ca = IsCa::Ca(RcBasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let rcgen_csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
        assert_eq!(check_csr(rcgen_csr.der(), &expected), Err(CsrError::Shape));
        Ok(())
    }
}
