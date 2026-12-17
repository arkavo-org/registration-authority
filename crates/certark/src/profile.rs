//! Which ACME profile and key type an order uses.
//!
//! certark requests Merkle Tree Certificates only. It knows two profile
//! names: `mtc` (`arkavo-ra`) and `mtcshortlived` (Let's Encrypt). Another
//! name is passed through when given with `--profile`, and the downloaded
//! certificate is still required to be an MTC.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::keys::SubscriberKeyType;
use crate::secret::printable;

/// Profile names certark recognises as MTC profiles.
pub const MTC_PROFILES: [&str; 2] = ["mtc", "mtcshortlived"];

/// Chooses the profile. An explicit profile must be advertised in the
/// directory's `meta.profiles`. Without one, exactly one of
/// [`MTC_PROFILES`] must be advertised.
///
/// # Errors
/// Fails, before any order is created, if the choice is not possible.
pub fn resolve_profile(advertised: &BTreeSet<String>, requested: Option<&str>) -> Result<String> {
    let list = || {
        if advertised.is_empty() {
            "none".to_owned()
        } else {
            advertised
                .iter()
                .map(|name| printable(name))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    if let Some(requested) = requested {
        if !advertised.contains(requested) {
            return Err(Error::Usage(format!(
                "the server does not advertise profile `{}` (advertised: {})",
                printable(requested),
                list()
            )));
        }
        if !MTC_PROFILES.contains(&requested) {
            tracing::warn!(
                profile = requested,
                "certark does not know this profile; the certificate must still be a Merkle Tree Certificate"
            );
        }
        return Ok(requested.to_owned());
    }
    let known: Vec<&str> = MTC_PROFILES
        .into_iter()
        .filter(|name| advertised.contains(*name))
        .collect();
    match known.as_slice() {
        [only] => Ok((*only).to_owned()),
        [] => Err(Error::Usage(format!(
            "the server advertises no Merkle Tree Certificate profile certark knows (advertised: {}); name one with --profile",
            list()
        ))),
        _ => Err(Error::Usage(format!(
            "the server advertises more than one Merkle Tree Certificate profile ({}); choose one with --profile",
            known.join(", ")
        ))),
    }
}

/// Chooses the subscriber key type: ML-DSA-44 for `mtcshortlived`, which
/// accepts nothing else, and ML-DSA-65 for `mtc`.
///
/// # Errors
/// Fails if the profile is not one certark knows and no type was given.
pub fn resolve_key_type(
    profile: &str,
    requested: Option<SubscriberKeyType>,
) -> Result<SubscriberKeyType> {
    let default = match profile {
        "mtcshortlived" => Some(SubscriberKeyType::MlDsa44),
        "mtc" => Some(SubscriberKeyType::MlDsa65),
        _ => None,
    };
    let key_type = requested.or(default).ok_or_else(|| {
        Error::Usage(format!(
            "certark has no default key type for profile `{}`; pass --key-type",
            printable(profile)
        ))
    })?;
    if profile == "mtcshortlived" && key_type != SubscriberKeyType::MlDsa44 {
        tracing::warn!(
            key_type = key_type.as_str(),
            "Let's Encrypt's mtcshortlived profile accepted only ml-dsa-44 keys when certark was released"
        );
    }
    Ok(key_type)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeSet;

    use super::{resolve_key_type, resolve_profile};
    use crate::keys::SubscriberKeyType;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn the_advertised_mtc_profile_is_the_default() {
        assert_eq!(resolve_profile(&set(&["mtc"]), None).unwrap(), "mtc");
        let staging = set(&["classic", "mtcshortlived", "shortlived", "tlsserver"]);
        assert_eq!(resolve_profile(&staging, None).unwrap(), "mtcshortlived");
    }

    #[test]
    fn no_default_without_exactly_one_known_profile() {
        assert!(resolve_profile(&set(&[]), None).is_err());
        assert!(resolve_profile(&set(&["classic", "tlsserver"]), None).is_err());
        let both = resolve_profile(&set(&["mtc", "mtcshortlived"]), None).unwrap_err();
        assert!(both.to_string().contains("--profile"));
    }

    #[test]
    fn an_explicit_profile_must_be_advertised() {
        let advertised = set(&["mtc", "mtcshortlived", "futuremtc"]);
        assert_eq!(resolve_profile(&advertised, Some("mtc")).unwrap(), "mtc");
        assert_eq!(
            resolve_profile(&advertised, Some("futuremtc")).unwrap(),
            "futuremtc"
        );
        assert!(resolve_profile(&advertised, Some("x509")).is_err());
        assert!(resolve_profile(&set(&[]), Some("mtc")).is_err());
    }

    #[test]
    fn key_type_defaults_follow_the_profile() {
        assert_eq!(
            resolve_key_type("mtc", None).unwrap(),
            SubscriberKeyType::MlDsa65
        );
        assert_eq!(
            resolve_key_type("mtcshortlived", None).unwrap(),
            SubscriberKeyType::MlDsa44
        );
        assert_eq!(
            resolve_key_type("mtc", Some(SubscriberKeyType::MlDsa87)).unwrap(),
            SubscriberKeyType::MlDsa87
        );
        assert!(resolve_key_type("futuremtc", None).is_err());
        assert_eq!(
            resolve_key_type("futuremtc", Some(SubscriberKeyType::MlDsa44)).unwrap(),
            SubscriberKeyType::MlDsa44
        );
    }
}
