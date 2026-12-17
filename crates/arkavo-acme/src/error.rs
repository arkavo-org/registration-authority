//! Errors the client reports, including ACME problem documents.

use std::fmt;
use std::path::PathBuf;

/// An RFC 7807 problem document returned by an ACME server (RFC 8555 section 6.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeProblem {
    /// Problem type, e.g. `urn:ietf:params:acme:error:rejectedIdentifier`.
    pub problem_type: Option<String>,
    /// The server's explanation.
    pub detail: Option<String>,
    /// HTTP status carried in the document.
    pub status: Option<u16>,
    /// Per-identifier problems (RFC 8555 section 6.7.1).
    pub subproblems: Vec<AcmeSubproblem>,
}

/// One entry of a problem document's `subproblems`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeSubproblem {
    /// Identifier the subproblem is about.
    pub identifier: Option<String>,
    /// Problem type.
    pub problem_type: Option<String>,
    /// The server's explanation.
    pub detail: Option<String>,
}

fn write_type_and_detail(
    f: &mut fmt::Formatter<'_>,
    problem_type: Option<&str>,
    detail: Option<&str>,
) -> fmt::Result {
    f.write_str(problem_type.unwrap_or("(no type)"))?;
    f.write_str(": ")?;
    f.write_str(detail.unwrap_or("(no detail)"))
}

impl fmt::Display for AcmeProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_type_and_detail(f, self.problem_type.as_deref(), self.detail.as_deref())?;
        if let Some(status) = self.status {
            write!(f, " (HTTP {status})")?;
        }
        for sub in &self.subproblems {
            f.write_str("; ")?;
            if let Some(identifier) = &sub.identifier {
                write!(f, "{identifier}: ")?;
            }
            write_type_and_detail(f, sub.problem_type.as_deref(), sub.detail.as_deref())?;
        }
        Ok(())
    }
}

/// Why a run failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A flag value was rejected before anything was sent.
    #[error("{0}")]
    Usage(String),
    /// A file or directory operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// Path the operation was on.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A file was refused: a symbolic link, not a regular file, or too widely readable.
    #[error("{}: {reason}", path.display())]
    UnsafeFile {
        /// The refused path.
        path: PathBuf,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The account file cannot be used for this server.
    #[error("account file {}: {reason}", path.display())]
    Account {
        /// The account file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The TLS client configuration could not be built.
    #[error("TLS configuration: {0}")]
    Tls(String),
    /// The subscriber key or CSR could not be made.
    #[error("subscriber key: {0}")]
    Key(String),
    /// The server answered with a problem document.
    #[error("{context}: ACME problem {problem}")]
    Problem {
        /// What the client was doing.
        context: &'static str,
        /// The server's problem document.
        problem: AcmeProblem,
    },
    /// The server did not validate an identifier.
    #[error(
        "authorization for {identifier} failed: {}",
        .problem.as_ref().map_or_else(|| "the server gave no reason".to_owned(), |p| format!("ACME problem {p}"))
    )]
    Authorization {
        /// The identifier that was not validated.
        identifier: String,
        /// The problem on the failed challenge, when the server gave one.
        problem: Option<AcmeProblem>,
    },
    /// The connection failed, or the response was not what RFC 8555 requires.
    #[error("{context}: {message}")]
    Protocol {
        /// What the client was doing.
        context: &'static str,
        /// What went wrong.
        message: String,
    },
    /// The overall deadline passed.
    #[error("timed out after {seconds} s while {waiting_for}")]
    Timeout {
        /// The `--timeout` value.
        seconds: u64,
        /// What the client was waiting for.
        waiting_for: &'static str,
    },
}

impl Error {
    pub(crate) fn io(path: &std::path::Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    pub(crate) fn unsafe_file(path: &std::path::Path, reason: &'static str) -> Self {
        Self::UnsafeFile {
            path: path.to_path_buf(),
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeProblem, AcmeSubproblem, Error};

    #[test]
    fn problem_shows_type_detail_status_and_subproblems() {
        let problem = AcmeProblem {
            problem_type: Some("urn:ietf:params:acme:error:rejectedIdentifier".into()),
            detail: Some("wildcards are not issued".into()),
            status: Some(400),
            subproblems: vec![AcmeSubproblem {
                identifier: Some("*.example.test".into()),
                problem_type: Some("urn:ietf:params:acme:error:malformed".into()),
                detail: None,
            }],
        };
        let text = Error::Problem {
            context: "creating the order",
            problem,
        }
        .to_string();
        assert_eq!(
            text,
            "creating the order: ACME problem urn:ietf:params:acme:error:rejectedIdentifier: \
             wildcards are not issued (HTTP 400); *.example.test: \
             urn:ietf:params:acme:error:malformed: (no detail)"
        );
    }

    #[test]
    fn authorization_without_a_problem_says_so() {
        let text = Error::Authorization {
            identifier: "a.example.test".into(),
            problem: None,
        }
        .to_string();
        assert_eq!(
            text,
            "authorization for a.example.test failed: the server gave no reason"
        );
    }
}
