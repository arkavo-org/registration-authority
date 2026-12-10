# arkavo-ra

ACME registration authority (`RFC 8555`, `http-01` only) for the Arkavo MTC-only post-quantum PKI.

`arkavo-ra` terminates ACME over post-quantum TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`, ML-DSA leaf certificates), validates domain control over HTTP-01, verifies subscriber ML-DSA PKCS#10 CSRs, and submits issuance requests to `arkavo-ca` over mutual TLS + ML-DSA-87 `COSE_Sign1` (`arkavo-ca-api`).

## Key-Separation & Repository Boundaries

`registration-authority` and `certificate-authority` are strictly privilege-separated:

- **What `arkavo-ra` holds:**
  - ACME accounts, orders, authorizations, challenges, and nonces (SQLite WAL, mode `0600`, symlinks refused).
  - Its own ML-DSA-87 COSE client key (`--cose-key`), ACME TLS server identity (`--server-cert` / `--server-key`), mTLS client identity for the CA (`--client-cert` / `--client-key`), and CA server trust root (`--ca-server-root`).
  - At startup, `arkavo-ra` verifies that all configured SPKIs (`cose_key`, `server_cert` leaf, `client_cert` leaf, and `ca_server_root`) are pairwise distinct.
- **What `arkavo-ra` never holds:**
  - No CA cosigner, log-operator, X.509 issuer, or mirror signing key flag, file, environment variable, or API exists in `arkavo-ra`.
  - Challenge tokens and key authorizations are never emitted to `tracing`.
- **What `arkavo-ca` never sees:**
  - ACME accounts, orders, authorizations, challenge tokens, or key authorizations are never transmitted to the CA API.

## MTC-Only ACME Directory & Endpoints

`arkavo-ra` serves an MTC-only ACME surface aligned with `draft-ietf-plants-merkle-tree-certs-09` and `arkavo-ca`:

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/acme/directory` | Directory document. Advertises `meta.profiles.mtc` only. Keeps `"revokeCert": null`, `"newAuthz": null`, and `"renewalInfo": null` for `instant-acme` 0.8.6 deserialization compatibility. |
| `HEAD`, `GET` | `/acme/new-nonce` | Returns a fresh 128-bit `Replay-Nonce` (`200 OK` on `HEAD`, `204 No Content` on `GET`). Active SQLite nonces are bounded with oldest-first eviction. |
| `GET` | `/acme/terms` | Terms of service text. |
| `GET` | `/acme/profile/mtc` | Profile description (`404` for any other profile, including `x509`). |
| `POST` | `/acme/new-account` | Account creation & `onlyReturnExisting` (`RFC 8555` §7.3). Accepts `ES256` and `RFC 9964` `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (`kty: "AKP"`). Unsupported JWS `alg` returns HTTP `400` `badSignatureAlgorithm`. |
| `POST` | `/acme/acct/{id}` | POST-as-GET, contact update, and account deactivation. |
| `POST` | `/acme/acct/{id}/orders` | POST-as-GET list of order URLs for the account. |
| `POST` | `/acme/key-change` | Key rotation (`RFC 8555` §7.3.5): inner JWS protected `url` must equal `/acme/key-change` (no `nonce` or `kid`); inner payload `account` must equal `/acme/acct/{id}`; key collisions return `409 Conflict` with `Location`. |
| `POST` | `/acme/new-order` | DNS identifiers only (lowercase LDH, no wildcards/underscores). Omitted or `"mtc"` profile maps to CA wire profile `mtc-tls-server`; any other profile string (including `"x509"`) is rejected as `malformed` without calling the CA. Enforces 10 orders per account per rolling hour (`429 rateLimited`). |
| `POST` | `/acme/authz/{id}` | POST-as-GET and authorization deactivation. Enforces expiry against current time. |
| `POST` | `/acme/chall/{id}` | Triggers `http-01` validation on TCP port 80 with no redirects, `Transfer-Encoding: chunked` support (`RFC 9112` §7.1), SSRF blocking of non-global IPs in `SystemResolver`, and a 15 s overall fetch deadline. Enforces order and authorization expiry. |
| `POST` | `/acme/order/{id}` | POST-as-GET order state; polls CA status while `processing` and transitions expired `pending`/`ready` orders to `invalid`. |
| `POST` | `/acme/order/{id}/finalize` | Verifies ML-DSA PKCS#10 PoP, exact dNSName match, absence of `BasicConstraints(cA=TRUE)`, `KeyUsage(keyCertSign|cRLSign)`, and duplicate `SubjectAltName` extensions; atomically claims finalization; submits to CA `POST /v1/issue`. |
| `POST` | `/acme/cert/{id}` | POST-as-GET returns the standalone MTC as `application/pem-certificate-chain`. |

**Revocation note:** `/acme/revoke-cert` is intentionally absent (`404 Not Found` and `"revokeCert": null` in `/acme/directory`). MTC revocation uses short validity windows (`<= 7 days`) and `PLANTS-09` §7.5 `revoked_ranges` in relying-party trust bundles.

## Hardening Controls

- **Listener & HTTP/1.1 limits:** HTTP/1.1-only, concurrent TLS connection cap (`128`), 10 s TLS handshake timeout, 10 s HTTP header read timeout, max 32 headers, 32 KiB header buffer, 256 KiB body cap, 64 concurrent in-flight ACME requests with load shedding, 30 s per-request timeout, and `X-Content-Type-Options: nosniff` + `Cache-Control: no-store` on every response.
- **SSRF & slow-drip protection:** `SystemResolver` runs via `tokio::task::spawn_blocking` with a timeout and rejects loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), multicast, unspecified, and IPv4-mapped non-global addresses. Explicit `--resolve HOST=IP` overrides remain allowed for local testbeds.
- **CA client hardening:** Validates `--ca-base` and `--external-base` are clean `https://` URLs with no embedded credentials, query, or fragment; fails closed if the system clock is unavailable; caps CA HTTP responses at 1 MiB.
- **Storage hygiene:** Rejects symlinks on the SQLite database, WAL/SHM sidecars, and parent directory; creates new parent directories with mode `0700`; enforces mode `0600` on database files and propagates permission errors; caps active rows in `nonces`.

## CLI Flags

```text
arkavo-ra [OPTIONS] --sqlite <PATH> --ca-base <URL> --cose-key <PATH> \
  --server-cert <PATH> --server-key <PATH> --ca-server-root <PATH> \
  --client-cert <PATH> --client-key <PATH>
```

| Flag | Default | Description |
|---|---|---|
| `--listen <ADDR>` | `127.0.0.1:8444` | TCP socket address for the ACME HTTPS listener. |
| `--external-base <URL>` | `https://127.0.0.1:8444` | External `https://` origin used in directory and resource URLs (no credentials, query, or fragment). |
| `--sqlite <PATH>` | *(required)* | SQLite WAL database path (mode `0600`, symlinks rejected). |
| `--ca-base <URL>` | *(required)* | CA restricted API `https://` base URL (no credentials, query, or fragment). |
| `--cose-key <PATH>` | *(required)* | RA ML-DSA-87 COSE signing key PEM (mode `0600`). |
| `--server-cert <PATH>` | *(required)* | ACME listener TLS certificate chain PEM (ML-DSA leaf). |
| `--server-key <PATH>` | *(required)* | ACME listener TLS private key PEM (mode `0600`). |
| `--ca-server-root <PATH>` | *(required)* | CA restricted API TLS server root certificate PEM. |
| `--client-cert <PATH>` | *(required)* | RA client certificate PEM for mTLS to the CA (ML-DSA leaf). |
| `--client-key <PATH>` | *(required)* | RA client private key PEM for mTLS to the CA (mode `0600`). |
| `--resolve <HOST=IP>` | *(repeatable)* | Explicit `http-01` host-to-IP override for local testbeds (applies only to the challenge TCP connection on port 80). |

## Building & Testing

This workspace expects `arkavo-org/certificate-authority` checked out as a sibling directory (`../certificate-authority`) for the `arkavo-ca-api` path dependency.

```sh
# Build the binary
cargo build --offline --bin arkavo-ra

# Run unit and port-80 http-01 integration tests (requires binding TCP port 80)
cargo test -p arkavo-ra --offline -- --test-threads=1

# Run strict clippy checks
cargo clippy --workspace --all-targets --offline -- -D warnings

# Run cross-repo end-to-end MTC acceptance test (from registration-authority/)
cargo test --manifest-path ../certificate-authority/Cargo.toml -p mtc-testbed --offline -- --test-threads=1
```

On Linux, binding TCP port 80 without root requires `CAP_NET_BIND_SERVICE` or `sysctl -w net.ipv4.ip_unprivileged_port_start=80`.
