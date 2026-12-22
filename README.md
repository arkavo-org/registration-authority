# arkavo-ra

This is the registration authority (arkavo-ra) for Arkavo MTC, Arkavo's experimental post-quantum certificate authority for Merkle Tree Certificates (MTC), as specified in draft-ietf-plants-merkle-tree-certs-09 from the IETF [PLANTS (PKI, Logs, And Tree Signatures) working group](https://datatracker.ietf.org/wg/plants/about/). It is an ACME (RFC 8555) server that validates domain control and passes certificate requests to the CA in [certificate-authority](https://github.com/arkavo-org/certificate-authority); the CA's log is mirrored and cosigned by activity-mtcd in [activity](https://github.com/arkavo-org/activity). Arkavo MTC is not a browser-trusted root: relying parties trust an Arkavo bundle distributed out of band, and v0 does not claim compliance with the [Chrome Quantum-resistant Root Program (CQRP)](https://googlechrome.github.io/chromerootprogram/cqrp/policy/).

ACME registration authority (`RFC 8555`, `RFC 9773` ARI, `TAI-08` / `PLANTS-09` `CertificatePropertyList`, `http-01` / `dns-01` / `tls-alpn-01` DCV with MPIC) for the Arkavo MTC-only post-quantum PKI.

`arkavo-ra` terminates ACME over post-quantum TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`, ML-DSA leaf certificates), validates domain control (`http-01`, `dns-01`, `tls-alpn-01`) with Multi-Perspective Issuance Corroboration (MPIC), verifies subscriber ML-DSA PKCS#10 CSRs, and submits issuance requests to `arkavo-ca` over mutual TLS + ML-DSA-87 `COSE_Sign1` (`arkavo-ca-api`).

## Key-Separation & Repository Boundaries

`registration-authority` and `certificate-authority` are strictly privilege-separated:

- **What `arkavo-ra` holds:**
  - ACME accounts, orders, authorizations, challenges, nonces, and ARI lookup metadata keyed on `(issuer_aki, serial_der)` (never full outer certificate DER; SQLite WAL, mode `0600`, symlinks refused).
  - Its own ML-DSA-87 COSE client key (`--cose-key`), ACME TLS server identity (`--server-cert` / `--server-key`), mTLS client identity for the CA (`--client-cert` / `--client-key`), optional dedicated MPIC mTLS client identity (`--mpic-client-cert` / `--mpic-client-key`), and CA/MPIC server trust roots (`--ca-server-root`, `--mpic-root` required when `--mpic-vantage` is configured).
  - At startup, `arkavo-ra` verifies that all configured SPKIs (`cose_key`, `server_cert` leaf, `client_cert` leaf, `ca_server_root`, `mpic_root`, and optional `mpic_client_cert`) are pairwise distinct.
- **What `arkavo-ra` never holds:**
  - No CA cosigner, log-operator, X.509 issuer, or mirror signing key flag, file, environment variable, or API exists in `arkavo-ra`.
  - Challenge tokens, key authorizations, and validation digests are never emitted to `tracing` or `Debug` logs.
- **What `arkavo-ca` never sees:**
  - ACME accounts, orders, authorizations, challenge tokens, or key authorizations are never transmitted to the CA API.

## MTC-Only ACME Directory & Endpoints

`arkavo-ra` serves an MTC-only ACME surface aligned with `draft-ietf-plants-merkle-tree-certs-09`, `draft-ietf-tls-trust-anchor-ids-08`, and `arkavo-ca`:

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/acme/directory` | Directory document. Advertises `meta.profiles.mtc` only and `"renewalInfo": "<external_base>/acme/renewal-info"`. Keeps `"revokeCert": null` and `"newAuthz": null` for `instant-acme` 0.8.6 deserialization compatibility. |
| `HEAD`, `GET` | `/acme/new-nonce` | Returns a fresh HMAC-authenticated `Replay-Nonce` (`200 OK` on `HEAD`, `204 No Content` on `GET`) without writing to SQLite. Spent nonces are tracked in a bounded in-memory set with key rotation on saturation and per-IP rate limiting. |
| `GET` | `/acme/terms` | Terms of service text. |
| `GET` | `/acme/profile/mtc` | Profile description (`404` for any other profile, including `x509`). |
| `GET` | `/acme/renewal-info/{certID}` | Unauthenticated `RFC 9773` §4.1 ACME Renewal Information endpoint. Parses strict `base64url_nopad(AKI.keyIdentifier) "." base64url_nopad(DER_value_octets(serialNumber))`, returning `suggestedWindow`, optional `explanationURL`, and `Retry-After` (with immediate renewal windows for serial ranges in `--ari-notices`), or `400`/`404` `application/problem+json`. |
| `POST` | `/acme/new-account` | Account creation & `onlyReturnExisting` (`RFC 8555` §7.3). Accepts `ES256` (unless `--require-pq-account-jws` is set) and `RFC 9964` `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (`kty: "AKP"`). Unsupported or disallowed JWS `alg` returns HTTP `400` `badSignatureAlgorithm`. |
| `POST` | `/acme/acct/{id}` | POST-as-GET, contact update, and account deactivation. |
| `POST` | `/acme/acct/{id}/orders` | POST-as-GET list of order URLs for the account. |
| `POST` | `/acme/key-change` | Key rotation (`RFC 8555` §7.3.5): inner JWS protected `url` must equal `/acme/key-change` (no `nonce` or `kid`); inner payload `account` must equal `/acme/acct/{id}`; key collisions return `409 Conflict` with `Location`. Of several changes signed by the same old key, only the first succeeds. Enforces `--require-pq-account-jws` on both outer and inner JWS. |
| `POST` | `/acme/new-order` | DNS identifiers only (lowercase LDH, no wildcards/underscores). Omitted or `"mtc"` profile maps to CA wire profile `mtc-tls-server`; any other profile string (including `"x509"`) is rejected as `malformed` without calling the CA. Supports optional `RFC 9773` §5 `replaces` (`certID` ownership, identifier overlap, and `409 alreadyReplaced` checks). Enforces 10 orders per account per rolling hour (`429 rateLimited`). |
| `POST` | `/acme/authz/{id}` | POST-as-GET and authorization deactivation. Offers `http-01` (first), `dns-01`, and `tls-alpn-01` challenges. Enforces expiry against current time. |
| `POST` | `/acme/chall/{id}` | Triggers `http-01` (TCP port 80, no redirects, chunked decoding, SSRF blocking, 15 s deadline), `dns-01` (`_acme-challenge.<domain>` TXT over async UDP+EDNS0/TCP with optional `--require-dnssec-ad`), or `tls-alpn-01` (`RFC 8737`, TCP port 443, SNI `<domain>`, ALPN `acme-tls/1`, critical `id-pe-acmeIdentifier` `1.3.6.1.5.5.7.1.31`, SSRF blocking, 15 s deadline). Enforces MPIC quorum (required `>= 2` for non-`.test` domains; `.test` local testbeds work without remote vantages). |
| `POST` | `/acme/order/{id}` | POST-as-GET order state; asks the CA about a `processing` order at most once a second, however many requests arrive (`Retry-After: 1`), and transitions expired `pending`/`ready` orders to `invalid`. |
| `POST` | `/acme/order/{id}/finalize` | Verifies ML-DSA PKCS#10 PoP, exact dNSName match, absence of `BasicConstraints(cA=TRUE)`, `KeyUsage(keyCertSign|cRLSign)`, and duplicate `SubjectAltName` extensions; atomically claims finalization; submits to CA `POST /v1/issue` with the validated `Validation.method`. |
| `POST` | `/acme/cert/{id}` | POST-as-GET with `Vary: Accept`. Defaults to `application/pem-certificate-chain`; serves `application/pem-certificate-chain-with-properties` (`TAI-08` §§7.1–7.5 / `PLANTS-09` §9.2 strict `RFC 7468` PEM with `CERTIFICATE PROPERTIES` first, raw unprefixed `trust_anchor_id` type `0` and standalone `trust_anchor_groups` type `1`, never emitting reserved type `2`) when explicitly accepted by the client. When `--enable-landmark-alternate` is set and the certificate is unexpired (or cached), emits `Link: <.../acme/cert/{id}/landmark>;rel="acme-optional-alternate"`. |
| `POST` | `/acme/cert/{id}/landmark` | POST-as-GET (`PLANTS-09` §9.1) gated behind `--enable-landmark-alternate` (`404` when disabled). Polls CA `POST /v1/issue/status` when not yet cached: returns `202 Accepted` with empty body and bounded `Retry-After` while unexpired and awaiting a covering landmark, `200 OK` (with `Accept` content negotiation and `Vary: Accept`) once available and persisted, `401 unauthorized` for non-owning accounts, and `410 Gone` (`application/problem+json`) if the certificate expires before a landmark is allocated so clients terminate polling. |

**Notes & coordination:**
- **Revocation:** `/acme/revoke-cert` is intentionally absent (`404 Not Found` and `"revokeCert": null` in `/acme/directory`). MTC revocation uses short validity windows (`<= 7 days`), `RFC 9773` ARI immediate-renewal windows, and `PLANTS-09` §7.5 `revoked_ranges` in relying-party trust bundles.
- **Landmark alternate gating:** `--enable-landmark-alternate` defaults to `false` so deployments running without CA landmark allocation never advertise `Link: rel="acme-optional-alternate"` or trap clients in `202` retry loops. Enable it when `arkavo-ca` has landmark allocation active.
- **DCV method support:** `arkavo-ra` exposes `http-01` first, followed by `dns-01` and `tls-alpn-01`, and forwards the validated method in `IssueRequest.identifiers[].validation.method` (accepted by `arkavo-ca` with all three methods enabled by default).

## Hardening Controls

- **Listener & HTTP/1.1 limits:** HTTP/1.1-only, concurrent TLS connection cap (`128` global, `16` per IP on ACME / `32` per IP on vantage; on ACME, `2` per IP once half of the global cap is in use), 5 min connection lifetime, 5 s TLS handshake timeout, 10 s HTTP header read timeout, max 32 headers, 32 KiB header buffer, 256 KiB body cap read under a 5 s deadline outside the 64-slot POST handler pool, separate 32-slot GET/HEAD pool (so POST floods cannot starve `/acme/directory` or `/acme/new-nonce`), per-IP rate limits on `newNonce`/`newAccount`/`newOrder`, IPv6 clients counted by /64 in every per-IP limit, 30 s per-request timeout, and `X-Content-Type-Options: nosniff` + `Cache-Control: no-store` on every response.
- **SSRF & slow-drip protection:** `SystemResolver` runs via `tokio::task::spawn_blocking` with a timeout, resolves DNS names as absolute FQDNs (trailing dot) rejecting single-label names, IP literals, and all-numeric TLDs, and rejects loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), Azure WireServer (`168.63.129.16/32`), link-local / cloud metadata (`169.254.0.0/16`), IETF protocol assignments / OCI metadata (`192.0.0.0/24`, including `192.0.0.192`), deprecated 6to4 (`2002::/16`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), multicast, unspecified, IPv4-mapped non-global addresses, and any operator-configured `--block-cidr` / `blocked_cidrs` prefixes for both `http-01` and `tls-alpn-01`. Explicit `--resolve HOST=IP` overrides are restricted to `.test` domains.
- **CA call limits:** Every 10 s, one account can trigger at most 30 submissions, 30 order polls and 10 landmark polls at the CA, and all accounts together at most 1,000 order polls and 250 landmark polls. This keeps polling below the CA's limit of 25,000 remembered requests per RA key. Once half of a shared limit is used, an account that already made 2 polls in that period waits for the next one, so a few busy accounts can't lock out the rest. A landmark is asked for at most once per `--landmark-retry-after`. A request over a limit gets the stored order or `202 Accepted` with `Retry-After`, never an error, except a repeated `finalize`, which gets `503` with `Retry-After`. The log event `ca.poll_budget_low` means half of a shared limit was used. A `401` from the CA leaves the order open for a retry.
- **MPIC fail-closed quorum:** Remote vantage points (`POST /v1/corroborate`) are queried concurrently over PQ mTLS using a mandatory dedicated `--mpic-root`; active quorum disagreement fails closed without logging challenge tokens or digests, while transient vantage unreachability returns a retryable `503` without permanently burning the challenge. Non-`.test` domains fail closed unless MPIC is configured with quorum `>= 2`.
- **CA client hardening:** Validates `--ca-base`, `--external-base`, and `--mpic-vantage` are clean `https://` URLs with no embedded credentials, query, or fragment; fails closed if the system clock is unavailable; caps CA HTTP responses at 1 MiB; runs finalize CA submissions in detached tasks with startup/periodic recovery and treats transient CA 5xx/429 errors as retryable without invalidating logged issuances.
- **Storage hygiene:** Rejects symlinks on the SQLite database, WAL/SHM sidecars, and parent directory; creates new parent directories with mode `0700`; enforces mode `0600` on database files; validates `mailto:` account contacts (max 8, max 254 chars); runs periodic pruning of expired/invalid records; and uses HMAC-authenticated in-memory nonces with zero DB writes on unauthenticated requests.

## CLI Flags & TOML Configuration (`arkavo-ra`)

Every option can be supplied in a strict TOML file via `--config <PATH>` (unknown fields are rejected) and selectively overridden on the command line.

```text
arkavo-ra [--config <PATH>] [OPTIONS]
```

| Flag / TOML key | Default | Description |
|---|---|---|
| `--config <PATH>` | *(none)* | Optional strict TOML configuration file (`deny_unknown_fields`). CLI flags override TOML values. |
| `--listen <ADDR>` / `listen` | `127.0.0.1:8444` | TCP socket address for the ACME HTTPS listener. |
| `--external-base <URL>` / `external_base` | `https://127.0.0.1:8444` | External `https://` origin used in directory and resource URLs (no credentials, query, or fragment). |
| `--sqlite <PATH>` / `sqlite` | *(required)* | SQLite WAL database path (mode `0600`, symlinks rejected). |
| `--ca-base <URL>` / `ca_base` | *(required)* | CA restricted API `https://` base URL (no credentials, query, or fragment). |
| `--cose-key <PATH>` / `cose_key` | *(required)* | RA ML-DSA-87 COSE service key PEM (mode `0600`). |
| `--server-cert <PATH>` / `server_cert` | *(required)* | ACME listener TLS certificate chain PEM (ML-DSA leaf). |
| `--server-key <PATH>` / `server_key` | *(required)* | ACME listener TLS private key PEM (mode `0600`). |
| `--ca-server-root <PATH>` / `ca_server_root` | *(required)* | CA restricted API TLS server root certificate PEM. |
| `--client-cert <PATH>` / `client_cert` | *(required)* | RA client certificate PEM for mTLS to the CA (ML-DSA leaf). |
| `--client-key <PATH>` / `client_key` | *(required)* | RA client private key PEM for mTLS to the CA (mode `0600`). |
| `--client-kid <KID>` / `client_kid` | `ra-1` | RA COSE client identifier (`iss`) sent to `arkavo-ca` (1–128 non-whitespace, non-control chars). |
| `--ca-audience <AUD>` / `ca_audience` | `oid/1.3.6.1.4.1.<ca_trust_anchor_id>` | Optional explicit CA COSE audience (`aud`) override. |
| `--resolve <HOST=IP>` / `resolve` | *(repeatable)* | Explicit `http-01` and `tls-alpn-01` host-to-IP override restricted to `.test` domains for local testbeds (applies only to DCV TCP connections). |
| `--ca-trust-anchor-id <OID>` / `ca_trust_anchor_id` | `32473.1001` | Public MTC CA Trust Anchor ID (dotted `RELATIVE-OID`) used for `CertificatePropertyList`, ARI fallback AKI, and default CA COSE `aud`. |
| `--ari-notices <PATH>` / `ari_notices` | *(none)* | Optional JSON file specifying ARI immediate-renewal serial ranges and `explanationURL` notices. |
| `--require-pq-account-jws` / `require_pq_account_jws` | `false` | When set, rejects classical `ES256` on `/acme/new-account`, `/acme/key-change`, and authenticated `kid` requests with HTTP `400` `badSignatureAlgorithm`, accepting `ML-DSA-44/65/87` (`kty: "AKP"`). |
| `--dns-resolver <ADDR>` / `dns_resolver` | *(`/etc/resolv.conf`)* | Repeatable upstream DNS resolver socket address for `dns-01` TXT queries and for the address lookups of `http-01` and `tls-alpn-01`. Must be loopback when `--require-dnssec-ad` is enabled. |
| `--require-dnssec-ad` / `require_dnssec_ad` | `false` | Require the DNSSEC Authenticated Data (`AD`) flag on every DNS answer used by `dns-01`, `http-01` and `tls-alpn-01` (requires local loopback validating `--dns-resolver`). Domains without DNSSEC then fail all three methods. |
| `--mpic-vantage <URL>` / `mpic_vantage` | *(none)* | Repeatable remote MPIC vantage-point `https://` base URL queried over PQ mTLS (`POST /v1/corroborate`). |
| `--mpic-quorum <N>` / `mpic_quorum` | *(vantage count)* | Minimum agreeing MPIC vantage points required for corroboration (non-`.test` domains require `>= 2`). |
| `--mpic-root <PATH>` / `mpic_root` | *(required with `--mpic-vantage`)* | Dedicated PEM trust root for MPIC vantage-point PQ mTLS (must have a distinct SPKI from `--ca-server-root`). |
| `--mpic-client-cert <PATH>` / `mpic_client_cert` | *(optional)* | Dedicated ML-DSA client certificate PEM for PQ mTLS to MPIC vantages (paired with `--mpic-client-key`; distinct from `--client-cert`). |
| `--mpic-client-key <PATH>` / `mpic_client_key` | *(optional)* | Dedicated client private key PEM for PQ mTLS to MPIC vantages (mode `0600`). |
| `--enable-landmark-alternate` / `enable_landmark_alternate` | `false` | Advertise `Link: rel="acme-optional-alternate"` on `POST /acme/cert/{id}` and enable `POST /acme/cert/{id}/landmark` (`PLANTS-09` §9.1). Enable only when `arkavo-ca` has landmark allocation active. |
| `--landmark-retry-after <SECS>` / `landmark_retry_after` | `60` | Bounded `Retry-After` seconds (`1..=3600`) returned on `202 Accepted` while awaiting landmark allocation. |
| `--admin-listen <ADDR>` / `admin_listen` | *(disabled)* | Optional plain HTTP/1.1 loopback/admin listener exposing `GET /healthz`, `GET /readyz` (SQLite health plus `ca_reachable` status; returns `200` during transient CA outages unless `--readyz-require-ca` is set), and `GET /metrics` (Prometheus text format including `ra_ca_reachable`). Non-loopback addresses require `--allow-non-loopback-admin`. |
| `--allow-non-loopback-admin` / `allow_non_loopback_admin` | `false` | Explicitly permit binding `--admin-listen` to a non-loopback address (unauthenticated HTTP). |
| `--readyz-require-ca` / `readyz_require_ca` | `false` | When set, `GET /readyz` returns `503` if `arkavo-ca` is unreachable. By default `/readyz` stays `200` on transient CA blips while reporting `"ca_reachable": false` and `ra_ca_reachable 0`. |
| `--block-cidr <CIDR>` / `blocked_cidrs` | *(none)* | Repeatable IPv4/IPv6 CIDR to block for `http-01` and `tls-alpn-01` DCV connections (e.g. cluster/service/node CIDRs). Combined (unioned) with TOML `blocked_cidrs`. |
| `--shutdown-timeout <SECS>` / `shutdown_timeout` | `30` | Bounded graceful drain timeout (`1..=300` s; defaults above the 20 s CA/vantage timeouts) on `SIGTERM` / `SIGINT` before aborting remaining connections and checkpointing SQLite WAL. |

> **Configuration notes:** TOML config files must not be group- or world-writable (`mode & 0o022 == 0` on Unix). Relative paths in TOML resolve against the process working directory. Repeatable CLI flags (`--resolve`, `--dns-resolver`, `--mpic-vantage`) replace the corresponding TOML list when provided on the CLI; `--block-cidr` is unioned with TOML `blocked_cidrs` so CLI additions never weaken TOML SSRF blocks.

## Stateless MPIC Vantage Server (`arkavo-mpic-vantage`)

`arkavo-mpic-vantage` is a stateless remote vantage-point server implementing `POST /v1/corroborate` over PQ-only TLS 1.3 mutual authentication (`X25519MLKEM768` / `MLKEM1024`, ML-DSA leaf certificate, dedicated `--client-auth-root`). It reuses the SSRF-hardened `http-01`, `dns-01`, and `tls-alpn-01` validators, redacts all challenge tokens and digests from logs/responses, supports strict TOML config (`--config`), exposes optional loopback `/healthz`, `/readyz`, and `/metrics` (`--admin-listen`), and drains cleanly on `SIGTERM` / `SIGINT`. Deploy each vantage with an independent DNS resolver (`--dns-resolver`) rather than a shared VPC resolver to preserve multi-perspective independence, and restrict inbound access to the RA's egress IP(s) at the network firewall as well as via `--allow-client-cidr`.

| Flag / TOML key | Default | Description |
|---|---|---|
| `--config <PATH>` | *(none)* | Optional strict TOML configuration file (`deny_unknown_fields`). |
| `--listen <ADDR>` / `listen` | `127.0.0.1:8446` | TCP socket address for the PQ mTLS `POST /v1/corroborate` listener. |
| `--server-cert <PATH>` / `server_cert` | *(required)* | Vantage TLS certificate chain PEM (ML-DSA leaf). |
| `--server-key <PATH>` / `server_key` | *(required)* | Vantage TLS private key PEM (mode `0600`). |
| `--client-auth-root <PATH>` / `client_auth_root` | *(required)* | Dedicated PEM trust root(s) authenticating RA mTLS clients. |
| `--dns-resolver <ADDR>` / `dns_resolver` | *(`/etc/resolv.conf`)* | Repeatable upstream DNS resolver socket address for `dns-01` TXT queries and for the address lookups of `http-01` and `tls-alpn-01` (must be loopback when `--require-dnssec-ad` is enabled). |
| `--require-dnssec-ad` / `require_dnssec_ad` | `false` | Require the DNSSEC Authenticated Data (`AD`) flag on every DNS answer used by `dns-01`, `http-01` and `tls-alpn-01` (requires local loopback validating `--dns-resolver`). Domains without DNSSEC then fail all three methods. |
| `--resolve <HOST=IP>` / `resolve` | *(repeatable)* | Explicit `http-01` and `tls-alpn-01` host-to-IP override restricted to `.test` domains for local testbeds. |
| `--block-cidr <CIDR>` / `blocked_cidrs` | *(none)* | Repeatable IPv4/IPv6 CIDR to block for `http-01` and `tls-alpn-01` DCV connections. Unioned with TOML `blocked_cidrs`. |
| `--allow-client-cidr <CIDR>` / `allow_client_cidrs` | *(none)* | Repeatable source IPv4/IPv6 CIDR allowlist for the PQ mTLS listener (drops unlisted peers before taking connection slots or starting TLS). Unioned with TOML `allow_client_cidrs`. |
| `--admin-listen <ADDR>` / `admin_listen` | *(disabled)* | Optional plain HTTP/1.1 loopback/admin listener exposing `GET /healthz`, `GET /readyz`, and `GET /metrics`. Non-loopback addresses require `--allow-non-loopback-admin`. |
| `--allow-non-loopback-admin` / `allow_non_loopback_admin` | `false` | Explicitly permit binding `--admin-listen` to a non-loopback address (unauthenticated HTTP). |
| `--shutdown-timeout <SECS>` / `shutdown_timeout` | `30` | Bounded graceful drain timeout (`1..=300` s) on `SIGTERM` / `SIGINT`. |

## `certark`: ACME Client for Merkle Tree Certificates

`certark` is a command-line ACME client that requests Merkle Tree Certificates and nothing else. It works like `certbot certonly`: it registers an account, proves control of the names with `http-01`, creates an ML-DSA key, and installs the key and the certificate chain. It does not request classical certificates and does not edit web server configuration.

It works with `arkavo-ra` (profile `mtc`) and is written for Let's Encrypt's `mtcshortlived` profile. As of 2026-12-22 Let's Encrypt offers that profile on staging only, not on production; `certark` obtained two certificates there on 2026-12-18 ([record](https://github.com/arkavo-org/registration-authority/issues/32)).

### Install

With Homebrew, on macOS 27 or later (Apple silicon) or Linux (x86_64 and arm64), from the first release that contains `certark` (the release after 0.1.2):

```sh
brew install arkavo-org/arkavo/certark
certark --version
```

The full name adds the tap and trusts this one formula. For the short name, add the tap and trust it first; Homebrew 7.0 (tried with 7.0.21) refuses a tap that is only added:

```sh
brew tap arkavo-org/arkavo
brew trust arkavo-org/arkavo
brew install certark
```

Homebrew installs the prebuilt binary from this repository's release. The macOS binary needs macOS 27 or later; the Linux binaries are built on Debian 12 and checked to need no glibc newer than 2.36 (the ones built so far need 2.34). Each release archive is named `certark-<version>-<target>.tar.gz`, is listed in the release's `SHA256SUMS`, and carries a build provenance attestation:

```sh
gh attestation verify certark-<version>-aarch64-apple-darwin.tar.gz \
  --repo arkavo-org/registration-authority \
  --signer-workflow arkavo-org/release-workflows/.github/workflows/rust-release.yml \
  --source-ref refs/tags/<version> \
  --source-digest <commit the tag names>
```

`--source-digest` ties the archive to the commit, not only to the tag's name; `git rev-parse '<version>^{commit}'` prints it in a checkout. The Homebrew tap makes the same checks, and also requires the revision of the release workflow that this commit pins, before it changes the formula.

Or build it from a checkout:

```sh
cargo build --locked --release --bin certark
```

### First Issuance

`certark` keeps its files in `/etc/certark` and, with `--standalone`, listens on port 80, so it normally runs as root. `sudo` does not search Homebrew's directory, so name the binary: `sudo "$(brew --prefix)/bin/certark" certonly ...`. Keep the configuration directory and a `--webroot` directory outside the Homebrew prefix; under `sudo` `certark` refuses them inside it (see `--config-dir` and `--webroot` below).

Against `arkavo-ra`, which needs its root and post-quantum-only TLS:

```sh
certark certonly \
  --server https://ra.example.net/acme/directory --ca-root /etc/arkavo/ra-root.pem \
  --standalone -d svc.example.net --agree-tos -m ops@example.net
```

Against Let's Encrypt staging, with a web server already serving the name:

```sh
certark certonly \
  --server https://acme-staging-v02.api.letsencrypt.org/directory \
  --webroot -w /var/www/html -d www.example.com --agree-tos
```

`certark` never prompts. A new account needs `--agree-tos`; without it `certark` prints the terms of service URL and exits with status 1. A failed run exits with status 1 (2 for a command line it cannot parse) and leaves the installed key and chain as they were.

Run the same command again to renew: it reuses the account, creates a new key, and replaces the key and chain. `certark certificates` lists what is installed and when it expires. There is no `renew` command or timer yet.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--config-dir <DIR>` | `$CERTARK_CONFIG_DIR`, or `/etc/certark` | Where accounts, keys and certificates are kept. certark refuses a directory it would reach through one that another user could change: every directory on the way must belong to root or to the user certark runs as, and must not be writable by group or others. A sticky directory such as `/tmp` is accepted for entries that belong to that user or to root. Under `sudo`, a directory below a Homebrew prefix is therefore refused, because the prefix belongs to another user. |
| `--server <URL>` | *(required)* | ACME directory URL. `https` only. |
| `--ca-root <PATH>` | *(operating system roots)* | PEM root of a private issuer. Selects TLS 1.3 with post-quantum key exchange only (`X25519MLKEM768` or `MLKEM1024`) and ML-DSA signatures only, which is what `arkavo-ra` serves. |
| `-d, --domain <NAME>` | *(required)* | DNS name. Repeat for more names. No wildcards or IP addresses. |
| `--standalone` | | Answer `http-01` with `certark`'s own listener on `[::]:80` and `0.0.0.0:80`. Change the address or port with `--http-01-address` and `--http-01-port`; the server still connects to port 80. |
| `--webroot -w <DIR>` | | Answer `http-01` by writing a file under `<DIR>/.well-known/acme-challenge/` and removing it afterwards. `<DIR>` must exist. It is held to the rule of `--config-dir`: `<DIR>`, the two directories below it and every directory on the way must belong to root or to the user that runs `certark` and must not be writable by group or others, with the same exception for a sticky directory. A webroot that the web server's user owns or can write to is refused, unless `certark` runs as that user. `<DIR>` may be a symlink; the link and what it leads through are held to the same rule. The path must be UTF-8. On macOS every directory on the way must also be readable by the user that runs `certark`. Under `sudo`, a webroot below a Homebrew prefix is refused for the same reason as a configuration directory there. |
| `--profile <NAME>` | the one MTC profile advertised | Must be listed in the directory's `meta.profiles`. Required when the server advertises both `mtc` and `mtcshortlived`. |
| `--key-type <TYPE>` | `ml-dsa-65` for `mtc`, `ml-dsa-44` for `mtcshortlived` | `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`. Let's Encrypt accepts only `ml-dsa-44` for `mtcshortlived`. |
| `--account-key-type <TYPE>` | the existing account, or `es256` | `es256`, or `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87` (RFC 9964). `arkavo-ra` with `--require-pq-account-jws` refuses `es256`. |
| `--agree-tos` | | Agree to the server's terms of service when registering. |
| `-m, --email <ADDR>` | | Contact address for a new account. |
| `--cert-name <NAME>` | the first `--domain` | Name of the certificate on disk. A name keeps its server and its set of names; use another name for a different set. |
| `-v` / `-q` | | Debug output, or warnings and errors only. Output goes to stderr. |

Without `--ca-root`, `certark` trusts the operating system's roots. `SSL_CERT_FILE` and `SSL_CERT_DIR` replace them.

### Files

```text
<config-dir>/                              0700
  accounts/<sha256 of server URL>/<type>/  0700
    account_key.pem                        0600
    account.json                           0600
  archive/<cert-name>/<NNNN>/              0700
    privkey.pem                            0600  PKCS#8, RFC 9881 seed form
    fullchain.pem                          0644
    lineage.json                           0644  server, profile, key type, names
  live/<cert-name> -> ../archive/<cert-name>/<NNNN>
```

Point a server at `live/<cert-name>/privkey.pem` and `live/<cert-name>/fullchain.pem`. The account key and the certificate key are always different keys, and each run creates a new certificate key.

A new key and chain are written to a new numbered directory, and `live/<cert-name>` is switched to it with one `rename`. A failure before that step leaves the previous pair live. `certark` keeps the live version and the one before it and deletes older ones.

**Check the pair when you load it.** A process that opens `privkey.pem` and `fullchain.pem` one after the other through `live/<cert-name>/` can open the first file before a switch and the second after it. After loading, check that the private key matches the certificate's public key, and read both files again if it does not or if a file could not be opened. A process that resolves `live/<cert-name>` once and reads both files from the resolved directory always gets a matching pair.

The configuration directory belongs to the user that runs `certark` and is closed to everyone else, including the directories above `fullchain.pem`. Run `certark` as the user that loads the key, or as root with a service manager that hands the files to the service. `certark` refuses a configuration directory that is a symlink, that another user owns, or that group or others can write to. One run at a time uses a configuration directory; a second run exits with an error.

### What `certark` Checks and What It Does Not

- It talks only to the origin of `--server` over `https`, does not follow redirects, and limits the size of every response.
- It installs a chain only if the response holds nothing but certificates and the first one carries the new key, exactly the requested names, a validity period that has not ended, and the signature algorithm `id-alg-mtcProof`. A certificate that starts up to five minutes ahead of this host's clock is installed when its validity starts; one that starts later is refused, and so is one with less than a minute of validity left.
- A run has ten minutes to obtain the certificate. `SIGINT` or `SIGTERM` stops it at any point before the install, and removes the challenge files it created.
- It does **not** verify the Merkle tree proof. It has no trust anchors; the relying party verifies the certificate.
- Private keys, key authorizations and challenge tokens are never written to its output, at any log level.
- Not implemented yet: `renew` with a timer and deploy hook, ACME Renewal Information, the landmark-relative certificate, the `CertificatePropertyList` download, `dns-01`, `tls-alpn-01`, and account key rollover. See [issue 32](https://github.com/arkavo-org/registration-authority/issues/32).

## Building, Testing & Local Co-Development

`Cargo.toml` pins `arkavo-ca-api` to an explicit git revision on `https://github.com/arkavo-org/certificate-authority`, so `arkavo-ra`, `arkavo-mpic-vantage` and `certark` build and test cleanly in a standalone checkout without any sibling repository.

```sh
# Build the binaries
cargo build --workspace --locked --bins

# Run unit and integration tests (port-80 http-01 tests require binding TCP port 80)
cargo test --workspace --locked -- --test-threads=1

# Run strict clippy checks
cargo clippy --workspace --all-targets --locked -- -D warnings

# Run supply-chain policy and advisory checks
cargo deny check && cargo audit
```

### Co-Developing Against a Local `certificate-authority` Checkout

When iterating on `arkavo-ca-api` locally alongside a sibling `../certificate-authority` checkout, override the pinned git dependency using Cargo `[patch]` without modifying tracked manifests (`.cargo/config.toml` is gitignored; do not commit the patched `Cargo.lock`):

```toml
# .cargo/config.toml (gitignored)
[patch."https://github.com/arkavo-org/certificate-authority"]
arkavo-ca-api = { path = "../certificate-authority/crates/ca-api" }
```

Or pass it inline for a single command:

```sh
cargo test --config 'patch."https://github.com/arkavo-org/certificate-authority".arkavo-ca-api.path="../certificate-authority/crates/ca-api"'

# Run cross-repo end-to-end MTC acceptance test when ../certificate-authority is present
cargo test --manifest-path ../certificate-authority/Cargo.toml -p mtc-testbed --offline -- --test-threads=1
```

On Linux, binding TCP port 80 without root requires `CAP_NET_BIND_SERVICE` or `sysctl -w net.ipv4.ip_unprivileged_port_start=80`.
