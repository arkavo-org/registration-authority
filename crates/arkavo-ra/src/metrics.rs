//! Lock-free Prometheus text-format metrics for `arkavo-ra` and `arkavo-mpic-vantage`.
//!
//! Labels are strictly bounded low-cardinality enums (method, operation, outcome,
//! HTTP status class). Domains, account IDs, tokens, and digests are never
//! recorded in metrics.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const CA_STATE_UNKNOWN: u64 = 0;
const CA_STATE_UNREACHABLE: u64 = 1;
const CA_STATE_REACHABLE: u64 = 2;

const BUCKET_BOUNDS_SECS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0,
];
const BUCKET_BOUNDS_NANOS: [u64; 12] = [
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
    20_000_000_000,
];

/// Fixed-bucket atomic latency histogram rendered in Prometheus text format.
#[derive(Default)]
struct LatencyHistogram {
    buckets: [AtomicU64; 12],
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl LatencyHistogram {
    fn observe(&self, duration: Duration) {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        // Increment count before individual buckets so a concurrent scrape never
        // observes a finite bucket exceeding `+Inf`.
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        for (idx, &bound) in BUCKET_BOUNDS_NANOS.iter().enumerate() {
            if nanos <= bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn render(&self, out: &mut String, metric_name: &str, label_key: &str, label_val: &str) {
        let count = self.count.load(Ordering::Relaxed);
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        for (idx, &bound) in BUCKET_BOUNDS_SECS.iter().enumerate() {
            let val = self.buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{metric_name}_bucket{{{label_key}=\"{label_val}\",le=\"{bound}\"}} {val}"
            );
        }
        let _ = writeln!(
            out,
            "{metric_name}_bucket{{{label_key}=\"{label_val}\",le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "{metric_name}_sum{{{label_key}=\"{label_val}\"}} {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "{metric_name}_count{{{label_key}=\"{label_val}\"}} {count}"
        );
    }
}

/// RAII guard tracking active connections on an atomic gauge.
pub(crate) struct ActiveConnectionGuard {
    gauge: Arc<AtomicU64>,
}

impl ActiveConnectionGuard {
    pub(crate) fn acquire(gauge: Arc<AtomicU64>) -> Self {
        gauge.fetch_add(1, Ordering::Relaxed);
        Self { gauge }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.gauge.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Outcome category for an ACME order creation attempt.
#[derive(Clone, Copy, Debug)]
pub enum OrderOutcome {
    Created,
    RateLimited,
    Rejected,
}

/// Outcome category for a CA restricted API call.
#[derive(Clone, Copy, Debug)]
pub enum CaCallOutcome {
    Ok,
    ClientError,
    ServerError,
    TransportError,
}

impl CaCallOutcome {
    /// Maps an HTTP status (`0` for transport errors) to a bounded outcome label.
    #[must_use]
    pub fn from_http_status(status: u16) -> Self {
        match status {
            0 => Self::TransportError,
            200..=399 => Self::Ok,
            400..=499 => Self::ClientError,
            _ => Self::ServerError,
        }
    }
}

/// CA restricted API operation label.
#[derive(Clone, Copy, Debug)]
pub enum CaOp {
    Issue,
    IssueStatus,
}

/// Operational metrics for `arkavo-ra`.
pub struct RaMetrics {
    orders_created: AtomicU64,
    orders_rate_limited: AtomicU64,
    orders_rejected: AtomicU64,

    chall_http01_valid: AtomicU64,
    chall_http01_invalid: AtomicU64,
    chall_dns01_valid: AtomicU64,
    chall_dns01_invalid: AtomicU64,
    chall_tls_alpn01_valid: AtomicU64,
    chall_tls_alpn01_invalid: AtomicU64,

    chall_http01_dur: LatencyHistogram,
    chall_dns01_dur: LatencyHistogram,
    chall_tls_alpn01_dur: LatencyHistogram,

    mpic_pass: AtomicU64,
    mpic_fail: AtomicU64,

    ca_issue_ok: AtomicU64,
    ca_issue_client_err: AtomicU64,
    ca_issue_server_err: AtomicU64,
    ca_issue_transport_err: AtomicU64,
    ca_status_ok: AtomicU64,
    ca_status_client_err: AtomicU64,
    ca_status_server_err: AtomicU64,
    ca_status_transport_err: AtomicU64,

    ca_issue_dur: LatencyHistogram,
    ca_status_dur: LatencyHistogram,

    acme_req_2xx: AtomicU64,
    acme_req_3xx: AtomicU64,
    acme_req_4xx: AtomicU64,
    acme_req_5xx: AtomicU64,

    active_connections: Arc<AtomicU64>,
    /// Epoch for monotonic CA-reachability observation timestamps.
    started_at: Instant,
    /// Packed `(observed_millis << 2) | state` where state is 0=unknown, 1=down, 2=up.
    /// Monotonic CAS ensures an older slow call never overwrites a newer observation.
    ca_reachable_packed: AtomicU64,
}

impl Default for RaMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RaMetrics {
    /// Creates a zeroed metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            orders_created: AtomicU64::new(0),
            orders_rate_limited: AtomicU64::new(0),
            orders_rejected: AtomicU64::new(0),
            chall_http01_valid: AtomicU64::new(0),
            chall_http01_invalid: AtomicU64::new(0),
            chall_dns01_valid: AtomicU64::new(0),
            chall_dns01_invalid: AtomicU64::new(0),
            chall_tls_alpn01_valid: AtomicU64::new(0),
            chall_tls_alpn01_invalid: AtomicU64::new(0),
            chall_http01_dur: LatencyHistogram::default(),
            chall_dns01_dur: LatencyHistogram::default(),
            chall_tls_alpn01_dur: LatencyHistogram::default(),
            mpic_pass: AtomicU64::new(0),
            mpic_fail: AtomicU64::new(0),
            ca_issue_ok: AtomicU64::new(0),
            ca_issue_client_err: AtomicU64::new(0),
            ca_issue_server_err: AtomicU64::new(0),
            ca_issue_transport_err: AtomicU64::new(0),
            ca_status_ok: AtomicU64::new(0),
            ca_status_client_err: AtomicU64::new(0),
            ca_status_server_err: AtomicU64::new(0),
            ca_status_transport_err: AtomicU64::new(0),
            ca_issue_dur: LatencyHistogram::default(),
            ca_status_dur: LatencyHistogram::default(),
            acme_req_2xx: AtomicU64::new(0),
            acme_req_3xx: AtomicU64::new(0),
            acme_req_4xx: AtomicU64::new(0),
            acme_req_5xx: AtomicU64::new(0),
            active_connections: Arc::new(AtomicU64::new(0)),
            started_at: Instant::now(),
            ca_reachable_packed: AtomicU64::new(CA_STATE_UNKNOWN),
        }
    }

    /// Updates the `ra_ca_reachable` gauge using the current monotonic timestamp.
    pub fn set_ca_reachable(&self, reachable: bool) {
        self.set_ca_reachable_at(Instant::now(), reachable);
    }

    /// Updates the `ra_ca_reachable` gauge only if `observed_at` is at least as
    /// recent as the previously recorded observation, preventing a slow older
    /// CA call from overwriting a newer probe result.
    pub fn set_ca_reachable_at(&self, observed_at: Instant, reachable: bool) {
        let elapsed_ms = u64::try_from(
            observed_at
                .saturating_duration_since(self.started_at)
                .as_millis(),
        )
        .unwrap_or(u64::MAX >> 2)
        .min(u64::MAX >> 2);
        let state = if reachable {
            CA_STATE_REACHABLE
        } else {
            CA_STATE_UNREACHABLE
        };
        let next = (elapsed_ms << 2) | state;
        let mut cur = self.ca_reachable_packed.load(Ordering::Acquire);
        loop {
            let cur_state = cur & 0b11;
            let cur_ms = cur >> 2;
            if cur_state != CA_STATE_UNKNOWN && elapsed_ms < cur_ms {
                return;
            }
            match self.ca_reachable_packed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn active_connections_gauge(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.active_connections)
    }

    /// Records an ACME order creation outcome.
    pub fn record_order(&self, outcome: OrderOutcome) {
        let counter = match outcome {
            OrderOutcome::Created => &self.orders_created,
            OrderOutcome::RateLimited => &self.orders_rate_limited,
            OrderOutcome::Rejected => &self.orders_rejected,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an ACME challenge validation outcome and duration.
    pub fn record_challenge(&self, method: &str, valid: bool, duration: Duration) {
        match (method, valid) {
            ("http-01", true) => {
                self.chall_http01_valid.fetch_add(1, Ordering::Relaxed);
                self.chall_http01_dur.observe(duration);
            }
            ("http-01", false) => {
                self.chall_http01_invalid.fetch_add(1, Ordering::Relaxed);
                self.chall_http01_dur.observe(duration);
            }
            ("dns-01", true) => {
                self.chall_dns01_valid.fetch_add(1, Ordering::Relaxed);
                self.chall_dns01_dur.observe(duration);
            }
            ("dns-01", false) => {
                self.chall_dns01_invalid.fetch_add(1, Ordering::Relaxed);
                self.chall_dns01_dur.observe(duration);
            }
            ("tls-alpn-01", true) => {
                self.chall_tls_alpn01_valid.fetch_add(1, Ordering::Relaxed);
                self.chall_tls_alpn01_dur.observe(duration);
            }
            ("tls-alpn-01", false) => {
                self.chall_tls_alpn01_invalid
                    .fetch_add(1, Ordering::Relaxed);
                self.chall_tls_alpn01_dur.observe(duration);
            }
            _ => {}
        }
    }

    /// Records an MPIC corroboration outcome.
    pub fn record_mpic(&self, corroborated: bool) {
        if corroborated {
            self.mpic_pass.fetch_add(1, Ordering::Relaxed);
        } else {
            self.mpic_fail.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a CA restricted API call outcome and duration.
    pub fn record_ca_call(&self, op: CaOp, outcome: CaCallOutcome, duration: Duration) {
        let (counter, hist) = match (op, outcome) {
            (CaOp::Issue, CaCallOutcome::Ok) => (&self.ca_issue_ok, &self.ca_issue_dur),
            (CaOp::Issue, CaCallOutcome::ClientError) => {
                (&self.ca_issue_client_err, &self.ca_issue_dur)
            }
            (CaOp::Issue, CaCallOutcome::ServerError) => {
                (&self.ca_issue_server_err, &self.ca_issue_dur)
            }
            (CaOp::Issue, CaCallOutcome::TransportError) => {
                (&self.ca_issue_transport_err, &self.ca_issue_dur)
            }
            (CaOp::IssueStatus, CaCallOutcome::Ok) => (&self.ca_status_ok, &self.ca_status_dur),
            (CaOp::IssueStatus, CaCallOutcome::ClientError) => {
                (&self.ca_status_client_err, &self.ca_status_dur)
            }
            (CaOp::IssueStatus, CaCallOutcome::ServerError) => {
                (&self.ca_status_server_err, &self.ca_status_dur)
            }
            (CaOp::IssueStatus, CaCallOutcome::TransportError) => {
                (&self.ca_status_transport_err, &self.ca_status_dur)
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
        hist.observe(duration);
    }

    /// Records an HTTP status class for an ACME request.
    pub fn record_acme_response(&self, status: u16) {
        match status {
            200..=299 => {
                self.acme_req_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.acme_req_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.acme_req_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.acme_req_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Renders metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_acme_orders_total Total ACME order creation attempts by outcome."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_acme_orders_total counter");
        let _ = writeln!(
            out,
            "arkavo_ra_acme_orders_total{{outcome=\"created\"}} {}",
            self.orders_created.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_orders_total{{outcome=\"rate_limited\"}} {}",
            self.orders_rate_limited.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_orders_total{{outcome=\"rejected\"}} {}",
            self.orders_rejected.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_acme_challenges_total Total ACME DCV challenges by method and outcome."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_acme_challenges_total counter");
        let _ = writeln!(
            out,
            "arkavo_ra_acme_challenges_total{{method=\"http-01\",outcome=\"valid\"}} {}",
            self.chall_http01_valid.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_challenges_total{{method=\"http-01\",outcome=\"invalid\"}} {}",
            self.chall_http01_invalid.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_challenges_total{{method=\"dns-01\",outcome=\"valid\"}} {}",
            self.chall_dns01_valid.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_challenges_total{{method=\"dns-01\",outcome=\"invalid\"}} {}",
            self.chall_dns01_invalid.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_challenges_total{{method=\"tls-alpn-01\",outcome=\"valid\"}} {}",
            self.chall_tls_alpn01_valid.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_challenges_total{{method=\"tls-alpn-01\",outcome=\"invalid\"}} {}",
            self.chall_tls_alpn01_invalid.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_acme_challenge_duration_seconds ACME challenge validation latency in seconds."
        );
        let _ = writeln!(
            out,
            "# TYPE arkavo_ra_acme_challenge_duration_seconds histogram"
        );
        self.chall_http01_dur.render(
            &mut out,
            "arkavo_ra_acme_challenge_duration_seconds",
            "method",
            "http-01",
        );
        self.chall_dns01_dur.render(
            &mut out,
            "arkavo_ra_acme_challenge_duration_seconds",
            "method",
            "dns-01",
        );
        self.chall_tls_alpn01_dur.render(
            &mut out,
            "arkavo_ra_acme_challenge_duration_seconds",
            "method",
            "tls-alpn-01",
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_mpic_corroborations_total Total MPIC remote corroboration results."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_mpic_corroborations_total counter");
        let _ = writeln!(
            out,
            "arkavo_ra_mpic_corroborations_total{{outcome=\"pass\"}} {}",
            self.mpic_pass.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_mpic_corroborations_total{{outcome=\"fail\"}} {}",
            self.mpic_fail.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_ca_calls_total Total CA restricted API calls by operation and outcome."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_ca_calls_total counter");
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue\",outcome=\"ok\"}} {}",
            self.ca_issue_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue\",outcome=\"client_error\"}} {}",
            self.ca_issue_client_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue\",outcome=\"server_error\"}} {}",
            self.ca_issue_server_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue\",outcome=\"transport_error\"}} {}",
            self.ca_issue_transport_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue_status\",outcome=\"ok\"}} {}",
            self.ca_status_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue_status\",outcome=\"client_error\"}} {}",
            self.ca_status_client_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue_status\",outcome=\"server_error\"}} {}",
            self.ca_status_server_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_ca_calls_total{{op=\"issue_status\",outcome=\"transport_error\"}} {}",
            self.ca_status_transport_err.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_ca_call_duration_seconds CA restricted API call latency in seconds."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_ca_call_duration_seconds histogram");
        self.ca_issue_dur.render(
            &mut out,
            "arkavo_ra_ca_call_duration_seconds",
            "op",
            "issue",
        );
        self.ca_status_dur.render(
            &mut out,
            "arkavo_ra_ca_call_duration_seconds",
            "op",
            "issue_status",
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_acme_requests_total Total ACME HTTP responses by status class."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_acme_requests_total counter");
        let _ = writeln!(
            out,
            "arkavo_ra_acme_requests_total{{status_class=\"2xx\"}} {}",
            self.acme_req_2xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_requests_total{{status_class=\"3xx\"}} {}",
            self.acme_req_3xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_requests_total{{status_class=\"4xx\"}} {}",
            self.acme_req_4xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_ra_acme_requests_total{{status_class=\"5xx\"}} {}",
            self.acme_req_5xx.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_ra_active_connections Current active ACME TLS connections."
        );
        let _ = writeln!(out, "# TYPE arkavo_ra_active_connections gauge");
        let _ = writeln!(
            out,
            "arkavo_ra_active_connections {}",
            self.active_connections.load(Ordering::Relaxed)
        );

        let packed = self.ca_reachable_packed.load(Ordering::Acquire);
        let ca_state = packed & 0b11;
        if ca_state != CA_STATE_UNKNOWN {
            let reachable = u64::from(ca_state == CA_STATE_REACHABLE);
            let _ = writeln!(
                out,
                "# HELP ra_ca_reachable Whether arkavo-ca was reachable on the latest health probe or CA call (1 = reachable, 0 = unreachable)."
            );
            let _ = writeln!(out, "# TYPE ra_ca_reachable gauge");
            let _ = writeln!(out, "ra_ca_reachable {reachable}");
        }

        out
    }
}

/// Outcome category for an MPIC vantage corroboration request.
#[derive(Clone, Copy, Debug)]
pub enum VantageOutcome {
    Corroborated,
    Rejected,
    BadRequest,
}

/// Operational metrics for `arkavo-mpic-vantage`.
pub struct VantageMetrics {
    http01_ok: AtomicU64,
    http01_rej: AtomicU64,
    dns01_ok: AtomicU64,
    dns01_rej: AtomicU64,
    tls_alpn01_ok: AtomicU64,
    tls_alpn01_rej: AtomicU64,
    bad_requests: AtomicU64,

    http01_dur: LatencyHistogram,
    dns01_dur: LatencyHistogram,
    tls_alpn01_dur: LatencyHistogram,

    active_connections: Arc<AtomicU64>,
}

impl Default for VantageMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl VantageMetrics {
    /// Creates a zeroed vantage metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            http01_ok: AtomicU64::new(0),
            http01_rej: AtomicU64::new(0),
            dns01_ok: AtomicU64::new(0),
            dns01_rej: AtomicU64::new(0),
            tls_alpn01_ok: AtomicU64::new(0),
            tls_alpn01_rej: AtomicU64::new(0),
            bad_requests: AtomicU64::new(0),
            http01_dur: LatencyHistogram::default(),
            dns01_dur: LatencyHistogram::default(),
            tls_alpn01_dur: LatencyHistogram::default(),
            active_connections: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn active_connections_gauge(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.active_connections)
    }

    /// Records a vantage corroboration attempt.
    pub fn record(&self, method: &str, outcome: VantageOutcome, duration: Duration) {
        match outcome {
            VantageOutcome::BadRequest => {
                self.bad_requests.fetch_add(1, Ordering::Relaxed);
            }
            VantageOutcome::Corroborated => match method {
                "http-01" => {
                    self.http01_ok.fetch_add(1, Ordering::Relaxed);
                    self.http01_dur.observe(duration);
                }
                "dns-01" => {
                    self.dns01_ok.fetch_add(1, Ordering::Relaxed);
                    self.dns01_dur.observe(duration);
                }
                "tls-alpn-01" => {
                    self.tls_alpn01_ok.fetch_add(1, Ordering::Relaxed);
                    self.tls_alpn01_dur.observe(duration);
                }
                _ => {
                    self.bad_requests.fetch_add(1, Ordering::Relaxed);
                }
            },
            VantageOutcome::Rejected => match method {
                "http-01" => {
                    self.http01_rej.fetch_add(1, Ordering::Relaxed);
                    self.http01_dur.observe(duration);
                }
                "dns-01" => {
                    self.dns01_rej.fetch_add(1, Ordering::Relaxed);
                    self.dns01_dur.observe(duration);
                }
                "tls-alpn-01" => {
                    self.tls_alpn01_rej.fetch_add(1, Ordering::Relaxed);
                    self.tls_alpn01_dur.observe(duration);
                }
                _ => {
                    self.bad_requests.fetch_add(1, Ordering::Relaxed);
                }
            },
        }
    }

    /// Renders vantage metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP arkavo_mpic_corroborations_total Total MPIC vantage corroboration checks by method and outcome."
        );
        let _ = writeln!(out, "# TYPE arkavo_mpic_corroborations_total counter");
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"http-01\",outcome=\"corroborated\"}} {}",
            self.http01_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"http-01\",outcome=\"rejected\"}} {}",
            self.http01_rej.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"dns-01\",outcome=\"corroborated\"}} {}",
            self.dns01_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"dns-01\",outcome=\"rejected\"}} {}",
            self.dns01_rej.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"tls-alpn-01\",outcome=\"corroborated\"}} {}",
            self.tls_alpn01_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"tls-alpn-01\",outcome=\"rejected\"}} {}",
            self.tls_alpn01_rej.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkavo_mpic_corroborations_total{{method=\"unknown\",outcome=\"bad_request\"}} {}",
            self.bad_requests.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_mpic_corroboration_duration_seconds MPIC vantage corroboration latency in seconds."
        );
        let _ = writeln!(
            out,
            "# TYPE arkavo_mpic_corroboration_duration_seconds histogram"
        );
        self.http01_dur.render(
            &mut out,
            "arkavo_mpic_corroboration_duration_seconds",
            "method",
            "http-01",
        );
        self.dns01_dur.render(
            &mut out,
            "arkavo_mpic_corroboration_duration_seconds",
            "method",
            "dns-01",
        );
        self.tls_alpn01_dur.render(
            &mut out,
            "arkavo_mpic_corroboration_duration_seconds",
            "method",
            "tls-alpn-01",
        );

        let _ = writeln!(
            out,
            "# HELP arkavo_mpic_active_connections Current active PQ mTLS vantage connections."
        );
        let _ = writeln!(out, "# TYPE arkavo_mpic_active_connections gauge");
        let _ = writeln!(
            out,
            "arkavo_mpic_active_connections {}",
            self.active_connections.load(Ordering::Relaxed)
        );

        out
    }
}
