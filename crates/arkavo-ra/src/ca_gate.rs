//! Limits the CA calls that ACME clients can trigger.
//!
//! The CA remembers each signed request for about two minutes and refuses new
//! ones, including new issuance, once that memory is full. Order and landmark
//! polls each cost a CA call, so without a limit clients could fill it. The
//! budgets below keep polling well under the CA's per-key limit of 25,000
//! remembered requests, whatever clients send.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(10);
/// Order status calls per [`WINDOW`], all accounts together.
const MAX_ORDER_CALLS: u32 = 1_000;
/// Landmark status calls per [`WINDOW`], all accounts together. Counted apart
/// from orders so landmark polling cannot delay issuance.
const MAX_LANDMARK_CALLS: u32 = 250;
/// Submissions, and separately order status calls, per account and [`WINDOW`].
const MAX_ACCOUNT_CALLS: u32 = 30;
/// Landmark status calls per account and [`WINDOW`].
const MAX_ACCOUNT_LANDMARK_CALLS: u32 = 10;
/// Calls per account once half of a shared limit is used. The second half is
/// kept for accounts that have made few calls, so a few busy accounts cannot
/// lock out the rest.
const ACCOUNT_RESERVED_CALLS: u32 = 2;
/// Minimum delay between client requests that call the CA about one order.
/// Matches the `Retry-After: 1` sent with `processing` orders.
const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// What a CA call is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CaUse {
    /// Submitting an order for issuance. Bounded per order and account only, so
    /// polling by others can never block issuance.
    Issue,
    /// Asking whether an order has been issued.
    OrderStatus,
    /// Asking whether a landmark certificate is available.
    LandmarkStatus,
}

/// Shared limiter for client-triggered CA calls.
#[derive(Clone)]
pub(crate) struct CaGate {
    state: Arc<Mutex<State>>,
    min_interval: Duration,
    landmark_interval: Duration,
}

struct State {
    window_start: Instant,
    order_calls: u32,
    landmark_calls: u32,
    accounts: HashMap<(String, CaUse), u32>,
    orders: HashMap<(String, CaUse), OrderCalls>,
}

struct OrderCalls {
    last_call: Instant,
    interval: Duration,
    busy: bool,
}

impl OrderCalls {
    fn must_wait(&self, now: Instant) -> bool {
        self.busy || now.saturating_duration_since(self.last_call) < self.interval
    }
}

/// Exclusive right to call the CA about one order, released on drop.
pub(crate) struct CaPermit {
    gate: CaGate,
    key: (String, CaUse),
    account_id: String,
}

impl CaGate {
    /// `landmark_interval` is the `Retry-After` sent while a landmark is pending.
    pub(crate) fn new(landmark_interval: Duration) -> Self {
        Self::with_intervals(MIN_INTERVAL, landmark_interval)
    }

    pub(crate) fn with_intervals(min_interval: Duration, landmark_interval: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                window_start: Instant::now(),
                order_calls: 0,
                landmark_calls: 0,
                accounts: HashMap::new(),
                orders: HashMap::new(),
            })),
            min_interval,
            landmark_interval,
        }
    }

    /// Counts and allows one CA call, or returns `None` when one is already
    /// running for this order, the last one was too recent, or a budget is spent.
    pub(crate) fn try_start(
        &self,
        order_id: &str,
        account_id: &str,
        ca_use: CaUse,
    ) -> Option<CaPermit> {
        self.try_start_at(order_id, account_id, ca_use, Instant::now())
    }

    fn try_start_at(
        &self,
        order_id: &str,
        account_id: &str,
        ca_use: CaUse,
        now: Instant,
    ) -> Option<CaPermit> {
        let key = (order_id.to_owned(), ca_use);
        let interval = match ca_use {
            CaUse::Issue | CaUse::OrderStatus => self.min_interval,
            CaUse::LandmarkStatus => self.landmark_interval,
        };
        let mut state = self.state.lock().ok()?;
        state.roll(now);
        if state
            .orders
            .get(&key)
            .is_some_and(|calls| calls.must_wait(now))
            || !state.charge(account_id, ca_use)
        {
            return None;
        }
        state.orders.insert(
            key.clone(),
            OrderCalls {
                last_call: now,
                interval,
                busy: true,
            },
        );
        Some(CaPermit {
            gate: self.clone(),
            key,
            account_id: account_id.to_owned(),
        })
    }
}

impl State {
    /// Starts a new window when the current one is over. Entries are only added
    /// by counted calls and dropped here, which bounds both maps.
    fn roll(&mut self, now: Instant) {
        if now.saturating_duration_since(self.window_start) < WINDOW {
            return;
        }
        self.window_start = now;
        self.order_calls = 0;
        self.landmark_calls = 0;
        self.accounts.clear();
        self.orders.retain(|_, calls| calls.must_wait(now));
    }

    fn charge(&mut self, account_id: &str, ca_use: CaUse) -> bool {
        let account = (account_id.to_owned(), ca_use);
        let account_calls = self.accounts.get(&account).copied().unwrap_or(0);
        let (account_limit, shared) = match ca_use {
            CaUse::Issue => (MAX_ACCOUNT_CALLS, None),
            CaUse::OrderStatus => (
                MAX_ACCOUNT_CALLS,
                Some((&mut self.order_calls, MAX_ORDER_CALLS)),
            ),
            CaUse::LandmarkStatus => (
                MAX_ACCOUNT_LANDMARK_CALLS,
                Some((&mut self.landmark_calls, MAX_LANDMARK_CALLS)),
            ),
        };
        if account_calls >= account_limit {
            return false;
        }
        if let Some((calls, limit)) = shared {
            if *calls >= limit || (*calls >= limit / 2 && account_calls >= ACCOUNT_RESERVED_CALLS) {
                return false;
            }
            *calls += 1;
            if *calls == limit / 2 {
                tracing::warn!(target: "arkavo_ra", ?ca_use, limit, "ca.poll_budget_low");
            }
        }
        self.accounts.insert(account, account_calls + 1);
        true
    }
}

impl CaPermit {
    /// Counts one more call under this permit. Returns `false` when a budget is
    /// spent.
    pub(crate) fn charge(&self) -> bool {
        let now = Instant::now();
        let Ok(mut state) = self.gate.state.lock() else {
            return false;
        };
        state.roll(now);
        if !state.charge(&self.account_id, self.key.1) {
            return false;
        }
        if let Some(calls) = state.orders.get_mut(&self.key) {
            calls.last_call = now;
        }
        true
    }
}

impl Drop for CaPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock()
            && let Some(calls) = state.orders.get_mut(&self.key)
        {
            calls.busy = false;
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const LANDMARK_INTERVAL: Duration = Duration::from_secs(60);

    /// Finishes one call and reports whether it was allowed.
    fn call(gate: &CaGate, order: &str, account: &str, ca_use: CaUse, at: Instant) -> bool {
        gate.try_start_at(order, account, ca_use, at).is_some()
    }

    #[test]
    fn one_call_per_order_at_a_time_and_per_interval() {
        let gate = CaGate::new(LANDMARK_INTERVAL);
        let start = Instant::now();
        let order = CaUse::OrderStatus;
        let permit = gate.try_start_at("o1", "a1", order, start).expect("first");
        assert!(
            !call(&gate, "o1", "a2", order, start + MIN_INTERVAL * 2),
            "a call for the order is still running"
        );
        assert!(call(&gate, "o2", "a1", order, start));
        drop(permit);
        let early = start + MIN_INTERVAL - Duration::from_millis(1);
        assert!(!call(&gate, "o1", "a1", order, early));
        assert!(call(&gate, "o1", "a1", order, start + MIN_INTERVAL));

        // Landmarks wait as long as their `Retry-After`, across windows.
        let landmark = CaUse::LandmarkStatus;
        assert!(call(&gate, "o1", "a1", landmark, start));
        let early = start + LANDMARK_INTERVAL - Duration::from_millis(1);
        assert!(!call(&gate, "o1", "a1", landmark, early));
        assert!(call(&gate, "o1", "a1", landmark, start + LANDMARK_INTERVAL));
    }

    #[test]
    fn one_account_is_limited_per_use() {
        for (ca_use, limit) in [
            (CaUse::Issue, MAX_ACCOUNT_CALLS),
            (CaUse::OrderStatus, MAX_ACCOUNT_CALLS),
            (CaUse::LandmarkStatus, MAX_ACCOUNT_LANDMARK_CALLS),
        ] {
            let gate = CaGate::new(LANDMARK_INTERVAL);
            let start = Instant::now();
            for n in 0..limit {
                assert!(call(&gate, &format!("o{n}"), "a", ca_use, start));
            }
            assert!(!call(&gate, "extra", "a", ca_use, start), "{ca_use:?}");
            assert!(call(&gate, "extra", "a", ca_use, start + WINDOW));
        }
    }

    #[test]
    fn busy_accounts_cannot_lock_out_others_or_issuance() {
        let gate = CaGate::new(LANDMARK_INTERVAL);
        let start = Instant::now();
        for (ca_use, limit) in [
            (CaUse::OrderStatus, MAX_ORDER_CALLS),
            (CaUse::LandmarkStatus, MAX_LANDMARK_CALLS),
        ] {
            // 100 accounts ask as often as they can.
            let mut allowed = 0;
            for n in 0..limit * 4 {
                let account = format!("busy{}", n % 100);
                allowed += u32::from(call(&gate, &format!("b{n}"), &account, ca_use, start));
            }
            assert!(allowed < limit, "{ca_use:?}: {allowed}");
            assert!(call(&gate, "quiet", "quiet", ca_use, start), "{ca_use:?}");
            // The shared limit still holds, whatever the number of accounts.
            for n in 0..limit {
                let account = format!("new{n}");
                allowed += u32::from(call(&gate, &format!("n{n}"), &account, ca_use, start));
            }
            assert_eq!(allowed + 1, limit, "{ca_use:?}");
        }
        assert!(call(&gate, "other", "other", CaUse::Issue, start));
        assert!(call(
            &gate,
            "o",
            "a",
            CaUse::OrderStatus,
            start + WINDOW + LANDMARK_INTERVAL
        ));
        let state = gate.state.lock().expect("state");
        assert_eq!((state.orders.len(), state.accounts.len()), (1, 1));
    }

    /// The CA keeps a request for at most 60 s of validity plus 60 s of grace.
    #[test]
    fn polling_cannot_fill_the_ca_replay_memory() {
        const CA_REQUESTS_PER_KEY: u32 = 25_000;
        let windows = u32::try_from(121_u64.div_ceil(WINDOW.as_secs())).expect("windows") + 1;
        assert!(windows * (MAX_ORDER_CALLS + MAX_LANDMARK_CALLS) < CA_REQUESTS_PER_KEY * 3 / 4);
    }
}
