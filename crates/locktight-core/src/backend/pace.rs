//! Stay inside Google's request budget, and slow down together when Google says so.
//!
//! Google gives each user of an app 325,000 quota units a minute (Drive API usage limits, read
//! on 2026-12-22): 200 for a download request, 100 for a listing, 50 for a change, 5 for other
//! reads. Its terms ask apps to respect the limits and not to disrupt the service. Transfers use
//! little of it (16 MiB pieces at 1 Gbps are about 90,000 units a minute), but many small reads
//! at once could pass it. So every request takes its units from a budget first and waits if
//! there are none left.
//!
//! When Google answers "rate limit" anyway, all requests pause, not only the one that was told:
//! 1, 2, 4 ... up to 64 seconds with some randomness, as Google asks, or for as long as
//! `Retry-After` says. The first request that succeeds after the pause ends the series.

use reqwest::{Method, Request, StatusCode};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// Refill per second, 80% of the limit. With `BURST` it adds up to the limit in any one minute.
const RATE: f64 = 325_000.0 * 0.8 / 60.0;
const BURST: f64 = 325_000.0 * 0.2;
const MAX_PAUSE: Duration = Duration::from_secs(64);
/// `Retry-After` is followed up to this; an upload gives up after 180 s without progress.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(120);

pub(super) struct Pace {
    /// How many times faster than with Google. More than 1 only for a test's own server.
    times: u32,
    state: Mutex<State>,
}

struct State {
    units: f64,
    at: Instant,
    /// Nothing is sent before this.
    resume: Instant,
    /// When the current pause was decided.
    paused_at: Option<Instant>,
    strikes: u32,
}

/// What a request costs. Google does not list the pieces of an upload; they count as a change.
pub(super) fn units(req: &Request) -> f64 {
    let url = req.url();
    if req.method() != Method::GET {
        50.0
    } else if url.query_pairs().any(|(k, v)| k == "alt" && v == "media") {
        200.0
    } else if url.path().ends_with("/files") {
        100.0
    } else {
        5.0
    }
}

impl Pace {
    pub(super) fn new(times: u32) -> Pace {
        let now = Instant::now();
        Pace {
            times,
            state: Mutex::new(State {
                units: BURST,
                at: now,
                resume: now,
                paused_at: None,
                strikes: 0,
            }),
        }
    }

    /// Wait until a request of `cost` units may be sent. Returns when that was.
    pub(super) async fn wait(&self, cost: f64) -> Instant {
        loop {
            let wait = {
                let mut s = self.state.lock().unwrap();
                let now = Instant::now();
                let rate = RATE * self.times as f64;
                s.units = (s.units + (now - s.at).as_secs_f64() * rate).min(BURST);
                s.at = now;
                if now < s.resume {
                    s.resume - now
                } else if s.units >= cost {
                    s.units -= cost;
                    return now;
                } else {
                    // At least a millisecond: a rounding error must not turn into a busy loop.
                    Duration::from_secs_f64((cost - s.units) / rate).max(Duration::from_millis(1))
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// Google answered "rate limit" to a request sent at `sent`.
    pub(super) fn limited(&self, sent: Instant, retry_after: Option<Duration>) {
        let mut s = self.state.lock().unwrap();
        // Requests that were already on their way when the pause began are the same warning.
        if s.paused_at.is_some_and(|p| sent < p) {
            return;
        }
        let now = Instant::now();
        let random = u32::from_be_bytes(crate::crypto::random_array::<4>()) as f64 / 2f64.powi(32);
        let pause = Duration::from_secs(1u64 << s.strikes.min(6)) + Duration::from_secs_f64(random);
        let pause = match retry_after {
            Some(r) => r.min(MAX_RETRY_AFTER).max(pause.min(MAX_PAUSE)),
            None => pause.min(MAX_PAUSE),
        };
        let pause = pause / self.times;
        s.strikes += 1;
        s.paused_at = Some(now);
        s.resume = now + pause;
        tracing::warn!("Google asked for fewer requests: pausing all transfers for {pause:.1?}");
    }

    /// A request sent at `sent` was answered.
    pub(super) fn accepted(&self, sent: Instant) {
        let mut s = self.state.lock().unwrap();
        if s.strikes > 0 && s.paused_at.is_some_and(|p| sent > p) {
            s.strikes = 0;
            s.paused_at = None;
        }
    }
}

/// `Retry-After` in seconds (Google does not send the date form).
pub(super) fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    let v = resp.headers().get(reqwest::header::RETRY_AFTER)?;
    v.to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

pub(super) fn is_rate_limit(status: StatusCode, body: &str) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::FORBIDDEN
            && (body.contains("rateLimitExceeded") || body.contains("userRateLimitExceeded"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn never_more_than_the_budget_in_any_minute() {
        let p = Pace::new(1);
        let start = Instant::now();
        let mut sent = Vec::new();
        while start.elapsed() < Duration::from_secs(200) {
            sent.push(p.wait(200.0).await);
        }
        let mut lo = 0;
        for hi in 0..sent.len() {
            while sent[hi] - sent[lo] >= Duration::from_secs(60) {
                lo += 1;
            }
            assert!((hi - lo + 1) as f64 * 200.0 <= 325_400.0);
        }
        // And it is not much slower than it has to be.
        assert!(sent.len() as f64 * 200.0 > 200.0 * RATE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_warning_pauses_everything_and_longer_each_time() {
        let p = Pace::new(1);
        let sent: Vec<Instant> = [p.wait(5.0).await, p.wait(5.0).await].into();
        tokio::time::advance(Duration::from_millis(10)).await;
        let mut last = Duration::ZERO;
        for (n, sent) in [(0, sent[0]), (1, sent[1])] {
            p.limited(sent, None); // both were under way: one warning
            let t = Instant::now();
            let s = p.wait(5.0).await;
            if n == 0 {
                last = s - t;
                assert!((1.0..2.1).contains(&last.as_secs_f64()), "{last:?}");
            } else {
                assert_eq!(s - t, Duration::ZERO);
            }
        }
        for _ in 0..9 {
            let sent = p.wait(5.0).await;
            tokio::time::advance(Duration::from_millis(10)).await;
            p.limited(sent, None);
            let t = Instant::now();
            p.wait(5.0).await;
            let took = t.elapsed();
            assert!(took > last || took >= MAX_PAUSE, "{took:?} after {last:?}");
            assert!(took <= MAX_PAUSE + Duration::from_millis(2));
            last = took;
        }
        // A success starts the series again, and `Retry-After` is followed.
        let sent = p.wait(5.0).await;
        p.accepted(sent);
        tokio::time::advance(Duration::from_millis(10)).await;
        let sent = p.wait(5.0).await;
        p.limited(sent, Some(Duration::from_secs(30)));
        let t = Instant::now();
        p.wait(5.0).await;
        assert!((29.9..30.1).contains(&t.elapsed().as_secs_f64()));
    }

    #[test]
    fn requests_cost_what_google_says() {
        let c = reqwest::Client::new();
        let u = "https://www.googleapis.com/drive/v3/files";
        let cost = |r: reqwest::RequestBuilder| units(&r.build().unwrap());
        assert_eq!(cost(c.get(u).query(&[("q", "x")])), 100.0);
        assert_eq!(
            cost(c.get(format!("{u}/abc")).query(&[("alt", "media")])),
            200.0
        );
        assert_eq!(
            cost(c.get(format!("{u}/abc")).query(&[("fields", "id")])),
            5.0
        );
        assert_eq!(cost(c.post(u)), 50.0);
        assert_eq!(cost(c.delete(format!("{u}/abc"))), 50.0);
    }
}
