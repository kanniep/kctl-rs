//! Shared retry/backoff engine with `Retry-After` parsing, per-minute quota
//! backoff, and single-replay `AuthExpired` credential refresh.

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::CloudError;

/// Backoff schedule for retryable cloud API errors.
#[derive(Debug, Clone)]
pub struct RetrySchedule {
    pub max_retries: usize,
    /// Standard delays for transient 429/5xx/transport errors.
    pub base_delays: Vec<Duration>,
    /// Longer delays for per-minute quota exhaustion (`CloudError::is_minute_quota`).
    pub minute_quota_delays: Vec<Duration>,
    /// Fractional jitter in `[0.0, 0.5]` (0.0 disables jitter).
    pub jitter_ratio: f64,
}

impl Default for RetrySchedule {
    fn default() -> Self {
        Self {
            max_retries: 4,
            base_delays: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
            ],
            minute_quota_delays: vec![
                Duration::from_secs(15),
                Duration::from_secs(25),
                Duration::from_secs(35),
                Duration::from_secs(45),
            ],
            jitter_ratio: 0.2,
        }
    }
}

impl RetrySchedule {
    /// Zero-jitter tiny-delay schedule for deterministic unit and wiremock tests.
    pub fn fast_for_tests(max_retries: usize) -> Self {
        Self {
            max_retries,
            base_delays: vec![Duration::from_millis(1); max_retries.max(1)],
            minute_quota_delays: vec![Duration::from_millis(2); max_retries.max(1)],
            jitter_ratio: 0.0,
        }
    }

    /// Compute the backoff duration for `attempt` (0-indexed).
    ///
    /// Honors `retry_after` when present and larger than the scheduled base delay.
    pub fn delay_for(
        &self,
        attempt: usize,
        minute_quota: bool,
        retry_after: Option<Duration>,
    ) -> Duration {
        let table = if minute_quota {
            &self.minute_quota_delays
        } else {
            &self.base_delays
        };
        let base = table
            .get(attempt)
            .or_else(|| table.last())
            .copied()
            .unwrap_or(Duration::from_secs(1));

        let chosen = match retry_after {
            Some(ra) if ra > base => ra,
            _ => base,
        };

        if self.jitter_ratio <= 0.0 {
            return chosen;
        }
        let ratio = self.jitter_ratio.clamp(0.0, 0.5);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let frac = f64::from(nanos % 1000) / 1000.0;
        let factor = 1.0 + (frac * 2.0 - 1.0) * ratio;
        Duration::from_secs_f64((chosen.as_secs_f64() * factor).max(0.0))
    }
}

/// Parse an HTTP `Retry-After` header value (integer seconds or RFC 2822 / IMF-fixdate).
pub fn parse_retry_after(header: Option<&str>) -> Option<Duration> {
    let raw = header?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let dt = jiff::fmt::rfc2822::parse(raw).ok()?;
    let target_secs = dt.timestamp().as_second();
    let now_secs = jiff::Timestamp::now().as_second();
    let delta = target_secs.saturating_sub(now_secs).max(0) as u64;
    Some(Duration::from_secs(delta))
}

/// Error returned by a single retryable attempt, carrying an optional server
/// `Retry-After` hint.
#[derive(Debug)]
pub struct AttemptError {
    pub error: CloudError,
    pub retry_after: Option<Duration>,
}

impl AttemptError {
    pub fn new(error: CloudError, retry_after: Option<Duration>) -> Self {
        Self { error, retry_after }
    }
}

impl From<CloudError> for AttemptError {
    fn from(error: CloudError) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

/// Execute `op` with exponential backoff on retryable [CloudError]s and a
/// single forced credential refresh + replay on [CloudError::is_auth_expired].
pub async fn retry_async<T, F, Fut, R, RFut>(
    schedule: &RetrySchedule,
    mut op: F,
    mut on_auth_expired: R,
) -> Result<T, CloudError>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<T, AttemptError>>,
    R: FnMut() -> RFut,
    RFut: Future<Output = Result<(), CloudError>>,
{
    let mut auth_refreshed = false;
    let mut attempt: usize = 0;

    loop {
        match op(attempt).await {
            Ok(val) => return Ok(val),
            Err(AttemptError { error, retry_after }) => {
                if error.is_auth_expired() && !auth_refreshed {
                    auth_refreshed = true;
                    on_auth_expired().await?;
                    continue;
                }
                if error.is_retryable() && attempt < schedule.max_retries {
                    let delay = schedule.delay_for(attempt, error.is_minute_quota(), retry_after);
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::error::ErrorKind;
    use crate::provider::CloudProvider;

    fn err(kind: ErrorKind, status: u16, minute_quota: bool) -> CloudError {
        CloudError {
            provider: CloudProvider::Aws,
            kind,
            status,
            reason: None,
            message: "boom".into(),
            details: vec![],
            minute_quota,
        }
    }

    #[test]
    fn parse_retry_after_seconds_and_http_date() {
        assert_eq!(parse_retry_after(None), None);
        assert_eq!(parse_retry_after(Some("")), None);
        assert_eq!(parse_retry_after(Some("12")), Some(Duration::from_secs(12)));
        assert_eq!(parse_retry_after(Some("0")), Some(Duration::from_secs(0)));
        assert_eq!(
            parse_retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")),
            Some(Duration::from_secs(0))
        );
        assert_eq!(parse_retry_after(Some("not-a-date")), None);
    }

    #[test]
    fn delay_for_respects_minute_quota_and_retry_after() {
        let sched = RetrySchedule {
            jitter_ratio: 0.0,
            ..RetrySchedule::default()
        };
        assert_eq!(sched.delay_for(0, false, None), Duration::from_secs(1));
        assert_eq!(sched.delay_for(2, false, None), Duration::from_secs(4));
        assert_eq!(sched.delay_for(0, true, None), Duration::from_secs(15));
        assert_eq!(
            sched.delay_for(0, false, Some(Duration::from_secs(30))),
            Duration::from_secs(30)
        );
        assert_eq!(
            sched.delay_for(2, false, Some(Duration::from_secs(1))),
            Duration::from_secs(4)
        );
    }

    #[tokio::test]
    async fn retries_transient_server_error_and_succeeds() {
        let sched = RetrySchedule::fast_for_tests(3);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);

        let res = retry_async(
            &sched,
            move |_| {
                let c = calls_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if c < 2 {
                        Err(AttemptError::from(err(ErrorKind::Server, 503, false)))
                    } else {
                        Ok(42usize)
                    }
                }
            },
            || async { Ok(()) },
        )
        .await
        .unwrap();

        assert_eq!(res, 42);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn replays_once_on_auth_expired() {
        let sched = RetrySchedule::fast_for_tests(2);
        let calls = Arc::new(AtomicUsize::new(0));
        let refreshes = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let ref_c = Arc::clone(&refreshes);

        let res = retry_async(
            &sched,
            move |_| {
                let c = calls_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if c == 0 {
                        Err(AttemptError::from(err(ErrorKind::AuthExpired, 401, false)))
                    } else {
                        Ok("refreshed")
                    }
                }
            },
            move || {
                ref_c.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();

        assert_eq!(res, "refreshed");
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn does_not_retry_permission_denied() {
        let sched = RetrySchedule::fast_for_tests(3);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);

        let e = retry_async(
            &sched,
            move |_| {
                calls_c.fetch_add(1, Ordering::SeqCst);
                async {
                    Err::<(), _>(AttemptError::from(err(
                        ErrorKind::PermissionDenied,
                        403,
                        false,
                    )))
                }
            },
            || async { Ok(()) },
        )
        .await
        .unwrap_err();

        assert!(e.is_permission_denied());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
