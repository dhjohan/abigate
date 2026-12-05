use std::time::{Duration, Instant};

pub const DEFAULT_ANALYSIS_DEADLINE_SECONDS: u64 = 60;
pub const MAX_ANALYSIS_DEADLINE_SECONDS: u64 = 3600;

#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    budget: Duration,
    started: Instant,
}

impl Deadline {
    #[must_use]
    pub fn from_seconds(seconds: u64) -> Self {
        Self {
            budget: Duration::from_secs(seconds),
            started: Instant::now(),
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self {
            budget: Duration::MAX,
            started: Instant::now(),
        }
    }

    #[must_use]
    pub fn expired(&self) -> bool {
        let Some(elapsed) = Instant::now().checked_duration_since(self.started) else {
            return false;
        };
        expired_after(elapsed, self.budget)
    }

    #[must_use]
    pub fn seconds(&self) -> u64 {
        self.budget.as_secs()
    }
}

fn expired_after(elapsed: Duration, budget: Duration) -> bool {
    elapsed >= budget
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_budget_expires_at_the_first_checkpoint() {
        assert!(Deadline::from_seconds(0).expired());
    }

    #[test]
    fn disabled_deadline_never_expires() {
        let deadline = Deadline::disabled();
        assert!(!deadline.expired());
        assert_eq!(deadline.seconds(), u64::MAX);
    }

    #[test]
    fn expired_after_treats_the_budget_as_inclusive() {
        assert!(expired_after(Duration::ZERO, Duration::ZERO));
        assert!(expired_after(
            Duration::from_secs(1),
            Duration::from_secs(1)
        ));
        assert!(!expired_after(
            Duration::from_millis(999),
            Duration::from_secs(1)
        ));
        assert!(expired_after(
            Duration::from_secs(2),
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn seconds_reports_the_configured_budget() {
        assert_eq!(Deadline::from_seconds(42).seconds(), 42);
        assert_eq!(
            Deadline::from_seconds(MAX_ANALYSIS_DEADLINE_SECONDS).seconds(),
            MAX_ANALYSIS_DEADLINE_SECONDS
        );
    }

    #[test]
    fn a_live_budget_does_not_expire_before_its_time() {
        let deadline = Deadline::from_seconds(60);
        assert!(!deadline.expired());
        assert_eq!(deadline.seconds(), 60);
    }
}
