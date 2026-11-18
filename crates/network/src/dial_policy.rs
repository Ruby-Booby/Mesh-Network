use crate::{Error, Result};
use rand::{rngs::OsRng, Rng};
use std::time::Duration;
use tripath_transport::ConnectionPolicy;

/// Approved-destination retries before TLS succeeds, not MLS session recovery.
/// The host must authorize this local retry budget. Defaults preserve one pass.
#[derive(Clone, Copy, Debug)]
pub struct DialPolicy {
    pub max_rounds: u8,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub total_timeout: Duration,
    pub connection: ConnectionPolicy,
}
impl Default for DialPolicy {
    fn default() -> Self {
        Self {
            max_rounds: 1,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            total_timeout: Duration::from_secs(45),
            connection: ConnectionPolicy::default(),
        }
    }
}
impl DialPolicy {
    pub fn validate(&self) -> Result<()> {
        self.connection.validate()?;
        if !(1..=32).contains(&self.max_rounds)
            || self.initial_backoff < Duration::from_millis(100)
            || self.initial_backoff > self.max_backoff
            || self.max_backoff > Duration::from_secs(60)
            || self.total_timeout < Duration::from_millis(100)
            || self.total_timeout > Duration::from_secs(900)
        {
            return Err(Error::DialPolicy);
        }
        Ok(())
    }

    fn backoff_cap_ms(&self, completed_rounds: u8) -> u64 {
        let multiplier = 1u64 << completed_rounds.saturating_sub(1).min(31);
        (self.initial_backoff.as_millis() as u64)
            .saturating_mul(multiplier)
            .min(self.max_backoff.as_millis() as u64)
    }

    pub(crate) fn backoff(&self, completed_rounds: u8) -> Duration {
        // Existing OS-backed RNG; equal jitter avoids synchronized retry waves
        // and guarantees a nonzero pause. This is not an anonymity mechanism.
        let cap = self.backoff_cap_ms(completed_rounds);
        Duration::from_millis(OsRng.gen_range(cap.div_ceil(2)..=cap))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_retry_limits_and_backoff_are_bounded() {
        let policy = DialPolicy::default();
        policy.validate().unwrap();
        assert_eq!(policy.max_rounds, 1);
        for rounds in [0, 33, 255] {
            assert!(DialPolicy {
                max_rounds: rounds,
                ..policy
            }
            .validate()
            .is_err());
        }
        for changed in [
            DialPolicy {
                initial_backoff: Duration::ZERO,
                ..policy
            },
            DialPolicy {
                initial_backoff: Duration::from_secs(31),
                ..policy
            },
            DialPolicy {
                max_backoff: Duration::from_secs(61),
                ..policy
            },
            DialPolicy {
                total_timeout: Duration::ZERO,
                ..policy
            },
            DialPolicy {
                total_timeout: Duration::MAX,
                ..policy
            },
        ] {
            assert!(changed.validate().is_err());
        }
        assert_eq!(policy.backoff_cap_ms(1), 500);
        assert_eq!(policy.backoff_cap_ms(2), 1000);
        assert_eq!(policy.backoff_cap_ms(32), 30000);
        for round in 1..=32 {
            let cap = policy.backoff_cap_ms(round);
            for _ in 0..8 {
                let delay = policy.backoff(round).as_millis() as u64;
                assert!((cap.div_ceil(2)..=cap).contains(&delay));
            }
        }
    }
}
