//! Jitter policies for the independent retry loops. Scheduling and reset rules
//! stay with each loop; only the random delay calculation is shared.

use std::time::Duration;

pub(crate) struct Backoff {
    pub initial: Duration,
    pub cap: Duration,
    jitter_fraction: f64,
}

pub(crate) const PEER_DIAL: Backoff = Backoff {
    initial: Duration::from_secs(1),
    cap: Duration::from_secs(60),
    jitter_fraction: 0.2,
};
pub(crate) const CONTROL_RECONNECT: Backoff = Backoff {
    initial: Duration::from_secs(1),
    cap: Duration::from_secs(60),
    jitter_fraction: 0.2,
};
pub(crate) const EXPOSURE_RECOVERY: Backoff = Backoff {
    initial: Duration::from_secs(1),
    cap: Duration::from_secs(60),
    jitter_fraction: 0.2,
};

impl Backoff {
    pub fn delay(&self, base: Duration) -> Duration {
        self.delay_with_sample(base, rand::random())
    }

    fn delay_with_sample(&self, base: Duration, sample: f64) -> Duration {
        base.mul_f64(1.0 + (sample - 0.5) * (2.0 * self.jitter_fraction))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_caller_keeps_its_backoff_bounds() {
        // Each caller's bounds are written out literally rather than derived from
        // the policy under test, so a change to the shared policy fails here. The cap applies before jitter, hence 72 s.
        for (caller, policy, initial, cap, low_initial, high_initial, low_cap, high_cap) in [
            (
                "rendezvous control reconnect",
                &CONTROL_RECONNECT,
                1000,
                60000,
                800,
                1200,
                48000,
                72000,
            ),
            (
                "exposure recovery",
                &EXPOSURE_RECOVERY,
                1000,
                60000,
                800,
                1200,
                48000,
                72000,
            ),
            (
                "dormant peer dial",
                &PEER_DIAL,
                1000,
                60000,
                800,
                1200,
                48000,
                72000,
            ),
            (
                "ordinary peer dial",
                &PEER_DIAL,
                1000,
                60000,
                800,
                1200,
                48000,
                72000,
            ),
        ] {
            assert_eq!(
                policy.initial,
                Duration::from_millis(initial),
                "{caller}: initial"
            );
            assert_eq!(policy.cap, Duration::from_millis(cap), "{caller}: cap");
            assert_eq!(policy.jitter_fraction, 0.2, "{caller}: jitter fraction");
            for (base, low, high) in [
                (policy.initial, low_initial, high_initial),
                (policy.cap, low_cap, high_cap),
            ] {
                assert_eq!(
                    policy.delay_with_sample(base, 0.0),
                    Duration::from_millis(low),
                    "{caller}: lower bound"
                );
                assert_eq!(
                    policy.delay_with_sample(base, 1.0),
                    Duration::from_millis(high),
                    "{caller}: upper bound"
                );
                assert_eq!(
                    policy.delay_with_sample(base, 0.5),
                    base,
                    "{caller}: midpoint"
                );
                for sample in [0.1, 0.25, 0.75, 0.9] {
                    let delay = policy.delay_with_sample(base, sample);
                    assert!(
                        (Duration::from_millis(low)..=Duration::from_millis(high)).contains(&delay),
                        "{caller}: sample {sample}"
                    );
                }
            }
            let mut base = policy.initial;
            let mut steps = Vec::new();
            for _ in 0..8 {
                steps.push(base.as_millis());
                base = (base * 2).min(policy.cap);
            }
            assert_eq!(
                steps,
                [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000],
                "{caller}: progression"
            );
        }
    }

    #[test]
    fn zero_jitter_preserves_base_and_random_delays_stay_bounded() {
        let fixed = Backoff {
            initial: Duration::ZERO,
            cap: Duration::from_secs(1),
            jitter_fraction: 0.0,
        };
        for sample in [0.0, 0.5, 1.0] {
            assert_eq!(
                fixed.delay_with_sample(Duration::from_millis(17), sample),
                Duration::from_millis(17)
            );
        }
        for _ in 0..128 {
            assert!((Duration::from_millis(800)..=Duration::from_millis(1200))
                .contains(&PEER_DIAL.delay(PEER_DIAL.initial)));
        }
    }
}
