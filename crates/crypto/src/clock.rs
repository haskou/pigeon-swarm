// SPDX-License-Identifier: AGPL-3.0-only
//! The injected clock port (spike S1, `internal/spikes/S1-libsignal-wasm.md`).
//!
//! `std::time::SystemTime::now` panics on `wasm32-unknown-unknown`, and
//! libsignal's `KyberPreKeyRecord::generate` calls it. This crate therefore
//! never reads the system clock itself: every function that needs the time
//! takes a [`Clock`] from its caller, and `clippy.toml` forbids the two direct
//! calls inside this crate.
//!
//! The trait itself lives in `pigeon-platform` (ADR 0004 section 4), next to
//! `pigeon_platform::clock::SystemClock`, the adapter that reads the real clock
//! (native or browser); it is re-exported here so callers of this crate keep
//! the path `pigeon_crypto::clock::Clock`. The timer port ([`Timer`],
//! [`TimerSleep`], [`Elapsed`], [`timeout`]) and the [`MaybeSend`] bound
//! follow the same route; the `TokioTimer` adapter is not re-exported, so a
//! crate that may not name `pigeon-platform` cannot name an adapter.
// Module-wide because clippy refuses lint attributes on a `use` item
// (`useless_attribute`); `tests/it/public_inventory.rs` fails on any `pub use`
// that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "ADR 0004 section 4: `Clock`, the timer port and `MaybeSend` live in \
              pigeon-platform and keep their public path here; `public_items.txt` lists \
              the re-exports"
)]

use std::time::{Duration, UNIX_EPOCH};

pub use pigeon_platform::clock::Clock;
pub use pigeon_platform::maybe_send::MaybeSend;
pub use pigeon_platform::timer::Elapsed;
pub use pigeon_platform::timer::Timer;
pub use pigeon_platform::timer::TimerSleep;
pub use pigeon_platform::timer::timeout;

use crate::error::CryptoError;

/// Milliseconds since the Unix epoch according to `clock`.
///
/// # Errors
///
/// [`CryptoError::ClockBeforeEpoch`] when the clock is before 1970, and
/// [`CryptoError::Internal`] when the value does not fit in 64 bits.
pub(crate) fn epoch_millis(clock: &dyn Clock) -> Result<u64, CryptoError> {
    let since_epoch: Duration = clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CryptoError::ClockBeforeEpoch)?;
    u64::try_from(since_epoch.as_millis()).map_err(|_| CryptoError::Internal)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::SystemTime;

    use super::*;

    /// A clock that always reports the same instant.
    pub(crate) struct FixedClock(pub(crate) SystemTime);

    impl Clock for FixedClock {
        fn now(&self) -> SystemTime {
            self.0
        }
    }

    pub(crate) fn clock_at_millis(millis: u64) -> FixedClock {
        FixedClock(UNIX_EPOCH + Duration::from_millis(millis))
    }

    #[test]
    fn epoch_millis_reports_the_injected_time() {
        let clock = clock_at_millis(1_700_000_000_123);
        assert_eq!(epoch_millis(&clock), Ok(1_700_000_000_123));
    }

    #[test]
    fn a_clock_before_the_epoch_is_refused() {
        let clock = FixedClock(UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(epoch_millis(&clock), Err(CryptoError::ClockBeforeEpoch));
    }
}
