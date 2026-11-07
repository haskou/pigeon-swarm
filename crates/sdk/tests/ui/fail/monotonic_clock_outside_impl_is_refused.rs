// SPDX-License-Identifier: AGPL-3.0-only
//! A crate outside `pigeon-platform` cannot implement `MonotonicClock` (PS-765, holder
//! SL-HOLD-PS765 case 1): the trait is sealed, so a clock that wraps the `Instant` of `std`,
//! which stops while the device is suspended, has no way in. E0277, through the re-export of
//! `pigeon-crypto`.
use std::time::Duration;

use pigeon_crypto::local_protection::MonotonicClock;

struct StopsWhileSuspended;

impl MonotonicClock for StopsWhileSuspended {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

fn main() {}
