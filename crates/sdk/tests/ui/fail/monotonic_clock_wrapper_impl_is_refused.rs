// SPDX-License-Identifier: AGPL-3.0-only
//! A generic wrapper over a real clock is no `MonotonicClock` either (PS-765, holder
//! SL-HOLD-PS765 case 3): the seal has no blanket impl, so `Wrapper<C>` is not sealed even when
//! `C` is. E0277.
use std::time::Duration;

use pigeon_crypto::local_protection::MonotonicClock;

struct Wrapper<C>(C);

impl<C: MonotonicClock> MonotonicClock for Wrapper<C> {
    fn now(&self) -> Duration {
        self.0.now()
    }
}

fn main() {}
