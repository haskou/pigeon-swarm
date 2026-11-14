// SPDX-License-Identifier: AGPL-3.0-only
//! A profile has no call that replaces its one linking state: a clone of
//! `Profile::linking()` taken earlier would survive as a second state that the
//! readers of the own mailbox do not ask (rule A1 of ADR 0025 section 2.8.4,
//! review SL-REV-PS438 F1). The clocks of the state are chosen when the profile
//! is opened (`Profile::open_or_create_on_clocks`).
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_platform::monotonic::MonotonicClock;
use pigeon_sdk::Profile;

fn probe(profile: Profile, clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) {
    let _ = profile.with_monotonic_clock(clock, monotonic);
}

fn main() {}
