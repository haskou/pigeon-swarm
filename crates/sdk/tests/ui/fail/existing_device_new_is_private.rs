// SPDX-License-Identifier: AGPL-3.0-only
//! A caller cannot make an `ExistingDevice` with clocks of its own: the profile
//! or the messenger makes the one linking state of a device (card PS-730).
use std::sync::Arc;

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_sdk::linking::ExistingDevice;

fn probe(clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) {
    let _ = ExistingDevice::new(clock, monotonic);
}

fn main() {}
