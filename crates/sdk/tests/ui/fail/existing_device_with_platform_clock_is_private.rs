// SPDX-License-Identifier: AGPL-3.0-only
//! A caller cannot make an `ExistingDevice` with the platform clock: the
//! profile makes the one linking state of a device (card PS-730).
use std::sync::Arc;

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::linking::ExistingDevice;

fn main() {
    let _ = ExistingDevice::with_platform_clock(Arc::new(SystemClock));
}
