// SPDX-License-Identifier: AGPL-3.0-only
//! The three timers of the new device's linking after the acceptance (ADR 0025
//! section 2.8.5). They are pure durations: the machine counts them on the
//! suspend-counting monotonic clock it is given, never on a clock of its own.

use std::time::Duration;

/// How long the new device waits for the `DeviceList` that lists it, counted
/// from the acceptance of the provisioning on the suspend-counting monotonic
/// clock: 12 minutes (ADR 0025 section 2.8.5, value LV12, decided by the user
/// on 2026-10-28). A hard cap.
pub const NEW_DEVICE_WAIT: Duration = Duration::from_mins(12);

/// The latest a reply may still be sent after the acceptance: 10 minutes,
/// the time the existing device waits for it (ADR 0025 section 2.8.5; value
/// LV10 of section 2.8.4). A reply that would go later is not sent.
pub const REPLY_DEADLINE: Duration = Duration::from_mins(10);

/// How often the wait fetches the `DeviceList`: 10 seconds (ADR 0025 section
/// 2.8.5).
pub const LISTING_FETCH_INTERVAL: Duration = Duration::from_secs(10);
