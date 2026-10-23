// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: `SystemClock` may expect `disallowed_methods` in clock.rs only.

pub mod clock;

// Violation: a conditional allow is still an allow.
#[cfg_attr(feature = "lenient", allow(clippy::disallowed_methods))]
pub fn lenient() {}
