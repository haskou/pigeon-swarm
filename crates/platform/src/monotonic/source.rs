// SPDX-License-Identifier: AGPL-3.0-only
//! The per-target readings of [`super::SuspendCountingClock`]; why each target
//! reads what it reads is in the documentation of the `monotonic` module.

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows,
    target_arch = "wasm32"
)))]
compile_error!(
    "pigeon-platform has no suspend-counting monotonic clock for this target \
     (monotonic module, card PS-233): add one before building for it"
);

use super::{Reading, TimeSource};

/// The source of the running platform.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PlatformSource;

impl TimeSource for PlatformSource {
    fn read(&self) -> Reading {
        read_platform()
    }
}

/// `CLOCK_BOOTTIME`: counts the time the system is suspended.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) const SUSPEND_COUNTING_CLOCK: rustix::time::ClockId = rustix::time::ClockId::Boottime;

/// Apple's `CLOCK_MONOTONIC`: counts the time the system is asleep.
#[cfg(target_vendor = "apple")]
pub(super) const SUSPEND_COUNTING_CLOCK: rustix::time::ClockId = rustix::time::ClockId::Monotonic;

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn read_platform() -> Reading {
    Reading::native(timespec::to_duration(rustix::time::clock_gettime(
        SUSPEND_COUNTING_CLOCK,
    )))
}

/// `Instant` is `QueryPerformanceCounter` on Windows, which counts standby and
/// hibernation; the origin is the first reading of the process.
#[cfg(windows)]
fn read_platform() -> Reading {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    Reading::native(Some(ORIGIN.get_or_init(std::time::Instant::now).elapsed()))
}

#[cfg(target_arch = "wasm32")]
fn read_platform() -> Reading {
    Reading {
        monotonic: browser::performance_now(),
        wall: browser::wall_now(),
    }
}

/// Conversion of a `clock_gettime` result, compiled on every unix target so
/// its edge cases are tested on the Linux test host.
#[cfg(unix)]
pub(super) mod timespec {
    use std::time::Duration;

    /// The duration a `Timespec` stands for, or `None` for a value the kernel
    /// never returns for these clocks (negative seconds, nanoseconds outside
    /// `0..1_000_000_000`): an impossible reading counts as unreadable and
    /// fails closed instead of being guessed.
    pub(in crate::monotonic) fn to_duration(time: rustix::time::Timespec) -> Option<Duration> {
        let seconds = u64::try_from(time.tv_sec).ok()?;
        let nanoseconds = u32::try_from(time.tv_nsec).ok()?;
        if nanoseconds >= 1_000_000_000 {
            return None;
        }
        Some(Duration::new(seconds, nanoseconds))
    }
}

/// Conversion of a JavaScript time value in milliseconds, compiled natively
/// under `cfg(test)` too so its edge cases are tested on the host.
#[cfg(any(test, target_arch = "wasm32"))]
pub(super) mod browser_millis {
    use std::time::Duration;

    /// The duration of `millis` milliseconds, keeping the fraction (to the
    /// nanosecond), or `None` when it is negative, `NaN` or infinite: an
    /// impossible reading counts as unreadable.
    pub(in crate::monotonic) fn to_duration(millis: f64) -> Option<Duration> {
        if !millis.is_finite() || millis < 0.0 {
            return None;
        }
        Duration::try_from_secs_f64(millis / 1_000.0).ok()
    }
}

/// The two browser readings, through `globalThis` so they work in a window and
/// in a worker alike.
#[cfg(target_arch = "wasm32")]
mod browser {
    use std::time::Duration;

    use js_sys::wasm_bindgen::{JsCast as _, JsValue};

    use super::browser_millis;

    /// `performance.now()`, or `None` when the global has no usable
    /// `performance` object.
    pub(super) fn performance_now() -> Option<Duration> {
        let performance =
            js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("performance")).ok()?;
        let now = js_sys::Reflect::get(&performance, &JsValue::from_str("now"))
            .ok()?
            .dyn_into::<js_sys::Function>()
            .ok()?;
        browser_millis::to_duration(now.call0(&performance).ok()?.as_f64()?)
    }

    /// `Date.now()` as the time since the Unix epoch.
    pub(super) fn wall_now() -> Option<Duration> {
        browser_millis::to_duration(js_sys::Date::now())
    }
}
