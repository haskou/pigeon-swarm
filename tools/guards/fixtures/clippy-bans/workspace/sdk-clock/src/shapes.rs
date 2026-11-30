// SPDX-License-Identifier: AGPL-3.0-only
//! The shapes of the clock rule (ADR 0004 section 4), one plant each; the hits each file must
//! report are in `sdk-clock-shapes.txt`.

pub mod async_io_timer;
pub mod fn_takes_std_instant;
pub mod fn_takes_tokio_instant;
pub mod instant_spellings;
pub mod interval_poll_tick;
pub mod interval_tick;
pub mod sleep_deadline;
pub mod std_elapsed;
pub mod time_now;
pub mod timer_rows;
pub mod tokio_elapsed;
pub mod tokio_now;
