// SPDX-License-Identifier: AGPL-3.0-only
//! One file per shape of the clock rule (cases 10 to 25 of SL-HOLD-PS765); the hits each must report
//! are in `sdk-clock-shapes.txt`.

pub mod std_path;
pub mod use_rename;
pub mod fn_value;
pub mod qualified_path;
pub mod type_alias;
pub mod local_macro;
pub mod tokio_now;
pub mod sleep_deadline;
pub mod interval_tick;
pub mod interval_poll_tick;
pub mod tokio_elapsed;
pub mod std_elapsed;
pub mod fn_takes_std_instant;
pub mod fn_takes_tokio_instant;
pub mod time_now;
pub mod async_io_timer;
pub mod web_time_now;
