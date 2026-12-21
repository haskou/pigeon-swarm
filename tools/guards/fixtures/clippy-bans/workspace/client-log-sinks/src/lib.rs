// SPDX-License-Identifier: AGPL-3.0-only
//! One planted use of every row of the log sink block of `pigeon-client`, each exactly once in
//! `forms` and in the order of `client-log-sinks-planted.txt`. Nothing here is ever run.
#![allow(
    deprecated,
    unused,
    reason = "throwaway fixture, never run; only the disallowed-* lints matter"
)]

pub mod forms;
