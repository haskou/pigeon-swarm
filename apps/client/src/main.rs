// SPDX-License-Identifier: AGPL-3.0-only
//! `Dioxus` UI (desktop and web from the same code).
//!
//! Placeholder binary (spec §2.1); real logic lands in later cards. It already
//! refuses to start with `SSLKEYLOGFILE` set (PS-097), so the guard is in
//! place before a transport is ever built here.

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = pigeon_platform::refuse_key_log_env() {
        eprintln!("pigeon-client: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
