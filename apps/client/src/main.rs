// SPDX-License-Identifier: AGPL-3.0-only
//! `Dioxus` UI (desktop and web from the same code).
//!
//! Placeholder binary (spec §2.1). The first statement of `main` is
//! [`pigeon_client::startup::secure_process`]: core dumps off and `SSLKEYLOGFILE`
//! refused before anything else exists.

use std::process::ExitCode;

use pigeon_platform::error_chain::chain_text;

fn main() -> ExitCode {
    if let Err(err) = pigeon_client::startup::secure_process() {
        eprintln!("pigeon-client: {}", chain_text(&err));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
