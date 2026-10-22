// SPDX-License-Identifier: AGPL-3.0-only
//! `Dioxus` UI (desktop and web from the same code).
//!
//! Placeholder binary (spec §2.1); real logic lands in later cards. The first
//! statement of `main` is [`pigeon_client::startup::secure_process`]: core dumps
//! off and `SSLKEYLOGFILE` refused before anything else exists (PS-097, PS-140).

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = pigeon_client::startup::secure_process() {
        eprintln!("pigeon-client: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
