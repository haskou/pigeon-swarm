// SPDX-License-Identifier: AGPL-3.0-only
//! `Dioxus` UI (desktop and web from the same code).
//!
//! Placeholder binary. The first statement of `main` is
//! [`pigeon_client::secure_start`]: core dumps off, the random generator
//! checked (a broken one aborts the process, ADR 0013 section 3.7) and
//! `SSLKEYLOGFILE` refused before anything else exists.

// A release build of this binary is compiled through `clippy-driver`
// (`bash tools/dev/product-artifact-check.sh build --release -p pigeon-client`; a release test
// build: `bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-client`),
// so the shipped program is the linted program. A plain release build stops here.
#[cfg(all(not(clippy), not(debug_assertions)))]
compile_error!("release build without clippy-driver: use tools/dev/product-artifact-check.sh");

use std::process::ExitCode;

use pigeon_client::{report_hardening, secure_start};
use pigeon_platform::error_chain::chain_text;

fn main() -> ExitCode {
    match secure_start() {
        Ok(hardening) => report_hardening(hardening, &mut std::io::stderr()),
        Err(err) => {
            eprintln!("pigeon-client: {}", chain_text(&err));
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
