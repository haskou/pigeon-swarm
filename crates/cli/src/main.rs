// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli`: headless client and bot runner (skeleton: `send` and `receive`).
//!
//! The first statement of `main` is [`startup::secure_process`]: core dumps are
//! disabled and `SSLKEYLOGFILE` is refused before the command line is parsed,
//! before the runtime starts and before any transport exists (PS-097, PS-016
//! criterion 4). `tests/process_guards.rs` pins that order.

mod args;
mod commands;
#[cfg(test)]
mod guide_tests;
mod input;
mod logging;
mod startup;

use std::process::ExitCode;

use clap::Parser as _;
use pigeon_platform::Hardening;

use crate::{
    args::{Cli, Command},
    input::SeedAndMessage,
};

fn main() -> ExitCode {
    let hardening = match startup::secure_process() {
        Ok(hardening) => hardening,
        Err(err) => {
            eprintln!("pigeon-cli: {err}");
            return ExitCode::FAILURE;
        }
    };
    let cli = Cli::parse();
    // Installed as the global default; `RUST_LOG` picks the levels, libsignal
    // stays capped at `warn`.
    let directives = std::env::var("RUST_LOG").ok();
    if tracing::subscriber::set_global_default(logging::subscriber(
        std::io::stderr,
        directives.as_deref(),
    ))
    .is_err()
    {
        eprintln!("pigeon-cli: a logger is already installed");
        return ExitCode::FAILURE;
    }
    if hardening == Hardening::Unsupported {
        tracing::warn!("this platform cannot disable core dumps for the process");
    }
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pigeon-cli: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let input: SeedAndMessage = input::read_seed_and_message(std::io::stdin().lock())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match &cli.command {
            Command::Send(args) => commands::send(args, &input).await,
            Command::Receive(args) => commands::receive(args, &input).await,
        }
    })?;
    Ok(())
}
