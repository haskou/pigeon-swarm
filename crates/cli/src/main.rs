// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli`: headless client and bot runner (`create-identity`, `send` and
//! `receive`).
//!
//! The first statement of `main` is [`startup::secure_process`]: core dumps are
//! disabled and `SSLKEYLOGFILE` is refused before the command line is parsed,
//! before the runtime starts and before any transport exists (PS-097, PS-016
//! criterion 4). `tests/process_guards.rs` pins that order.

mod args;
mod commands;
mod create;
#[cfg(test)]
mod guide_tests;
mod hex;
mod input;
mod logging;
mod profile;
mod startup;

use std::process::ExitCode;

use clap::Parser as _;
use pigeon_platform::Hardening;

use crate::{
    args::{Cli, Command, CreateIdentityArgs, ProfileArgs},
    input::Input,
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
    match &cli.command {
        Command::CreateIdentity(args) => create_identity(args),
        Command::Send(args) => {
            let mut input = read_input(&args.profile)?;
            let device = profile::open_device(&args.profile, &mut input)?;
            runtime()?.block_on(commands::send(args, &input, device))?;
            Ok(())
        }
        Command::Receive(args) => {
            let mut input = read_input(&args.profile)?;
            let device = profile::open_device(&args.profile, &mut input)?;
            runtime()?.block_on(commands::receive(args, &input, device))?;
            Ok(())
        }
    }
}

/// Standard input, split into the password line (unless `--password-file`
/// supplies the password), the seed line and the rest.
fn read_input(profile: &ProfileArgs) -> Result<Input, input::InputError> {
    input::read_input(std::io::stdin().lock(), profile.password_file.is_none())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

/// `create-identity`: the user part runs on the terminal before any network
/// exists. The password is read and the profile checked first, so no seed is
/// shown for a profile that cannot be made; the profile is created from the
/// confirmed seed (Argon2id, before the async runtime exists), and the seed is
/// gone from this process once the identity is published.
fn create_identity(args: &CreateIdentityArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = std::io::stdin().lock();
    let password = profile::new_profile_password(&args.profile, &mut stdin)?;
    let confirmed = create::confirm_identity(
        &mut stdin,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    )?;
    let identity = confirmed
        .open_profile(&args.profile.profile, &password)
        .map_err(commands::CommandError::from)?;
    tracing::info!("profile created");
    runtime()?.block_on(commands::publish_identity(args, &identity))?;
    Ok(())
}
