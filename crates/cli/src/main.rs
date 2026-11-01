// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli`: headless client and bot runner (`create-identity`, `recover`,
//! `send`, `receive` and `answer-change`).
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
mod notices;
mod profile;
#[cfg(test)]
mod scripted;
mod startup;

use std::process::ExitCode;

use clap::Parser as _;
use pigeon_platform::{
    Hardening,
    terminal::{SecretLines as _, UnbufferedStdin, UnbufferedStdout, hidden_input_supported},
};

use crate::{
    args::{Cli, Command, CreateIdentityArgs, ProfileArgs, RecoverArgs},
    input::Input,
};

// The fixture of the notice tests, shared with `tests/notices.rs` (one copy, as
// `kdf_slots` is shared with `profile.rs`).
#[cfg(test)]
#[path = "../tests/notice_support/mod.rs"]
mod notice_support;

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
        Command::Recover(args) => recover(args),
        Command::Send(args) => {
            let mut input = read_input(&args.profile)?;
            let (profile, mut notices) = profile::open_profile(&args.profile, &mut input)?;
            // At unlock, before any network request (ADR 0027 section 2.4).
            notices.report();
            notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
                runtime()?.block_on(commands::send(args, profile))?;
                Ok(())
            })
        }
        Command::Receive(args) => {
            let mut input = read_input(&args.profile)?;
            let (profile, mut notices) = profile::open_profile(&args.profile, &mut input)?;
            notices.report();
            notices.around(|notices| -> Result<(), Box<dyn std::error::Error>> {
                runtime()?.block_on(commands::receive(args, &input, profile, notices))?;
                Ok(())
            })
        }
        Command::AnswerChange(args) => {
            let mut input = read_input(&args.profile)?;
            let profile = profile::unlock_profile(&args.profile, &mut input)?;
            let mut notices = profile::notice_reporter(&profile)?;
            // The pending notices come before the output, the one being
            // answered included.
            notices.report();
            Ok(commands::answer_change(args, &profile)?)
        }
    }
}

/// Standard input, split into the password line (unless `--password-file`
/// supplies the password) and the message. No seed is read: the profile keeps
/// it. Read unbuffered, and refused when the password would be typed on a
/// terminal.
fn read_input(profile: &ProfileArgs) -> Result<Input, Box<dyn std::error::Error>> {
    let stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    Ok(input::read_stdin(stdin, profile.password_file.is_none())?)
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
    // The seed is written to this duplicate of standard output, which no
    // buffer of `std` sits in front of (PS-409). The seed never goes through
    // `std::io::stdout()`.
    let mut seed_output = UnbufferedStdout::new().map_err(commands::CommandError::Terminal)?;
    create::check_seed_destination(
        seed_output.is_terminal(),
        args.allow_non_terminal_seed_output,
    )?;
    let mut stdin = UnbufferedStdin::new().map_err(commands::CommandError::Terminal)?;
    create::check_answer_can_be_hidden(stdin.is_terminal(), hidden_input_supported())?;
    let mut notes = std::io::stderr().lock();
    let password = profile::new_profile_password(&args.profile, &mut stdin, &mut notes)?;
    let confirmed = create::confirm_identity(&mut stdin, &mut seed_output, &mut notes)?;
    let identity = confirmed
        .open_profile(&args.profile.profile, &password)
        .map_err(commands::CommandError::from)?;
    tracing::info!("profile created");
    runtime()?.block_on(commands::publish_identity(args, &identity))?;
    Ok(())
}

/// `recover`: the one command that reads a seed. The password is read and the
/// profile checked first (it must not exist), then the seed line; the account is
/// looked up on the node before anything is written, and the profile is made
/// from the verified account. Both secrets come in without echo and are wiped
/// when this function returns.
fn recover(args: &RecoverArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(commands::CommandError::Terminal)?;
    let mut notes = std::io::stderr().lock();
    let password = profile::new_profile_password(&args.profile, &mut stdin, &mut notes)?;
    let seed = profile::read_recovery_seed(&mut stdin, &mut notes)?;
    runtime()?.block_on(commands::recover(args, &password, seed))?;
    Ok(())
}
