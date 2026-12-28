// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli`: headless client and bot runner. `pigeon-cli --help` lists its commands, and
//! `docs/guide/cli.md` documents each one; the definition of the command line is in `args`.
//!
//! The first statement of `main` is [`secure_process`]: core dumps are
//! disabled, the random generator is health-checked (a broken one aborts the
//! process, ADR 0013 section 3.7), `SSLKEYLOGFILE` is refused and the
//! cryptographic self-test passes (ADR 0001 section 2.15) before the command
//! line is parsed, before the runtime starts and before any transport exists
//! (ADR 0003, `SSLKEYLOGFILE`). `tests/it/process_guards.rs` and
//! `tests/generator_check.rs` pin that order.

// A release build of this binary is compiled through `clippy-driver`
// (`bash tools/dev/product-artifact-check.sh build --release -p pigeon-cli`; a release test or
// measurement build: `bash tools/dev/product-artifact-check.sh wrap cargo test --release -p pigeon-cli`),
// so the shipped program is the linted program. A plain release build stops here.
#[cfg(all(not(clippy), not(debug_assertions)))]
compile_error!("release build without clippy-driver: use tools/dev/product-artifact-check.sh");

mod args;
mod commands;
mod create;
mod failure;
#[cfg(test)]
mod guide_tests;
mod hex;
mod input;
mod logging;
mod notices;
mod profile;
#[cfg(test)]
mod scripted;

use std::{io::Write, process::ExitCode};

use clap::Parser as _;
use pigeon_platform::{
    Hardening,
    error_chain::chain_text,
    secure_process,
    terminal::{SecretLines as _, UnbufferedStdin, UnbufferedStdout, hidden_input_supported},
};
use zeroize::Zeroizing;

use crate::{
    args::{
        AcceptInvitationArgs, ChangePasswordArgs, Cli, Command, CreateIdentityArgs, DevicesArgs,
        ProfileArgs, PublishDeviceListArgs, RecoverArgs, RecoverMode, RevokeDeviceArgs, TrustArgs,
        UnlockArgs,
    },
    input::Input,
    profile::Needs,
};

// The fixture of the notice tests, shared with `tests/notices.rs` (one copy, as
// `kdf_slots` is shared with `profile.rs`).
#[cfg(test)]
#[path = "../tests/notice_support/mod.rs"]
mod notice_support;

/// The environment the fixture `tests/notice_support` makes and opens its
/// profiles in for the unit tests: the one of the commands under test
/// ([`profile::profile_environment`], the test cost in this build), so a
/// command opens what the fixture made. `tests/notices.rs` gives the product
/// one, because the binary it spawns opens those profiles.
#[cfg(test)]
fn notice_fixture_environment() -> pigeon_sdk::new_device_draft::ProfileEnvironment {
    profile::profile_environment()
}

fn main() -> ExitCode {
    let hardening = match secure_process(pigeon_sdk::check_generator, pigeon_sdk::self_test) {
        Ok(hardening) => hardening,
        Err(err) => {
            eprintln!("pigeon-cli: {}", chain_text(&err));
            return ExitCode::FAILURE;
        }
    };
    // Before the parser, which repeats a value that it refuses: an invitation is a secret.
    if let Err(err) = input::invitation::refuse_text_in(std::env::args_os().skip(1)) {
        eprintln!("pigeon-cli: {err}");
        return ExitCode::FAILURE;
    }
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
            for line in failure::lines(err.as_ref()) {
                eprintln!("pigeon-cli: {line}");
            }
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
            let (profile, mut notices) =
                profile::open_profile(&args.profile, &mut input, Needs::ConfirmedAccount)?;
            // At unlock, before any network request (ADR 0027 section 2.4).
            notices.report();
            notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
                runtime()?.block_on(commands::send(args, &input, profile))?;
                Ok(())
            })
        }
        Command::Resend(args) => {
            let mut input = read_input(&args.profile)?;
            let (profile, mut notices) =
                profile::open_profile(&args.profile, &mut input, Needs::ConfirmedAccount)?;
            notices.report();
            notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
                runtime()?.block_on(commands::resend(args, &profile))?;
                Ok(())
            })
        }
        Command::ResendFirstPublication(args) => {
            let mut input = read_input(&args.profile)?;
            let profile = profile::unlock_profile(&args.profile, &mut input, Needs::Resend)?;
            let mut notices = profile::notice_reporter(&profile)?;
            notices.report();
            notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
                runtime()?.block_on(commands::resend_first_publication(args, &profile))?;
                Ok(())
            })
        }
        Command::Receive(args) => {
            let mut input = read_input(&args.profile)?;
            let (profile, mut notices) =
                profile::open_profile(&args.profile, &mut input, Needs::ConfirmedAccount)?;
            notices.report();
            notices.around(|notices| -> Result<(), Box<dyn std::error::Error>> {
                runtime()?.block_on(commands::receive(args, &input, &profile, notices))?;
                Ok(())
            })
        }
        Command::AcceptInvitation(args) => accept_invitation(args),
        Command::AddContact(args) => printing_command(&args.profile, |runtime, profile, out| {
            runtime.block_on(commands::add_contact(args, profile, out))
        }),
        Command::ListNetworks(args) => printing_command(&args.profile, |runtime, profile, out| {
            runtime.block_on(commands::list_networks(args, &profile, out))
        }),
        Command::JoinNetwork(args) => printing_command(&args.profile, |runtime, profile, out| {
            runtime.block_on(commands::join_network(args, &profile, out))
        }),
        Command::EndNetwork(args) => local_command(&args.profile, |profile| {
            commands::end_network(args, profile, &mut std::io::stdout().lock())
        }),
        Command::UseNetwork(args) => local_command(&args.profile, |profile| {
            commands::use_network(args, profile, &mut std::io::stdout().lock())
        }),
        Command::Verify(args) => trust_command(args, |args, profile, stdin, output| {
            commands::verify(args, profile, stdin, output)
        }),
        Command::Reconfirm(args) => trust_command(args, |args, profile, stdin, output| {
            commands::reconfirm(args, profile, stdin, output)
        }),
        // The pending notices come before the output, the one being answered included.
        Command::AnswerChange(args) => local_command(&args.profile, |profile| {
            commands::answer_change(args, profile)
        }),
        Command::DeleteHistory(args) => local_command(&args.profile, |profile| {
            commands::delete_history(args, profile, &mut std::io::stdout().lock())
        }),
        Command::HistoryRetention(args) => local_command(&args.profile, |profile| {
            commands::history_retention(args, profile, &mut std::io::stdout().lock())
        }),
        Command::Devices(args) => list_devices(args),
        Command::ContactDevices(args) => local_command(&args.profile, |profile| {
            commands::contact_devices(args, profile, &mut std::io::stdout().lock())
        }),
        Command::RevokeDevice(args) => revoke_device(args),
        Command::PublishDeviceList(args) => publish_device_list(args),
        Command::LinkDevice(args) => Ok(commands::link_device(args)?),
        Command::ApproveLink(args) => {
            let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
            let (profile, mut notices) =
                open_for_devices(&args.profile, &mut stdin, Needs::ConfirmedAccount)?;
            notices.report();
            notices.around(|_| Ok(commands::approve_link(args, &profile, stdin)?))
        }
        Command::ForgetKeyStoreAttempts(args) => Ok(commands::forget_key_store_attempts(args)?),
        Command::NodeId(args) => {
            let mut output = std::io::stdout().lock();
            runtime()?.block_on(commands::node_id(args, &mut output))?;
            Ok(())
        }
        Command::Unlock(args) => unlock(args),
        Command::ChangePassword(args) => change_password(args),
    }
}

/// `add-contact`, `list-networks` and `join-network`: the profile opens with the password line, its
/// notices are reported at unlock, before any network request (ADR 0027 section 2.4), and
/// `command` runs on it and prints to standard output.
fn printing_command(
    args: &ProfileArgs,
    command: impl FnOnce(
        &tokio::runtime::Runtime,
        pigeon_sdk::Profile,
        &mut std::io::StdoutLock<'_>,
    ) -> Result<(), commands::CommandError>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = read_input(args)?;
    let (profile, mut notices) = profile::open_profile(args, &mut input, Needs::ConfirmedAccount)?;
    notices.report();
    notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
        Ok(command(
            &runtime()?,
            profile,
            &mut std::io::stdout().lock(),
        )?)
    })
}

/// The commands that change or read the profile alone (`delete-history`, `history-retention`,
/// `contact-devices`, `answer-change`, `end-network` and `use-network`): the profile opens with the
/// password line alone, its notices are reported, and `command` runs on it. No node is contacted.
fn local_command(
    args: &ProfileArgs,
    command: impl FnOnce(&pigeon_sdk::Profile) -> Result<(), commands::CommandError>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = read_input(args)?;
    let profile = profile::unlock_profile(args, &mut input, Needs::ProfileOnly)?;
    let mut notices = profile::notice_reporter(&profile)?;
    notices.report();
    Ok(command(&profile)?)
}

/// `devices` and `revoke-device` (flow F07): the password of the profile is one
/// line of standard input (typed without echo on a terminal) unless
/// `--password-file` supplies it, read alone, so the lines that follow stay for
/// the answer and the password of the revocation. A path without a profile is
/// refused first, before standard input is touched, then a terminal that cannot
/// hide what is typed.
fn open_for_devices(
    args: &ProfileArgs,
    stdin: &mut UnbufferedStdin,
    needs: Needs,
) -> Result<(pigeon_sdk::Profile, notices::NoticeReporter), Box<dyn std::error::Error>> {
    profile::refuse_missing_profile(&args.profile)?;
    commands::check_password_can_be_hidden(stdin.is_terminal(), hidden_input_supported())?;
    let mut input = if args.password_file.is_some() {
        input::read_input(std::io::empty(), false)?
    } else {
        let mut line = profile::existing_profile_password(args, stdin, &mut std::io::stderr())?;
        // The line has room for its end (the reads reserve one byte more than
        // their limit), so the push never moves the secret.
        line.push(b'\n');
        input::read_input(line.as_slice(), true)?
    };
    let profile = profile::unlock_profile(args, &mut input, needs)?;
    let notices = profile::notice_reporter(&profile)?;
    Ok((profile, notices))
}

/// `devices`: the profile opens with its password line, then the rows are printed.
fn list_devices(args: &DevicesArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    let (profile, mut notices) = open_for_devices(&args.profile, &mut stdin, Needs::ProfileOnly)?;
    notices.report();
    Ok(commands::list_devices(&profile)?)
}

/// `revoke-device` (flow F07): the profile opens with its password line, then
/// the command asks its question on the same standard input (the answer, then
/// a fresh password). The runtime starts only for the publication.
fn revoke_device(args: &RevokeDeviceArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    let (profile, mut notices) =
        open_for_devices(&args.profile, &mut stdin, Needs::ConfirmedAccount)?;
    notices.report();
    notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
        let runtime = runtime()?;
        commands::revoke_device(args, &profile, &mut stdin, runtime.handle())?;
        Ok(())
    })
}

/// `publish-device-list` (flow F07, spec section 3.2, "A revocation that no node
/// confirmed"): the profile opens with its password line, then the command reads
/// a fresh password for the gate on the same standard input. The runtime starts
/// only for the publication.
fn publish_device_list(args: &PublishDeviceListArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    let (profile, mut notices) =
        open_for_devices(&args.profile, &mut stdin, Needs::ConfirmedAccount)?;
    notices.report();
    notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
        let runtime = runtime()?;
        commands::publish_device_list(args, &profile, &mut stdin, runtime.handle())?;
        Ok(())
    })
}

/// `verify` and `reconfirm` (flow F09): standard input, which must not be a
/// terminal, gives the password line (unless `--password-file` supplies it);
/// the profile opens and its notices are reported; then `command` looks the
/// contact up and only then reads the number line from what is left of
/// standard input. No node is contacted. A path without a profile is refused
/// first, before standard input is touched, as for `send` ([`read_input`]).
fn trust_command(
    args: &TrustArgs,
    command: impl FnOnce(
        &TrustArgs,
        &pigeon_sdk::Profile,
        &mut UnbufferedStdin,
        &mut std::io::StdoutLock<'_>,
    ) -> Result<(), commands::CommandError>,
) -> Result<(), Box<dyn std::error::Error>> {
    profile::refuse_missing_profile(&args.profile.profile)?;
    let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    let mut input = input::read_password_input(&mut stdin, args.profile.password_file.is_none())?;
    let profile = profile::unlock_profile(&args.profile, &mut input, Needs::ProfileOnly)?;
    let mut notices = profile::notice_reporter(&profile)?;
    notices.report();
    notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
        let mut output = std::io::stdout().lock();
        command(args, &profile, &mut stdin, &mut output)?;
        Ok(())
    })
}

/// `accept-invitation`: `main` has already refused a command line that holds the invitation
/// prefix, before the line was parsed. A missing profile is refused before standard input is read.
/// Standard input gives the password line (unless `--password-file` supplies it), read alone, and
/// then, for `-`, the invitation, read up to its cap. No node is contacted.
fn accept_invitation(args: &AcceptInvitationArgs) -> Result<(), Box<dyn std::error::Error>> {
    let source = input::invitation::source_of(&args.invitation);
    profile::refuse_missing_profile(&args.profile.profile)?;
    let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    let mut input = input::read_password_only(&mut stdin, args.profile.password_file.is_none())?;
    let (profile, mut notices) =
        profile::open_profile(&args.profile, &mut input, Needs::ProfileOnly)?;
    notices.report();
    notices.around(|_| -> Result<(), Box<dyn std::error::Error>> {
        let mut output = std::io::stdout().lock();
        commands::accept_invitation(args, &source, &profile, &mut stdin, &mut output)?;
        Ok(())
    })
}

/// `unlock` (flow F04): opens the profile with the password, and the factor of
/// the system key store when the key file asks for it, and says on standard
/// output how its key is protected. No node is contacted.
fn unlock(args: &UnlockArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(input::InputError::Read)?;
    let line = profile::unlock_command(&args.profile, &mut stdin)?;
    writeln!(std::io::stdout(), "{line}").map_err(commands::CommandError::Output)?;
    Ok(())
}

/// `change-password` (flow F05): the current password, then the new one, without
/// echo on a terminal. No node is contacted.
fn change_password(args: &ChangePasswordArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(commands::CommandError::Terminal)?;
    let mut notes = std::io::stderr().lock();
    profile::change_password_command(args, &mut stdin, &mut notes)?;
    writeln!(std::io::stdout(), "{}", profile::PASSWORD_CHANGED)
        .map_err(commands::CommandError::Output)?;
    Ok(())
}

/// Standard input, split into the password line (unless `--password-file`
/// supplies the password) and the message. No seed is read: the profile keeps
/// it. Read unbuffered, and refused when the password would be typed on a
/// terminal.
///
/// A path without a profile is refused first, before standard input is
/// touched: a standard input that stays open and is never written would
/// otherwise hold the command for as long as it stays open.
fn read_input(profile: &ProfileArgs) -> Result<Input, Box<dyn std::error::Error>> {
    profile::refuse_missing_profile(&profile.profile)?;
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
    // buffer of `std` sits in front of. The seed never goes through
    // `std::io::stdout()`.
    let mut seed_output = UnbufferedStdout::new().map_err(commands::CommandError::Terminal)?;
    create::check_seed_destination(
        seed_output.is_terminal(),
        args.allow_non_terminal_seed_output,
    )?;
    let mut stdin = UnbufferedStdin::new().map_err(commands::CommandError::Terminal)?;
    create::check_answer_can_be_hidden(stdin.is_terminal(), hidden_input_supported())?;
    // Standard error is not locked: the runtime below runs while `notes` lives,
    // and the log writes to it from the tasks of the transport too.
    let mut notes = std::io::stderr();
    let password =
        profile::new_profile_password(&args.profile, args.first_run, &mut stdin, &mut notes)?;
    let confirmed = create::confirm_identity(&mut stdin, &mut seed_output, &mut notes)?;
    let mut identity = confirmed
        .open_profile_in(
            &args.profile.profile,
            &password,
            &profile::profile_environment().with_first_run_choice(args.first_run),
        )
        .map_err(commands::CommandError::from)?;
    tracing::info!("profile created");
    if let Some(note) = profile::creation_note(identity.key_protection().level()) {
        writeln!(notes, "{note}").map_err(commands::CommandError::Terminal)?;
    }
    runtime()?.block_on(commands::publish_identity(args, &mut identity))?;
    Ok(())
}

/// `recover`: the one command that reads a seed. Both secrets come in without
/// echo (a terminal that cannot be read without echo is refused before either
/// is asked for) and are wiped when this function returns. A plain recovery reads
/// the password and checks that the profile can be made (it must not exist), then
/// reads the seed; the account is looked up on the node and shown before anything
/// is written, and the profile is made from the verified account. `--finish`,
/// `--give-up` and `--resume` read the password of the profile that exists, then
/// the seed.
fn recover(args: &RecoverArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = UnbufferedStdin::new().map_err(commands::CommandError::Terminal)?;
    profile::check_seed_can_be_typed(stdin.is_terminal(), hidden_input_supported())?;
    let RecoverySecrets { password, seed } = read_recovery_secrets(args, &mut stdin)?;
    // Standard error is not locked while the runtime runs: the log writes to it
    // from the tasks of the transport too.
    let mut notes = std::io::stderr();
    runtime()?.block_on(async {
        match args.mode {
            RecoverMode::Recover => commands::recover(args, &password, seed, &mut notes).await,
            RecoverMode::Finish => commands::finish(args, &password, seed, &mut notes).await,
            RecoverMode::GiveUp => commands::give_up(args, &password, seed, &mut notes).await,
            RecoverMode::Resume => commands::resume(args, &password, seed, &mut notes).await,
        }
    })?;
    Ok(())
}

/// What `recover` reads from standard input; both buffers are wiped when dropped.
struct RecoverySecrets {
    /// The profile password.
    password: Zeroizing<Vec<u8>>,
    /// The seed line.
    seed: Zeroizing<Vec<u8>>,
}

/// The password and the seed line of `recover`, in this order.
fn read_recovery_secrets(
    args: &RecoverArgs,
    stdin: &mut UnbufferedStdin,
) -> Result<RecoverySecrets, commands::CommandError> {
    let mut notes = std::io::stderr().lock();
    let password = match args.mode {
        RecoverMode::Recover => {
            profile::new_profile_password(&args.profile, args.first_run, stdin, &mut notes)
        }
        // These open the profile that exists: a missing one is refused before
        // standard input is touched.
        RecoverMode::Finish | RecoverMode::GiveUp | RecoverMode::Resume => {
            profile::refuse_missing_profile(&args.profile.profile)
                .and_then(|()| profile::existing_profile_password(&args.profile, stdin, &mut notes))
        }
    }
    .map_err(|error| refused_path(error, args))?;
    let seed = profile::read_recovery_seed(stdin, &mut notes)?;
    Ok(RecoverySecrets { password, seed })
}

/// A plain `recover` that finds a profile on its path says so and points to the
/// settling flags: the profile may be one an earlier recovery left unconfirmed.
fn refused_path(error: commands::CommandError, args: &RecoverArgs) -> commands::CommandError {
    match error {
        commands::CommandError::Profile(pigeon_sdk::ProfileError::AlreadyExists)
            if args.mode == RecoverMode::Recover =>
        {
            commands::CommandError::RecoverPathTaken {
                profile: args.profile.profile.clone(),
            }
        }
        other => other,
    }
}
