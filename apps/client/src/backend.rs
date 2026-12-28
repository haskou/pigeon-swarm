// SPDX-License-Identifier: AGPL-3.0-only
//! The real backends of the client: the ports, served by the account library.
//!
//! This module tree is the only one that names the account library, and
//! `connector` is the only file that names the transport adapter. The client
//! is a composition root here, as the command-line client is: it builds the
//! connector, the clock and the runtimes, and hands them to the library.
//!
//! [`start`] builds both backends of the window: the first-run worker and the
//! chat runtime, joined by the one door through which the open account goes
//! over when the person opens the app ([`chat::ChatInbox`]).
//!
//! The panic hook that prints no message is installed by `main`
//! ([`crate::startup::install_panic_hook`]), before this module starts its
//! threads.
//!
//! The log subscriber is installed by `main` too, before this module starts its
//! threads: [`crate::logging::subscriber`], on standard error only, with every
//! target behind a cap.
//!
//! The quit path closes an open account: the runtime copy drops the page when
//! the window closes, and dropping either backend waits for its thread, which
//! awaits `Handle::close` on the account it holds. The event loop ends the
//! process only after that, and no code of the client calls
//! `std::process::exit` (`clippy.toml`), so the exit cleanup of `SQLCipher` and
//! `OpenSSL` never runs under a live store thread (ADR 0028 section 2.9,
//! "Shutdown and drop order"). The root keeps no `Handle` in a static: the
//! account lives in one worker or runtime thread, and `main` passes both
//! backends on by value.

mod account_at;
pub mod chat;
pub mod choice;
mod connector;
pub mod language;
mod mapping;
mod new_password;
mod node_calls;
mod notices;
mod opening;
mod own_thread;
pub mod pasted_seed;
pub mod public_copy;
pub mod saved_nodes;
pub mod sdk_first_run;
pub mod settings;
mod standing;
mod worker;

use pigeon_sdk::new_device_draft::ProfileEnvironment;

pub use sdk_first_run::BackendStartError;

use crate::port::senders::SenderPlace;
use crate::start_folder::StartFolder;

/// The two backends of the window, and what goes with them.
pub struct Backends {
    /// The backend of the first-run flow.
    pub first_run: sdk_first_run::SdkFirstRunBackend,
    /// The backend of the app shell, which takes the open account from the
    /// first run.
    pub chat: chat::SdkChatBackend,
    /// The settings file as the place that keeps the choice of language, and
    /// the language it names.
    pub language: language::SettingsLanguage,
    /// The same file as the place that keeps whether the chat list shows the
    /// last messages.
    pub previews: choice::SettingsChoice<bool>,
    /// The same file as the place that keeps at which messages a chat names the
    /// sender.
    pub senders: choice::SettingsChoice<SenderPlace>,
    /// The system pasteboard, for a public value the person copies.
    pub pasteboard: public_copy::SystemPasteboard,
    /// The nodes the settings file named, for the list of the unlock screen.
    pub saved_nodes: saved_nodes::SettingsNodes,
}

/// Starts both backends for the profile in `folder`. Only
/// [`crate::start_folder::open`] makes that value, so the folder is judged and
/// its `client.lock` is held when this call begins; the caller keeps the value
/// for as long as the backends run. The settings file of the folder is read
/// once, here, and its values reach the library calls and the start language;
/// it is written when the person chooses a language
/// ([`language::SettingsLanguage`]), hides or shows the last messages of the
/// chat list or chooses where a chat names the sender
/// ([`choice::SettingsChoice`]), or saves or removes a node, and no folder is
/// made.
///
/// # Errors
/// [`BackendStartError`] when the settings file is refused or breaks a rule,
/// or when a runtime or a thread cannot start.
pub fn start(folder: &StartFolder) -> Result<Backends, BackendStartError> {
    start_with_environment(folder, ProfileEnvironment::for_open)
}

/// As [`start`], with the environment of every profile call made by
/// `environment_maker`: a test passes one without a key store, so it leaves no
/// item in the one of the user. The product passes the default one and nothing
/// else, through [`start`].
///
/// # Errors
/// As [`start`].
pub fn start_with_environment(
    folder: &StartFolder,
    environment_maker: fn() -> ProfileEnvironment,
) -> Result<Backends, BackendStartError> {
    let profile_dir = folder.path().to_owned();
    let (settings, library) = sdk_first_run::read_settings(&profile_dir)?;
    let language = language::SettingsLanguage::new(profile_dir.clone(), &settings);
    let previews = choice::SettingsChoice::previews(profile_dir.clone(), &settings);
    let senders = choice::SettingsChoice::senders(profile_dir.clone(), &settings);
    let saved_nodes = saved_nodes::SettingsNodes::new(profile_dir.clone(), &settings);
    let (chat, inbox) = chat::start(library, pasted_seed::for_this_system())?;
    let first_run = sdk_first_run::SdkFirstRunBackend::start_with(
        profile_dir,
        library,
        Some(inbox),
        environment_maker,
    )?;
    Ok(Backends {
        first_run,
        chat,
        language,
        previews,
        senders,
        pasteboard: public_copy::SystemPasteboard::new(),
        saved_nodes,
    })
}
