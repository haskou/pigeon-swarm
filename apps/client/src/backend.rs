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
//! Not built here: the log subscriber behind a cap. None is installed, so the
//! client writes no log line.
//!
//! The quit path closes an open account: the runtime copy drops the page when
//! the window closes, and dropping either backend waits for its thread, which
//! closes the account it holds.

// Not built yet: install the capped log subscriber.

pub mod chat;
mod connector;
mod mapping;
pub mod sdk_first_run;
pub mod settings;
mod worker;

use std::path::PathBuf;

pub use sdk_first_run::BackendStartError;

/// The two backends of the window.
pub struct Backends {
    /// The backend of the first-run flow.
    pub first_run: sdk_first_run::SdkFirstRunBackend,
    /// The backend of the app shell, which takes the open account from the
    /// first run.
    pub chat: chat::SdkChatBackend,
}

/// Starts both backends for the profile in `profile_dir`, a folder that
/// [`crate::profile_dir::prepare`] made and judged. Nothing is read or written
/// yet, and no folder is made.
///
/// # Errors
/// [`BackendStartError`] when a runtime or a thread cannot start.
pub fn start(profile_dir: PathBuf) -> Result<Backends, BackendStartError> {
    let (chat, inbox) = chat::start()?;
    let first_run = sdk_first_run::SdkFirstRunBackend::start_with(profile_dir, Some(inbox))?;
    Ok(Backends { first_run, chat })
}
