// SPDX-License-Identifier: AGPL-3.0-only
//! `Dioxus` UI of the desktop client.
//!
//! The library holds everything but `main`, so tests can reach it: the
//! start-up guards ([`startup`]), the log filter ([`logging`]), the start
//! arguments ([`args`]), the profile folder ([`profile_dir`]), that folder
//! chosen and held ([`start_folder`]), why a start is refused
//! ([`start_refusal`]), the window ([`app`]), the components ([`components`])
//! and the screens ([`screens`]);
//! and, as plain Rust with no type of the UI runtime, the state of each flow
//! ([`model`]), what a flow needs from the account backend ([`port`]), the
//! code that carries an effect of a model to the backend ([`driver`]), the
//! text of a typed secret ([`secret`]) and the words of the client in the
//! language of the person ([`text`]). The real backend ([`backend`]) is the
//! only module that names the account library, apart from the generator
//! check of [`startup`].
//! The binary calls the guards first, then installs the log filter, then reads
//! the arguments, then parses the messages, then makes, judges and locks the
//! profile folder, then starts the real backend on the folder, then opens the
//! one window over it.

pub mod app;
pub mod args;
pub mod backend;
pub mod components;
pub mod driver;
pub mod logging;
pub mod model;
pub mod port;
pub mod profile_dir;
pub mod removed_driver;
pub mod screens;
pub mod secret;
pub mod shell_driver;
pub mod shell_secret;
pub mod start_folder;
pub mod start_refusal;
pub mod startup;
pub mod text;
pub mod webview_env;

#[cfg(test)]
mod test_probes;

pub use startup::{UNSUPPORTED_HARDENING_LINE, report_hardening, secure_start, start_language};
