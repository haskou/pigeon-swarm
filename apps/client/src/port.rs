// SPDX-License-Identifier: AGPL-3.0-only
//! The ports of the client: what a flow needs from the account backend, said
//! in types of the client.
//!
//! A port names no type of the account library, of the transport or of the UI
//! runtime. The screens and the models see only the port, so a test puts a
//! double behind it and the real backend can change without a change of a
//! screen.

pub mod account_at;
pub mod chat;
pub mod deletion;
pub mod devices;
pub mod first_run;
pub mod language;
mod length_only;
pub mod notices;
pub mod paper;
pub mod password;
pub mod pasted_seed;
pub mod previews;
pub mod profile;
pub mod public_copy;
pub mod saved_nodes;
pub mod senders;
pub mod space;
pub mod username;

#[cfg(test)]
pub(crate) mod doubles;
