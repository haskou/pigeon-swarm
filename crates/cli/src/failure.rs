// SPDX-License-Identifier: AGPL-3.0-only
//! The lines `pigeon-cli` prints for a failed command, built on the one chain
//! walk of `pigeon_platform::error_chain`: an error type puts its cause in the
//! `source` and never in its own text, so a cause is shown once.

use std::error::Error;

use pigeon_platform::error_chain::chain_text;

use crate::{commands, profile};

/// The lines for a failed command, each printed after `pigeon-cli: `: the
/// chain of the error, then the retry or restore line of a key store failure
/// (ADR 0008 section 2.3 rule 1: by the class of the failure, never by its
/// message), the line of a full attempt list and the line of a full history.
pub fn lines(error: &(dyn Error + 'static)) -> Vec<String> {
    let mut lines = vec![chain_text(error)];
    lines.extend(profile::key_store_text(error).map(str::to_owned));
    lines.extend(commands::full_list_text(error).map(str::to_owned));
    lines.extend(commands::history_full_text(error).map(str::to_owned));
    lines
}

#[cfg(test)]
mod tests;
