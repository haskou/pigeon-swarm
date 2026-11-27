// SPDX-License-Identifier: AGPL-3.0-only
//! The lines `pigeon-cli` prints for a failed command: the one chain printer.
//!
//! An error's text names what failed and its `source` is the cause (the Rust
//! API guidelines; the rule of the SDK). The printer joins the text of the
//! error and the text of each source with `": "`, so a cause is shown once, and
//! an error type puts its cause in the `source` and never in its own text.

use std::error::Error;

use crate::{commands, profile};

/// The text of `error` and, after `": "`, of each error of its `source` chain.
pub fn chain_text(error: &(dyn Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        text.push_str(": ");
        text.push_str(&next.to_string());
        cause = next.source();
    }
    text
}

/// The lines for a failed command, each printed after `pigeon-cli: `: the
/// chain of the error, then the retry or restore line of a key store failure
/// (ADR 0008 section 2.3 rule 1: by the class of the failure, never by its
/// message) and the line of a full attempt list.
pub fn lines(error: &(dyn Error + 'static)) -> Vec<String> {
    let mut lines = vec![chain_text(error)];
    lines.extend(profile::key_store_text(error).map(str::to_owned));
    lines.extend(commands::full_list_text(error).map(str::to_owned));
    lines
}

#[cfg(test)]
mod tests;
