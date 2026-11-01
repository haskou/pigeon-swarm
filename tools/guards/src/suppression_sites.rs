// SPDX-License-Identifier: AGPL-3.0-only
//! Where a guarded lint may be suppressed, as the lint-suppression source scan asks it (PS-833).
//!
//! The scan ([`crate::lintscan`]) is the outer net over the text of every Rust file: a suppression of
//! `disallowed_methods` or `disallowed_types` is accepted only in a file that has a row in
//! `tools/guards/keylint/suppression-sites.txt`. That file is the single source of truth: the keylint
//! driver reads the same text through the same parser ([`crate::pinned_sites`] is the very file the
//! keylint support crate builds, included with `#[path]`) and decides the exact sites of each row, so
//! a second suppression in a listed file, a macro-built one and a dead-branch one cannot hide there.
//!
//! A table that does not parse allows nothing: every suppression is then reported.

use crate::error::Error;
use crate::pinned_sites::{GuardedLint, Table};
use std::sync::LazyLock;

/// The text of `tools/guards/keylint/suppression-sites.txt`, compiled in.
pub const SITES_TEXT: &str = include_str!("../keylint/suppression-sites.txt");

static TABLE: LazyLock<Result<Table, String>> =
    LazyLock::new(|| Table::parse(SITES_TEXT).map_err(|error| error.to_string()));

/// The parsed table.
///
/// # Errors
/// [`Error::SuppressionSites`] when the checked-in text does not parse; the guard run stops.
pub fn table() -> Result<&'static Table, Error> {
    TABLE
        .as_ref()
        .map_err(|message| Error::SuppressionSites(message.clone()))
}

/// Whether `lint` may be suppressed in `relative_path` (relative to the crate directory, with `/`) of
/// `crate_name`: the file has a row for the lint, or, when `gated` (the attribute is a direct argument
/// of `cfg_attr(not(pigeon_keys_audit), ...)`), a gated entry names it. A name that is not a guarded
/// lint, or a table that does not parse, allows nothing.
#[must_use]
pub fn suppression_allowed(crate_name: &str, relative_path: &str, lint: &str, gated: bool) -> bool {
    let (Ok(table), Some(lint)) = (table(), GuardedLint::parse(lint)) else {
        return false;
    };
    table.allows(crate_name, relative_path, lint, gated)
}

#[cfg(test)]
mod tests;
