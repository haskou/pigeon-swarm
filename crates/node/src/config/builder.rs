// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the definition of the command line and by the reader of
//! its matches.
//!
//! Why these are plain functions and not a derive: the derive macro
//! emits its code under `#[allow(clippy::style, ...)]` and keeps the user's
//! tokens (a `value_parser = <path>`, a `default_value_t = <expr>`) under that
//! allow, so a call that the clippy ban list forbids would pass there unseen.
//! Here the value parsers are named functions that clippy lints with no allow
//! around them.

use std::any::Any;

use clap::{Arg, ArgMatches, error::ErrorKind, parser::MatchesError};
use pigeon_platform::error_chain::chain_text;

/// An option that takes a value: its identifier, long flag, value name,
/// environment variable and help line. The caller adds the value parser and
/// the default.
pub(super) fn option(
    id: &'static str,
    long: &'static str,
    value_name: &'static str,
    env: &'static str,
    help: &'static str,
) -> Arg {
    Arg::new(id)
        .long(long)
        .value_name(value_name)
        .env(env)
        .help(help)
}

/// Why the matches could not be read into the typed configuration. Carries
/// argument identifiers only, never a value.
#[derive(Debug, thiserror::Error)]
pub(super) enum ExtractError {
    /// An argument the definition gives a default has no value.
    #[error("the argument `{0}` has no value")]
    Missing(&'static str),
    /// An argument is not defined, or holds a value of another type.
    #[error("the argument cannot be read")]
    Matches(#[from] MatchesError),
    /// The subcommand is not one that the definition has.
    #[error("no such command")]
    UnknownCommand,
}

impl From<ExtractError> for clap::Error {
    fn from(error: ExtractError) -> Self {
        let kind = match error {
            ExtractError::Missing(_) => ErrorKind::MissingRequiredArgument,
            ExtractError::Matches(_) => ErrorKind::UnknownArgument,
            ExtractError::UnknownCommand => ErrorKind::InvalidSubcommand,
        };
        Self::raw(kind, chain_text(&error))
    }
}

/// The value of an argument that always has one (it has a default).
pub(super) fn required<T: Any + Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<T, ExtractError> {
    matches
        .try_remove_one::<T>(argument)?
        .ok_or(ExtractError::Missing(argument))
}

/// The value of an argument that may be absent.
pub(super) fn optional<T: Any + Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<Option<T>, ExtractError> {
    Ok(matches.try_remove_one::<T>(argument)?)
}

/// Every value of a repeatable argument (none when it is absent and has no
/// default).
pub(super) fn repeated<T: Any + Clone + Send + Sync + 'static>(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<Vec<T>, ExtractError> {
    Ok(matches
        .try_remove_many::<T>(argument)?
        .map(Iterator::collect)
        .unwrap_or_default())
}

/// A switch: on when the flag, or its environment variable, is set.
pub(super) fn switch(
    matches: &mut ArgMatches,
    argument: &'static str,
) -> Result<bool, ExtractError> {
    Ok(optional::<bool>(matches, argument)?.unwrap_or(false))
}

#[cfg(test)]
mod error_text_tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn an_unreadable_argument_names_itself_and_leaves_its_cause_to_the_source() {
        let matches = clap::Command::new("probe").get_matches_from(["probe"]);
        let cause = matches.try_get_one::<String>("absent").unwrap_err();
        let error = ExtractError::from(cause.clone());
        assert_eq!(error.to_string(), "the argument cannot be read");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause.to_string())
        );
    }

    #[test]
    fn the_message_of_the_clap_error_shows_the_cause_once() {
        let matches = clap::Command::new("probe").get_matches_from(["probe"]);
        let cause = matches.try_get_one::<String>("absent").unwrap_err();
        let shown = clap::Error::from(ExtractError::from(cause.clone())).to_string();
        assert_eq!(shown.matches(&cause.to_string()).count(), 1, "{shown}");
    }
}
