// SPDX-License-Identifier: AGPL-3.0-only
//! The one text of an error and its causes, for the binaries that print a failure.
//!
//! An error's `Display` names what failed at its own level and its `source` is
//! the cause (the Rust API guidelines). A printer joins the levels with `": "`,
//! so each cause shows once; an error type never repeats its cause in its own
//! text.

use std::error::Error;

/// The text of `error` and, after `": "`, of each error of its `source` chain.
///
/// Carries only what the errors print: none of the error types of this
/// workspace puts a secret in a text.
#[must_use]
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

#[cfg(test)]
mod tests {
    use std::io;

    use super::chain_text;

    #[derive(Debug, thiserror::Error)]
    #[error("middle level")]
    struct Middle(#[source] io::Error);

    #[derive(Debug, thiserror::Error)]
    #[error("top level")]
    struct Top(#[source] Middle);

    #[test]
    fn an_error_without_a_cause_prints_its_own_text() {
        assert_eq!(chain_text(&io::Error::other("alone")), "alone");
    }

    #[test]
    fn every_level_of_the_chain_prints_once_in_order() {
        let error = Top(Middle(io::Error::other("root cause")));
        assert_eq!(chain_text(&error), "top level: middle level: root cause");
    }
}
