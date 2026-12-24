// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of a node that does not have the account.

/// The question to the node, the refusal, the question to the person and the
/// notices.
pub mod account {
    use crate::text::key::group;

    group! {
        ASKING = "node-account-asking";
        REFUSED_TITLE = "node-account-refused-title";
        REFUSED_TEXT = "node-account-refused-text";
        QUESTION_TITLE = "node-account-question-title";
        QUESTION_NOT_WORKING = "node-account-question-not-working";
        QUESTION_NOT_KNOWN = "node-account-question-not-known";
        QUESTION_NEITHER = "node-account-question-neither";
        QUESTION_TEXT = "node-account-question-text";
        QUESTION_MORE = "node-account-question-more";
        QUESTION_BOX = "node-account-question-box";
        QUESTION_USE = "node-account-question-use";
        UNCHECKED_TITLE = "node-account-unchecked-title";
        UNCHECKED_TEXT = "node-account-unchecked-text";
        MISSING_TITLE = "node-account-missing-title";
        MISSING_TEXT = "node-account-missing-text";
        CLOSED_TITLE = "node-account-closed-title";
        CLOSED_TEXT = "node-account-closed-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[account::ALL];
