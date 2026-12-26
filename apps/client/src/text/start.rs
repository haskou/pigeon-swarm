// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the window of a start that was refused.

/// Why the client did not start. The place in a sentence is a path.
pub mod refusal {
    use crate::text::key::group;

    group! {
        IN_USE(Named) = "start-refusal-in-use";
        LOCK_BROKEN(Named) = "start-refusal-lock-broken";
        NOT_PRIVATE(Named) = "start-refusal-not-private";
        ACCESS_NOT_CHECKED(Named) = "start-refusal-access-not-checked";
        SECOND_NAME(Named) = "start-refusal-second-name";
        LEFTOVER(Named) = "start-refusal-leftover";
        LINK_OR_FILE(Named) = "start-refusal-link-or-file";
        NO_ACCESS(Named) = "start-refusal-no-access";
        NO_BASE = "start-refusal-no-base";
        SETTINGS(Named) = "start-refusal-settings";
        SANDBOX = "start-refusal-sandbox";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[refusal::ALL];
