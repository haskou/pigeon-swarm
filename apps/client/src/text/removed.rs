// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the app of a removed device, and of the gate when the state of
//! this device cannot be read.

/// The stored chats, for reading only.
pub mod reading {
    use crate::text::key::group;

    group! {
        BAR = "removed-read-bar";
        STATUS = "removed-read-status";
        PICK = "removed-read-pick";
        NONE_TITLE = "removed-read-none-title";
        NONE_TEXT = "removed-read-none-text";
        REQUESTS = "removed-read-requests";
    }
}

/// The state of this device cannot be read.
pub mod state {
    use crate::text::key::group;

    group! {
        TITLE = "removed-state-title";
        TEXT = "removed-state-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[reading::ALL, state::ALL];
