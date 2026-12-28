// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the list of saved nodes under the unlock card.

/// The panel, its rows and its notes.
pub mod panel {
    use crate::text::key::group;

    group! {
        TITLE = "signin-nodes-title";
        CHECKING = "signin-nodes-checking";
        CHECKED = "signin-nodes-checked";
        CHIP_CHECKING = "signin-node-chip-checking";
        CHIP_UP = "signin-node-chip-up";
        CHIP_DOWN = "signin-node-chip-down";
        CHIP_WRONG = "signin-node-chip-wrong";
        SAVED_ID(Ended) = "signin-node-saved-id";
        WRONG_NOTE = "signin-nodes-wrong-note";
        DOWN_NOTE = "signin-nodes-down-note";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[panel::ALL];
