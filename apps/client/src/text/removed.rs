// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the app of a removed device, of the deletion of its data, and of
//! the gate when the state of this device cannot be read.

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

/// The deletion of the account data on this device.
pub mod delete {
    use crate::text::key::group;

    group! {
        OFFER_TITLE = "removed-delete-offer-title";
        OFFER_TEXT = "removed-delete-offer-text";
        ACTION = "removed-delete-action";
        TITLE = "removed-delete-title";
        BODY = "removed-delete-body";
        COPY_TEXT = "profile-remove-copy-text";
        NOTE = "removed-delete-note";
        KEEP = "removed-delete-keep";
        BUSY_TITLE = "removed-delete-busy-title";
        BUSY_TEXT = "removed-delete-busy-text";
        REFUSED_TITLE = "removed-delete-refused-title";
        REFUSED_TEXT = "removed-delete-refused-text";
        WRONG_PASSWORD = "removed-delete-wrong-password";
        LINKING_TEXT = "removed-delete-linking-text";
        PARTIAL_TITLE = "removed-delete-partial-title";
        PARTIAL_TEXT = "removed-delete-partial-text";
        LEFT_TITLE = "removed-delete-left-title";
        LEFT_GONE = "removed-delete-left-gone";
        LEFT_WHAT = "removed-delete-left-what";
        LEFT_ENTRY = "removed-delete-left-entry";
        LEFT_FILE = "removed-delete-left-file";
        LEFT_DAMAGED = "removed-delete-left-damaged";
        DONE = "removed-delete-done";
        LOST_TEXT = "removed-delete-lost-text";
        LOST_BY_HAND = "removed-delete-lost-by-hand";
        LOST_FOLDER = "removed-delete-lost-folder";
    }
}

/// A start that finds the key file with no messages file.
pub mod stopped {
    use crate::text::key::group;

    group! {
        TITLE = "removed-stopped-title";
        TEXT = "removed-stopped-text";
        DELETE = "removed-stopped-delete";
        DONE = "removed-stopped-done";
        LEFT_GONE = "removed-stopped-left-gone";
    }
}

/// A start that finds a key file this version cannot use.
pub mod key_file {
    use crate::text::key::group;

    group! {
        TITLE = "removed-key-file-title";
        TEXT = "removed-key-file-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    reading::ALL,
    state::ALL,
    delete::ALL,
    stopped::ALL,
    key_file::ALL,
];
