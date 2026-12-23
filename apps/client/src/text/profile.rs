// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the profile: the header of the Account page, the form that
//! edits the display name and the bio, and the parts that are not built.

/// The Account page header and the form that edits the profile.
pub mod page {
    use crate::text::key::group;

    group! {
        LOADING = "profile-loading";
        NOT_READ_TITLE = "profile-not-read-title";
        SAVE_REFUSED_TITLE = "profile-save-refused-title";
        SAVE_REFUSED_TEXT = "profile-save-refused-text";
        SAVE_STORE_TITLE = "profile-save-store-title";
        SAVE_STORE_TEXT = "profile-save-store-text";
        SAVE_BUSY_TITLE = "profile-save-busy-title";
        SAVE_BUSY_TEXT = "profile-save-busy-text";
        SAVE_STALE_TITLE = "profile-save-stale-title";
        SAVE_STALE_TEXT = "profile-save-stale-text";
        SAVE_NODE_REFUSED_TITLE = "profile-save-node-refused-title";
        SAVE_NODE_REFUSED_TEXT = "profile-save-node-refused-text";
        SAVE_UNCLASSIFIED_TITLE = "profile-save-unclassified-title";
        SAVE_UNCLASSIFIED_TEXT = "profile-save-unclassified-text";
        EDIT = "profile-edit";
        EDIT_TITLE = "profile-edit-title";
        EDIT_INTRO = "profile-edit-intro";
        BIO_LABEL = "profile-bio-label";
        SAVE = "profile-save";
        CANCEL = "profile-cancel";
        PICTURE_CHANGE = "profile-picture-change";
        PICTURE_REMOVE = "profile-picture-remove";
        BANNER_CHANGE = "profile-banner-change";
        USERNAME_CHANGE = "profile-username-change";
        DISPLAY_NAME_LIMIT(Figured) = "profile-display-name-limit-help";
        BIO_LIMIT(Figured) = "profile-bio-limit-help";
        NOT_CONFIRMED_TITLE = "profile-not-confirmed-title";
        NOT_CONFIRMED_TEXT = "profile-not-confirmed-text";
    }
}

/// What each marker of the profile says is not built yet.
pub mod not_built {
    use crate::text::key::group;

    group! {
        CHOOSE_PICTURE = "profile-not-built-choose-picture";
        RECEIVED_PICTURE = "profile-not-built-received-picture";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[page::ALL, not_built::ALL];
