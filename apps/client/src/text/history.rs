// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the message history: the notice of a full history, deleting the
//! history of one chat, how many messages each chat keeps, and the settings
//! page that holds it.

/// The texts of the notice of a full history and the two ways out.
pub mod full {
    use crate::text::key::group;

    group! {
        SEND_CHAT_TITLE = "history-full-send-chat-title";
        SEND_CHAT_TEXT = "history-full-send-chat-text";
        SEND_DEVICE_TITLE = "history-full-send-device-title";
        SEND_DEVICE_TEXT = "history-full-send-device-text";
        RECEIVED_TEXT = "history-full-received-text";
        ACCEPT_TITLE = "history-full-accept-title";
        ACCEPT_TEXT = "history-full-accept-text";
        ACTION_DELETE_THIS = "history-full-action-delete-this";
        ACTION_DELETE_ANY = "history-full-action-delete-any";
        ACTION_KEEP = "history-full-action-keep";
    }
}

/// The texts of deleting the history of one chat.
pub mod erase {
    use crate::text::key::group;

    group! {
        MENU_TITLE = "history-erase-menu-title";
        MENU_SUB = "history-erase-menu-sub";
        CANCEL = "history-erase-cancel";
        TITLE = "history-erase-title";
        BODY = "history-erase-body";
        NOTE = "history-erase-note";
        CONFIRM = "history-erase-confirm";
        DELETING = "history-erase-deleting";
        FAILED_TITLE = "history-erase-failed-title";
        FAILED_TEXT = "history-erase-failed-text";
        DAMAGED_TEXT = "history-erase-damaged-text";
        DELETED = "history-erase-deleted";
        EMPTY = "history-erase-empty";
        PICK_TITLE = "history-erase-pick-title";
        PICK_BODY = "history-erase-pick-body";
    }
}

/// The texts of how many messages each chat keeps, in the privacy settings.
pub mod keep {
    use crate::text::key::group;

    group! {
        CARD = "history-keep-card";
        INTRO = "history-keep-intro";
        SPACE_TITLE = "history-keep-space-title";
        SPACE_USED(Percent) = "history-keep-space-used";
        SPACE_TEXT = "history-keep-space-text";
        SPACE_LOADING = "history-keep-space-loading";
        SPACE_FAILED = "history-keep-space-failed";
        ALL_TITLE = "history-keep-all-title";
        ALL_TEXT = "history-keep-all-text";
        NEWEST_TITLE = "history-keep-newest-title";
        NEWEST_TEXT = "history-keep-newest-text";
        FIELD = "history-keep-field";
        HELP(Limits) = "history-keep-help";
        RANGE(Limits) = "history-keep-range";
        FREE_NOTE = "history-keep-free-note";
        SAVE = "history-keep-save";
        SAVED(Figured) = "history-keep-saved";
        ALL_SAVED = "history-keep-all-saved";
        FAILED_TITLE = "history-keep-failed-title";
        FAILED_TEXT = "history-keep-failed-text";
        CONFIRM_TITLE(Figured) = "history-keep-confirm-title";
        CONFIRM_BODY = "history-keep-confirm-body";
        CONFIRM_NOTE = "history-keep-confirm-note";
        CONFIRM = "history-keep-confirm";
    }
}

/// The texts of the settings page that holds the message history.
pub mod settings {
    use crate::text::key::group;

    group! {
        MENU_ACCOUNT = "history-settings-menu-account";
        MENU_DEVICES = "history-settings-menu-devices";
        MENU_SECURITY = "history-settings-menu-security";
        MENU_PRIVACY = "history-settings-menu-privacy";
        MENU_NETWORKS = "history-settings-menu-networks";
        MENU_NODE = "history-settings-menu-node";
        BACK = "history-settings-back";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[full::ALL, erase::ALL, keep::ALL, settings::ALL];
