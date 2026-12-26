// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the message requests: the entry in the side column, the list,
//! one request, the comparison of its number, the accept and the deletion, and
//! the setting that refuses strangers.

/// The texts of the entry in the side column.
pub mod entry {
    use crate::text::key::group;

    group! {
        TITLE = "requests-entry";
        NONE = "requests-entry-none";
        COUNT(Counted) = "requests-entry-count";
    }
}

/// The texts of the list of requests.
pub mod list {
    use crate::text::key::group;

    group! {
        INTRO = "requests-intro";
        INTRO_COMPARED = "requests-intro-compared";
        NO_NOTIFY = "requests-no-notify";
        LOADING = "requests-loading";
        FAILED_TITLE = "requests-list-failed-title";
        FAILED_TEXT = "requests-list-failed-text";
        NOT_READABLE(Counted) = "requests-not-readable";
        DELETE_UNREADABLE = "requests-delete-unreadable";
        EMPTY_TITLE = "requests-empty-title";
        EMPTY_TEXT = "requests-empty-text";
        EMPTY_REFUSING = "requests-empty-refusing";
        DELETE_ALL = "requests-delete-all";
        PRIVACY_HINT = "requests-privacy-hint";
        PRIVACY_LINK = "requests-privacy-link";
    }
}

/// The texts of one request.
pub mod request {
    use crate::text::key::group;

    group! {
        NO_NAME = "requests-no-name";
        NAME_NOTE = "requests-name-note";
        ACCOUNT_LABEL = "requests-account-label";
        RECEIVED_TODAY = "requests-received-today";
        RECEIVED_YESTERDAY = "requests-received-yesterday";
        RECEIVED_ON = "requests-received-on";
        NOT_CONFIRMED = "requests-not-confirmed";
        COMPARED = "requests-compared";
        FIRST_MESSAGE = "requests-first-message";
        MESSAGE_NOTE = "requests-message-note";
        MESSAGES_MANY(Counted) = "requests-messages-many";
        MESSAGES_NOTE_MANY = "requests-messages-note-many";
        MESSAGE_NOT_CHECKED = "requests-message-not-checked";
        NO_TEXT = "requests-no-text";
        NOT_KEPT = "requests-not-kept";
        TEXTS_NOT_READ = "requests-texts-not-read";
        MATCHED_TITLE = "requests-matched-title";
        MATCHED_TEXT = "requests-matched-text";
        KEYS_TITLE = "requests-keys-title";
        KEYS_TEXT = "requests-keys-text";
        KEYS_WAIT = "requests-keys-wait";
        ACCEPT = "requests-accept";
        ACCEPT_HINT = "requests-accept-hint";
        DELETE = "requests-delete";
        DELETE_HINT = "requests-delete-hint";
        GONE_TITLE = "requests-gone-title";
        GONE_TEXT = "requests-gone-text";
    }
}

/// The texts of the comparison of the number of a request.
pub mod compare {
    use crate::text::key::group;

    group! {
        TITLE = "requests-compare-title";
        INTRO = "requests-compare-intro";
        NUMBER = "requests-compare-number";
        MISMATCH_TITLE = "requests-compare-mismatch-title";
        MISMATCH_TEXT = "requests-compare-mismatch-text";
        CHANGED_TITLE = "requests-compare-changed-title";
        CHANGED_TEXT = "requests-compare-changed-text";
        NOTHING_TEXT = "requests-compare-nothing-text";
    }
}

/// The texts of accepting a request.
pub mod accept {
    use crate::text::key::group;

    group! {
        TITLE = "requests-accept-title";
        BODY = "requests-accept-body";
        CONFIRM = "requests-accept-confirm";
        ACCEPTING = "requests-accepting";
        ACCEPTED = "requests-accepted";
        ACCEPTED_NO_TEXT = "requests-accepted-no-text";
        ACCEPTED_NO_REPLY = "requests-accepted-no-reply";
        ACCEPTED_REMOVED(Counted) = "requests-accepted-removed";
        FAILED_TITLE = "requests-accept-failed-title";
        FAILED_REFUSED = "requests-accept-failed-refused";
        FAILED_RECORDS = "requests-accept-failed-records";
        FAILED_KEYS = "requests-accept-failed-keys";
        FAILED_OTHER = "requests-accept-failed-other";
    }
}

/// The texts of deleting one request, or many.
pub mod delete {
    use crate::text::key::group;

    group! {
        TITLE = "requests-delete-title";
        BODY = "requests-delete-body";
        ALL_TITLE(Counted) = "requests-delete-all-title";
        ALL_BODY(Counted) = "requests-delete-all-body";
        UNREADABLE_TITLE(Counted) = "requests-delete-unreadable-title";
        UNREADABLE_BODY(Counted) = "requests-delete-unreadable-body";
        DELETED = "requests-deleted";
        DELETED_MANY(Counted) = "requests-deleted-many";
        REST_TITLE(Counted) = "requests-delete-rest-title";
        REST_TEXT(Counted) = "requests-delete-rest-text";
        FAILED_TITLE = "requests-delete-failed-title";
        FAILED_UNREADABLE = "requests-delete-failed-unreadable";
        FAILED_HISTORY = "requests-delete-failed-history";
        FAILED_OTHER = "requests-delete-failed-other";
    }
}

/// The texts of the setting that refuses strangers, on the privacy page.
pub mod setting {
    use crate::text::key::group;

    group! {
        INTRO = "requests-setting-intro";
        CARD = "requests-setting-card";
        TITLE = "requests-setting-title";
        TEXT = "requests-setting-text";
        OFF = "requests-setting-off";
        ON = "requests-setting-on";
        ADDED = "requests-setting-added";
        DROPPED_TOO = "requests-setting-dropped-too";
        LIST = "requests-setting-list";
        DEVICE = "requests-setting-device";
        NOT_BLOCK = "requests-setting-not-block";
        ON_NOTE = "requests-setting-on-note";
        NOT_READ = "requests-setting-not-read";
        NOT_SAVED = "requests-setting-not-saved";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    entry::ALL,
    list::ALL,
    request::ALL,
    compare::ALL,
    accept::ALL,
    delete::ALL,
    setting::ALL,
];
