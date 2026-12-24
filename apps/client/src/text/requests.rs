// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the message requests: the entry in the side column, the list,
//! one request, the comparison of its number, and the accept and the deletion.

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
        EMPTY_TITLE = "requests-empty-title";
        EMPTY_TEXT = "requests-empty-text";
        DELETE_ALL = "requests-delete-all";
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

/// The texts of deleting one request, or all of them.
pub mod delete {
    use crate::text::key::group;

    group! {
        TITLE = "requests-delete-title";
        BODY = "requests-delete-body";
        ALL_TITLE(Counted) = "requests-delete-all-title";
        ALL_BODY(Counted) = "requests-delete-all-body";
        DELETED = "requests-deleted";
        DELETED_ALL = "requests-deleted-all";
        REST_TITLE(Counted) = "requests-delete-rest-title";
        REST_TEXT(Counted) = "requests-delete-rest-text";
        FAILED_TITLE = "requests-delete-failed-title";
        FAILED_UNREADABLE = "requests-delete-failed-unreadable";
        FAILED_OTHER = "requests-delete-failed-other";
    }
}

/// The texts of the part of the requests that is not built yet.
pub mod not_built {
    use crate::text::key::group;

    group! {
        TEXTS = "requests-not-built-texts";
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
    not_built::ALL,
];
