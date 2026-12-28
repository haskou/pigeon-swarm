// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the page of the own username.

/// The page itself: what it says of the username that is held, and its form.
pub mod page {
    use crate::text::key::group;

    group! {
        TITLE = "username-title";
        INTRO = "username-intro";
        FULL_LABEL = "username-full-label";
        FULL_TEXT = "username-full-text";
        RULE = "username-rule";
        BY_NAME_TEXT = "username-by-name-text";
        CHIP_WAITING = "username-chip-waiting";
        SAVE = "username-save";
        PUBLISH = "username-publish";
        LOADING = "username-loading";
        NOT_READ_TITLE = "username-not-read-title";
    }
}

/// What a screen reader says for the marks of a username.
pub mod spoken {
    use crate::text::key::group;

    group! {
        SPOKEN_HASH = "username-spoken-hash";
        SPOKEN_DOT = "username-spoken-dot";
        SPOKEN_UNDERSCORE = "username-spoken-underscore";
    }
}

/// A change that is sent, and how it ended.
pub mod ends {
    use crate::text::key::group;

    group! {
        SENDING_TITLE = "username-sending-title";
        SENDING_TEXT = "username-sending-text";
        PUBLISHED_TITLE = "username-published-title";
        PUBLISHED_BY_NAME_TEXT(Named) = "username-published-by-name-text";
        PUBLISHED_FULL_TEXT = "username-published-full-text";
        KEEP_TEXT = "username-keep-text";
        RENAMED_TITLE(Named) = "username-renamed-title";
        RENAMED_TEXT = "username-renamed-text";
        WITHDRAWN_TITLE = "username-withdrawn-title";
    }
}

/// The two questions that are asked before a change.
pub mod questions {
    use crate::text::key::group;

    group! {
        WITHDRAW_TITLE(Named) = "username-withdraw-title";
        WITHDRAW_TEXT = "username-withdraw-text";
        WITHDRAW_NOTE = "username-withdraw-note";
        WITHDRAW_KEEP = "username-withdraw-keep";
        WITHDRAW_CONFIRM = "username-withdraw-confirm";
        RENAME_TITLE(Named) = "username-rename-title";
        RENAME_TEXT(Named) = "username-rename-text";
        RENAME_NOTE = "username-rename-note";
        RENAME_CONFIRM = "username-rename-confirm";
    }
}

/// What the page says while the node has not confirmed the username.
pub mod waits {
    use crate::text::key::group;

    group! {
        WAITING_TITLE = "username-waiting-title";
        WAITING_TEXT = "username-waiting-text";
        RENEWING_TITLE = "username-renewing-title";
        RENEWING_TEXT = "username-renewing-text";
        RENEW_REFUSED_TITLE = "username-renew-refused-title";
        RENEW_REFUSED_TEXT = "username-renew-refused-text";
    }
}

/// The rules of a username, as the line under the field, and a change that comes
/// too soon.
pub mod rules {
    use crate::text::key::group;

    group! {
        TOO_SHORT_HELP = "username-too-short-help";
        TOO_LONG_HELP = "username-too-long-help";
        CHARACTER_HELP = "username-character-help";
        FIRST_LETTER_HELP = "username-first-letter-help";
        ENDS_HELP = "username-ends-help";
        SEPARATORS_HELP = "username-separators-help";
        EMAIL_HELP = "username-email-help";
        PHONE_HELP = "username-phone-help";
        RESERVED_HELP = "username-reserved-help";
        TOO_SOON_TITLE = "username-too-soon-title";
        TOO_SOON_TEXT(Counted) = "username-too-soon-text";
    }
}

/// What the node answered to a change it did not take.
pub mod refused {
    use crate::text::key::group;

    group! {
        REFUSED_TITLE = "username-refused-title";
        KEY_FULL_TITLE = "username-key-full-title";
        KEY_FULL_TEXT(Named) = "username-key-full-text";
        CHOOSE_ANOTHER = "username-choose-another";
        ACCOUNT_CAP_TITLE = "username-account-cap-title";
        ACCOUNT_CAP_TEXT = "username-account-cap-text";
        NETWORK_FULL_TITLE = "username-network-full-title";
        NETWORK_FULL_TEXT = "username-network-full-text";
        NODE_LIMIT_TITLE = "username-node-limit-title";
        NODE_LIMIT_TEXT = "username-node-limit-text";
        NOT_ADMITTED_TITLE = "username-not-admitted-title";
        NOT_ADMITTED_TEXT = "username-not-admitted-text";
        NAME_KEPT_TITLE = "username-name-kept-title";
        NAME_KEPT_TEXT(Named) = "username-name-kept-text";
        WITHDRAW_KEPT_TITLE = "username-withdraw-kept-title";
        WITHDRAW_KEPT_TEXT(Named) = "username-withdraw-kept-text";
        TIME_REFUSED_TEXT = "username-time-refused-text";
        NOT_ACCEPTED_TITLE = "username-not-accepted-title";
        NOT_ACCEPTED_TEXT = "username-not-accepted-text";
        NEWER_HELD_TITLE = "username-newer-held-title";
        NEWER_HELD_TEXT = "username-newer-held-text";
        RENAME_STOPPED_TITLE = "username-rename-stopped-title";
        RENAME_STOPPED_TEXT(Named) = "username-rename-stopped-text";
        TAKE_BACK(Named) = "username-take-back";
    }
}

/// The other faults of a read or a change.
pub mod faults {
    use crate::text::key::group;

    group! {
        NONE_TITLE = "username-none-title";
        NONE_TEXT = "username-none-text";
        STORE_TITLE = "username-store-title";
        STORE_TEXT = "username-store-text";
        BUSY_TITLE = "username-busy-title";
        BUSY_TEXT = "username-busy-text";
        UNCLASSIFIED_TITLE = "username-unclassified-title";
        UNCLASSIFIED_TEXT = "username-unclassified-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    page::ALL,
    spoken::ALL,
    ends::ALL,
    questions::ALL,
    waits::ALL,
    rules::ALL,
    refused::ALL,
    faults::ALL,
];
