// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the shell: the screens after the first run.

/// The left bar.
pub mod bar {
    use crate::text::key::group;

    group! {
        HOME = "shell-bar-home";
    }
}

/// The home.
pub mod home {
    use crate::text::key::group;

    group! {
        QUIET_TITLE = "shell-home-quiet-title";
        QUIET_BODY = "shell-home-quiet-body";
        ADD_CONTACT = "shell-home-add-contact";
        SHARE_INVITE = "shell-home-share-invite";
        PUBLISH_USERNAME = "shell-home-publish-username";
        NOT_PUBLISHED_TITLE = "shell-home-not-published-title";
        NOT_PUBLISHED_TEXT = "shell-home-not-published-text";
    }
}

/// The side column and the user bar.
pub mod side {
    use crate::text::key::group;

    group! {
        DIRECT_MESSAGES = "shell-side-direct-messages";
        NEW_MESSAGE = "shell-side-new-message";
        NO_CHATS = "shell-side-no-chats";
        USER_SETTINGS = "shell-side-user-settings";
        USER_MENU_LABEL = "shell-user-menu-label";
        USER_MENU_LOCK = "shell-user-menu-lock";
        NO_OWN_NAME = "shell-side-no-own-name";
        CHATS_FAULT = "shell-side-chats-fault";
        CONTACTS_FAULT = "shell-side-contacts-fault";
        SHOW_MORE_CONTACTS = "shell-side-show-more-contacts";
        LOADING_MORE_CONTACTS = "shell-side-loading-more-contacts";
        UNREADABLE(Counted) = "shell-side-unreadable";
        UNREADABLE_CHATS(Counted) = "shell-side-unreadable-chats";
    }
}

/// The page while the account closes after a lock.
pub mod locking {
    use crate::text::key::group;

    group! {
        TITLE = "shell-locking-title";
        TEXT = "shell-locking-text";
    }
}

/// The state of the link to the node, in the user bar.
pub mod link {
    use crate::text::key::group;

    group! {
        CONNECTING = "shell-link-connecting";
        NOT_CONNECTED = "shell-link-not-connected";
        CONNECTED = "shell-link-connected";
        PARTLY = "shell-link-partly";
        UNREACHABLE = "shell-link-unreachable";
        DEVICE_REMOVED = "shell-link-device-removed";
        CLOSED = "shell-link-closed";
    }
}

/// Notices shown by more than one screen of the shell.
pub mod notice {
    use crate::text::key::group;

    group! {
        OPEN_NOT_OPEN_TITLE = "shell-notice-open-not-open-title";
        OPEN_NOT_OPEN_TEXT = "shell-notice-open-not-open-text";
        OPEN_UNREACHABLE_TITLE = "shell-notice-open-unreachable-title";
        OPEN_UNREACHABLE_TEXT = "shell-notice-open-unreachable-text";
        OPEN_REFUSED_TITLE = "shell-notice-open-refused-title";
        PARTLY_TITLE = "shell-notice-partly-title";
        PARTLY_TEXT = "shell-notice-partly-text";
        TRY_AGAIN_TEXT = "shell-notice-try-again-text";
        OPEN_DEVICE_REMOVED_TITLE = "shell-notice-open-device-removed-title";
        OPEN_DEVICE_REMOVED_TEXT = "shell-notice-open-device-removed-text";
        CLOSED_TITLE = "shell-notice-closed-title";
        START_AGAIN_TEXT = "shell-notice-start-again-text";
        CLOSED_DOT_TITLE = "shell-notice-closed-dot-title";
        TRANSPORT_TITLE = "shell-notice-transport-title";
        TRANSPORT_TEXT = "shell-notice-transport-text";
        TRY_LATER_TEXT = "shell-notice-try-later-text";
        UNNAMED_TITLE = "shell-notice-unnamed-title";
        UNNAMED_TEXT = "shell-notice-unnamed-text";
    }
}

/// What each marker of the shell says is not built yet.
pub mod not_built {
    use crate::text::key::group;

    group! {
        SETTINGS_PAGES = "shell-not-built-settings-pages";
        UNREADABLE_RESET = "shell-not-built-unreadable-reset";
        SCAN = "shell-not-built-scan";
        KEYS_DEVICES = "shell-not-built-keys-devices";
        BLOCK = "shell-not-built-block";
        NODES_FILE = "shell-not-built-nodes-file";
        NODES_ADMIN = "shell-not-built-nodes-admin";
        NODES_CLOSED = "shell-not-built-nodes-closed";
        LINK_DEVICE = "shell-not-built-link-device";
        REMOVE_DEVICE = "shell-not-built-remove-device";
    }
}

/// The add flow and the own contact card.
pub mod add {
    use crate::text::key::group;

    group! {
        TITLE = "shell-add-title";
        WAY_USERNAME = "shell-add-way-username";
        WAY_CARD = "shell-add-way-card";
        WAYS = "shell-add-ways";
        SEARCH_LABEL = "shell-add-search-label";
        SEARCH = "shell-add-search";
        SEARCHING = "shell-add-searching";
        NOT_FOUND = "shell-add-not-found";
        NOT_UNIQUE_TITLE = "shell-add-not-unique-title";
        NOT_UNIQUE = "shell-add-not-unique";
        RESULT_LINE(Counted) = "shell-add-result-line";
        FIND_FORMAT_HELP = "shell-add-find-format-help";
        FIND_SUFFIX_HELP = "shell-add-find-suffix-help";
        FIND_NOT_COMPLETE_TITLE = "shell-add-find-not-complete-title";
        FIND_REFUSED_TITLE = "shell-add-find-refused-title";
        CARD_LABEL = "shell-add-card-label";
        CARD_HELP = "shell-add-card-help";
        READ_CARD = "shell-add-read-card";
        PASTE_WHOLE = "shell-add-paste-whole";
        CARD_FOR = "shell-add-card-for";
        CARD_NODES_TITLE = "shell-add-card-nodes-title";
        CARD_NODES_TEXT = "shell-add-card-nodes-text";
        PERSON_NODE = "shell-add-person-node";
        ADD_CARD = "shell-add-add-card";
        ADDING = "shell-add-adding";
        NODES_CHANGED = "shell-add-nodes-changed";
        NODES_OWN = "shell-add-nodes-own";
        PASTE_NOT_A_CARD = "shell-add-paste-not-a-card";
        PASTE_TOO_LARGE = "shell-add-paste-too-large";
        PASTE_TRUNCATED = "shell-add-paste-truncated";
        PASTE_UNKNOWN_VERSION = "shell-add-paste-unknown-version";
        PASTE_INVALID_COUNT = "shell-add-paste-invalid-count";
        PASTE_UNUSABLE = "shell-add-paste-unusable";
        PASTE_TRAILING_BYTES = "shell-add-paste-trailing-bytes";
        PASTE_CLOSED = "shell-add-paste-closed";
        ADD_RECORDS_TITLE = "shell-add-records-title";
        ADD_RECORDS_TEXT = "shell-add-records-text";
        ADD_OWN_TITLE = "shell-add-own-title";
        ADD_OWN_TEXT = "shell-add-own-text";
        ADD_GONE_TITLE = "shell-add-gone-title";
        ADD_GONE_TEXT = "shell-add-gone-text";
        ADD_REFUSED_TITLE = "shell-add-refused-title";
        ADD_DEVICE_REMOVED_TITLE = "shell-add-device-removed-title";
        ADD_STORE_TITLE = "shell-add-store-title";
        ADD_STORE_TEXT = "shell-add-store-text";
        ADD_NOT_KNOWN_TITLE = "shell-add-not-known-title";
        ADD_NOT_KNOWN_TEXT = "shell-add-not-known-text";
        ADD_REQUEST_TITLE = "shell-add-request-title";
        ADD_REQUEST_TEXT = "shell-add-request-text";
        ADD_HISTORY_TITLE = "shell-add-history-title";
        ADD_HISTORY_TEXT = "shell-add-history-text";
        ADD_UNCLASSIFIED_TITLE = "shell-add-unclassified-title";
        ADD_KEYS_COMPARE_TEXT = "shell-add-keys-compare-text";
        ADD_KEYS_TEXT = "shell-add-keys-text";
        ADD_KEYS_FIRST_TEXT = "shell-add-keys-first-text";
        COMPARE_INTRO = "shell-add-compare-intro";
        COMPARE_MISMATCH_TEXT = "shell-add-compare-mismatch-text";
        COMPARE_MATCHED = "shell-add-compare-matched";
        COMPARE_CHANGED_TITLE = "shell-add-compare-changed-title";
        COMPARE_CHANGED_TEXT = "shell-add-compare-changed-text";
        ADD_ADDRESS_TEXT = "shell-add-address-text";
        YOUR_CARD = "shell-add-your-card";
        CARD_LOADING = "shell-add-card-loading";
        COPY_HINT = "shell-add-copy-hint";
        COPY_HINT_MAC = "shell-add-copy-hint-mac";
        COPIED = "shell-add-copied";
        QR_LABEL = "shell-add-qr-label";
        QR_UNAVAILABLE = "shell-add-qr-unavailable";
        SCAN = "shell-add-scan";
        CARD_NOT_OPEN_TITLE = "shell-add-card-not-open-title";
        CARD_REFUSED_TITLE = "shell-add-card-refused-title";
        CARD_KEYS_TITLE = "shell-add-card-keys-title";
        CARD_UNCLASSIFIED_TITLE = "shell-add-card-unclassified-title";
    }
}

/// The lines of a conversation about the devices of its contact.
pub mod contact_devices {
    use crate::text::key::group;

    group! {
        REMOVED(Counted) = "shell-chat-device-removed";
        REMOVED_TEXT(Counted) = "shell-chat-device-removed-text";
        REMOVED_SEEN(Counted) = "shell-chat-device-removed-seen";
        ADDED(Counted) = "shell-chat-device-added";
        ADDED_SEEN(Counted) = "shell-chat-device-added-seen";
        CLOSE = "shell-chat-device-close";
        CLOSE_FAILED = "shell-chat-device-close-failed";
        UNREAD = "shell-chat-device-unread";
    }
}

/// A conversation.
pub mod chat {
    use crate::text::key::group;

    group! {
        CHAT_DETAILS = "shell-chat-details";
        SHOW_OLDER = "shell-chat-show-older";
        LOADING = "shell-chat-loading";
        LOADING_OLDER = "shell-chat-loading-older";
        CUT_TEXT = "shell-chat-cut-text";
        CUT_MORE = "shell-chat-cut-more";
        CUT_SPOKEN_MORE = "shell-chat-cut-spoken-more";
        CUT_SPOKEN_ALL = "shell-chat-cut-spoken-all";
        SPOKEN_NEW = "shell-chat-spoken-new";
        NEW_COUNT(Counted) = "shell-chats-new-count";
        NEW_MANY = "shell-chats-new-many";
        NEW_CAP = "shell-chats-new-cap";
        NEW_LINE(Counted) = "shell-chat-new-line";
        NEWEST = "shell-chat-newest";
        PRIVATE = "shell-chat-private";
        SEND = "shell-chat-send";
        PLACEHOLDER = "shell-chat-placeholder";
        COMPOSER_OFF = "shell-chat-composer-off";
        COMPARE_NUMBER = "shell-chat-compare-number";
        NOT_SAVED = "shell-chat-not-saved";
        OTHER_DEVICES = "shell-chat-other-devices";
        WAITING = "shell-chat-waiting";
        WAITING_SHORT = "shell-chats-waiting";
        WAITING_ANSWER = "shell-chat-waiting-answer";
        SAME_TEXT_BELOW = "shell-chat-same-text-below";
        PAUSED = "shell-chat-paused";
        PAUSED_SHORT = "shell-chats-paused";
        PARTLY_PAUSED = "shell-chat-partly-paused";
        PARTLY_PAUSED_SHORT = "shell-chats-partly-paused";
        PARTLY_WAITING_SHORT = "shell-chats-partly-waiting";
        PARTLY_NO_ANSWER_SHORT = "shell-chats-partly-no-answer";
        PARTLY_LOST_SHORT = "shell-chats-partly-lost";
        NO_ANSWER_SHORT = "shell-chats-no-answer";
        NOT_KNOWN_SHORT = "shell-chats-not-known";
        NOT_DELIVERED_SHORT = "shell-chats-not-delivered";
        UNSENT_SHORT = "shell-chats-unsent";
        UNSENT_BESIDE = "shell-chats-unsent-beside";
        OTHER_NOT_SAVED = "shell-chats-other-not-saved";
        PARTLY_WAITING = "shell-chat-partly-waiting";
        PARTLY_NO_ANSWER = "shell-chat-partly-no-answer";
        PARTLY_LOST = "shell-chat-partly-lost";
        PARTLY_LOST_MORE = "shell-chat-partly-lost-more";
        NO_ANSWER = "shell-chat-no-answer";
        NOT_KNOWN = "shell-chat-not-known";
        NOT_KNOWN_ABOVE = "shell-chat-not-known-above";
        SENT = "shell-chat-sent";
        SENDING = "shell-chat-sending";
        NOT_DELIVERED = "shell-chat-not-delivered";
        WHY_EXPIRED = "shell-chat-why-expired";
        WHY_CONTACT_GONE = "shell-chat-why-contact-gone";
        WHY_ACCOUNT_SEALED = "shell-chat-why-account-sealed";
        WHY_HISTORY_GONE = "shell-chat-why-history-gone";
        DAMAGED_TITLE = "shell-chat-damaged-title";
        DAMAGED_TEXT = "shell-chat-damaged-text";
        HISTORY_UNREADABLE_TITLE = "shell-chat-history-unreadable-title";
        HISTORY_UNREADABLE_TEXT = "shell-chat-history-unreadable-text";
        HELD_NOTE_TITLE = "shell-chat-held-note-title";
        HELD_NOTE_TEXT = "shell-chat-held-note-text";
        HELD_EMPTY = "shell-chat-held-empty";
        SEND_NOT_SENT_TITLE = "shell-chat-send-not-sent-title";
        UNSENT_TEXT = "shell-chat-unsent-text";
        UNSENT_DELETE = "shell-chat-unsent-delete";
        UNSENT_FULL_TEXT = "shell-chat-unsent-full-text";
        UNSENT_UNREADABLE(Counted) = "shell-chat-unsent-unreadable";
        SEND_NOT_SENT_TEXT = "shell-chat-send-not-sent-text";
        SEND_NOT_SAVED_TITLE = "shell-chat-send-not-saved-title";
        SEND_NOT_SAVED_TEXT = "shell-chat-send-not-saved-text";
        SEND_UNREACHABLE_TEXT = "shell-chat-send-unreachable-text";
        SEND_REFUSED_TEXT = "shell-chat-send-refused-text";
        SEND_OUTBOX_FULL_TITLE = "shell-chat-send-outbox-full-title";
        SEND_OUTBOX_FULL_TEXT = "shell-chat-send-outbox-full-text";
        SEND_UNCONFIRMED_TITLE = "shell-chat-send-unconfirmed-title";
        SEND_RECORDS_TITLE = "shell-chat-send-records-title";
        NOTHING_WAS_SENT = "shell-chat-nothing-was-sent";
        SEND_OWN_TITLE = "shell-chat-send-own-title";
        SEND_DEVICE_REMOVED_TITLE = "shell-chat-send-device-removed-title";
        SEND_DEVICE_REMOVED_TEXT = "shell-chat-send-device-removed-text";
        SEND_PAUSED_TITLE = "shell-chat-send-paused-title";
        SEND_PAUSED_TEXT = "shell-chat-send-paused-text";
        SEND_KEYS_CHANGED_TITLE = "shell-chat-send-keys-changed-title";
        SEND_KEYS_CHANGED_TEXT = "shell-chat-send-keys-changed-text";
        SEND_NO_INBOX_TEXT = "shell-chat-send-no-inbox-text";
        SEND_NOT_ACCEPTED_TITLE = "shell-chat-send-not-accepted-title";
        SEND_NOT_ACCEPTED_TEXT = "shell-chat-send-not-accepted-text";
        SEND_NOT_A_CONTACT_TEXT = "shell-chat-send-not-a-contact-text";
        SEND_NO_DEVICE_TEXT = "shell-chat-send-no-device-text";
        SEND_STORE_FAILED_TEXT = "shell-chat-send-store-failed-text";
        SEND_TOO_LONG_TITLE = "shell-chat-send-too-long-title";
        SEND_TOO_LONG_TEXT = "shell-chat-send-too-long-text";
        SEND_TOO_LONG_BY(Counted) = "shell-chat-send-too-long-by";
        SEND_EMPTY_TITLE = "shell-chat-send-empty-title";
        SEND_EMPTY_TEXT = "shell-chat-send-empty-text";
        SEND_BUSY_TITLE = "shell-chat-send-busy-title";
        SEND_BUSY_TEXT = "shell-chat-send-busy-text";
        SEND_NOT_KNOWN_TITLE = "shell-chat-send-not-known-title";
        SEND_NOT_KNOWN_TEXT = "shell-chat-send-not-known-text";
    }
}

/// The name of another person in a dialog, beside the account number, and that
/// another account has a name like it.
pub mod name {
    use crate::text::key::group;

    group! {
        SHOWN_AS = "shell-name-shown-as";
        ASK = "shell-name-ask";
        SHARED_TITLE = "shell-name-shared-title";
        LATE_TITLE = "shell-name-late-title";
        CHAT_LINE = "shell-name-chat-line";
    }
}

/// The trust in a contact: the card of a contact just added, the details and
/// the comparison of the number.
pub mod trust {
    use crate::text::key::group;

    group! {
        NUMBER_WITH = "shell-trust-number-with";
        SAME_NUMBER = "shell-trust-same-number";
        SEND_MESSAGE = "shell-trust-send-message";
        CHIP_VERIFIED = "shell-trust-chip-verified";
        CHIP_NOT_VERIFIED = "shell-trust-chip-not-verified";
        CHIP_KEYS_CHANGED = "shell-trust-chip-keys-changed";
        CHIP_NOT_OFFICIAL = "shell-trust-chip-not-official";
        VERDICT_VERIFIED = "shell-trust-verdict-verified";
        VERDICT_NOT_VERIFIED = "shell-trust-verdict-not-verified";
        KEYS_CHANGED_TITLE = "shell-trust-keys-changed-title";
        KEYS_CHANGED_VERIFIED_TEXT = "shell-trust-keys-changed-verified-text";
        KEYS_CHANGED_NOT_VERIFIED_TEXT = "shell-trust-keys-changed-not-verified-text";
        KEYS_CHANGED_CANNOT_WAIT_TEXT = "shell-trust-keys-changed-cannot-wait-text";
        HOLD_BAR_TEXT = "shell-trust-hold-bar-text";
        COMPARE_ROW_VERIFY = "shell-trust-compare-row-verify";
        COMPARE_ROW_VERIFY_LINE = "shell-trust-compare-row-verify-line";
        COMPARE_ROW_SAFETY_NUMBER = "shell-trust-compare-row-safety-number";
        COMPARE_ROW_COMPARED_LINE = "shell-trust-compare-row-compared-line";
        COMPARE_ROW_AGAIN = "shell-trust-compare-row-again";
        KEYS_DEVICES = "shell-trust-keys-devices";
        BLOCK = "shell-trust-block";
        BLOCK_LINE = "shell-trust-block-line";
        DELETE_LINE = "shell-trust-delete-line";
        COMPARE_TITLE = "shell-trust-compare-title";
        COMPARE_INTRO = "shell-trust-compare-intro";
        YOUR_SCREEN = "shell-trust-your-screen";
        WHERE_TITLE = "shell-trust-where-title";
        WHERE_TEXT = "shell-trust-where-text";
        WHERE_SEEN_AS = "shell-trust-where-seen-as";
        NUMBER_FIELD = "shell-trust-number-field";
        NUMBER_HELP = "shell-trust-number-help";
        COMPARE = "shell-trust-compare";
        NOT_NOW = "shell-trust-not-now";
        NUMBER_LOADING = "shell-trust-number-loading";
        VERIFIED_DONE = "shell-trust-verified-done";
        MISMATCH_TITLE = "shell-trust-mismatch-title";
        MISMATCH_TEXT = "shell-trust-mismatch-text";
        NOT_A_CONTACT_TITLE = "shell-trust-not-a-contact-title";
        NOT_A_CONTACT_TEXT = "shell-trust-not-a-contact-text";
        RETRY_TITLE = "shell-trust-retry-title";
        RETRY_TEXT = "shell-trust-retry-text";
        NOT_CHANGED_TITLE = "shell-trust-not-changed-title";
        NOT_CHANGED_TEXT = "shell-trust-not-changed-text";
        NUMBER_UNCLASSIFIED_TITLE = "shell-trust-number-unclassified-title";
    }
}

/// Deleting a contact: the confirmation and why a deletion failed.
pub mod delete {
    use crate::text::key::group;

    group! {
        TITLE = "shell-delete-title";
        BODY = "shell-delete-body";
        CANCEL = "shell-delete-cancel";
        CONFIRM = "shell-delete-confirm";
        FAILED_TITLE = "shell-delete-failed-title";
        FAILED_TEXT = "shell-delete-failed-text";
        NOT_A_CONTACT_TEXT = "shell-delete-not-a-contact-text";
    }
}

/// The alias of a contact: the dialog and why an alias was not saved.
pub mod alias {
    use crate::text::key::group;

    group! {
        SET = "shell-alias-set";
        SET_LINE = "shell-alias-set-line";
        REMOVE = "shell-alias-remove";
        REMOVE_LINE = "shell-alias-remove-line";
        FIELD = "shell-alias-field";
        HELP = "shell-alias-help";
        CHOSEN_LINE = "shell-alias-chosen-line";
        CANCEL = "shell-alias-cancel";
        SAVE = "shell-alias-save";
        SAVING = "shell-alias-saving";
        EMPTY_HELP = "shell-alias-empty-help";
        TOO_LONG_HELP = "shell-alias-too-long-help";
        CONTROL_HELP = "shell-alias-control-help";
        FAILED_TITLE = "shell-alias-failed-title";
        FAILED_TEXT = "shell-alias-failed-text";
        REMOVE_FAILED_TITLE = "shell-alias-remove-failed-title";
        NOT_A_CONTACT_TEXT = "shell-alias-not-a-contact-text";
    }
}

/// The time of a message.
pub mod time {
    use crate::text::key::group;

    group! {
        CLOCK(Clock) = "shell-time-clock";
        DAY(Day) = "shell-time-day";
        YESTERDAY = "shell-time-yesterday";
        WEEKDAY_SHORT(Weekday) = "shell-time-weekday-short";
        DATE_SHORT(MonthDay) = "shell-time-date-short";
        DATE_YEAR_SHORT(Date) = "shell-time-date-year-short";
    }
}

/// The language page of the settings.
pub mod language {
    use crate::text::key::group;

    group! {
        MENU_HEADING = "language-menu-heading";
        MENU_LANGUAGE = "language-menu-language";
        PAGE_TITLE = "language-page-title";
        INTRO = "language-intro";
        CARD = "language-card";
        ENGLISH_TITLE = "language-english-title";
        ENGLISH_TEXT = "language-english-text";
        SPANISH_TITLE = "language-spanish-title";
        SPANISH_TEXT = "language-spanish-text";
        START = "language-start";
        DEVICE = "language-device";
        NOT_TRANSLATED = "language-not-translated";
        SAVED_ENGLISH = "language-saved-english";
        SAVED_SPANISH = "language-saved-spanish";
        FAILED_TITLE = "language-failed-title";
        FAILED_TEXT = "language-failed-text";
    }
}

/// The Nodes page of the settings.
pub mod nodes {
    use crate::text::key::group;

    group! {
        TITLE = "shell-nodes-title";
        INTRO = "shell-nodes-intro";
        ENTRY_TITLE = "shell-nodes-entry-title";
        CHIP_ANSWERED = "shell-nodes-chip-answered";
        CHIP_CHECKING = "shell-nodes-chip-checking";
        CHIP_NOT_ANSWERING = "shell-nodes-chip-not-answering";
        CHIP_DIFFERENT = "shell-nodes-chip-different";
        NO_NODE = "shell-nodes-no-node";
        UNREADABLE_TITLE = "shell-nodes-unreadable-title";
        UNREADABLE_TEXT = "shell-nodes-unreadable-text";
        SAVED_ID = "shell-nodes-saved-id";
        ANSWERED_ID = "shell-nodes-answered-id";
        NEW_ID = "shell-nodes-new-id";
        COPY_SAVED_ID = "shell-nodes-copy-saved-id";
        COPY_ANSWERED_ID = "shell-nodes-copy-answered-id";
        COPY_NEW_ID = "shell-nodes-copy-new-id";
        USE_ANOTHER = "shell-nodes-use-another";
        OTHERS_TITLE = "shell-nodes-others-title";
        OTHERS_NONE = "shell-nodes-others-none";
        KEEP = "shell-nodes-keep";
        SWITCHING_TITLE = "shell-nodes-switching-title";
        SWITCHING_TEXT = "shell-nodes-switching-text";
        SAVED_TITLE = "shell-nodes-saved-title";
        SAVED_TEXT = "shell-nodes-saved-text";
        SAVED_SAME_TEXT = "shell-nodes-saved-same-text";
        CHANGE_INTRO = "shell-nodes-change-intro";
        NEW_TITLE = "shell-nodes-new-title";
        BOX_HELP = "shell-nodes-box-help";
        BOX_HELP_EMPTY = "shell-nodes-box-help-empty";
        BOX_HELP_FULL = "shell-nodes-box-help-full";
        CHECK = "shell-nodes-check";
        CHECK_AGAIN = "shell-nodes-check-again";
        STAYING_TITLE = "shell-nodes-staying-title";
        STAYING_TEXT = "shell-nodes-staying-text";
        CHECKING_TITLE = "shell-nodes-checking-title";
        CHECKING_TEXT = "shell-nodes-checking-text";
        SAVE = "shell-nodes-save";
        OLD_MESSAGES_TITLE = "shell-nodes-old-messages-title";
        OLD_MESSAGES_TEXT = "shell-nodes-old-messages-text";
        DIFFERENT_TITLE = "shell-nodes-different-title";
        DIFFERENT_TEXT = "shell-nodes-different-text";
        BANNER_TITLE(Named) = "shell-nodes-banner-title";
        BANNER_TEXT = "shell-nodes-banner-text";
        USE_NEW = "shell-nodes-use-new";
        USE_NEW_TITLE = "shell-nodes-use-new-title";
        USE_NEW_TEXT = "shell-nodes-use-new-text";
        USE_NEW_CONFIRM(Named) = "shell-nodes-use-new-confirm";
        KEEP_SAVED = "shell-nodes-keep-saved";
        CANCEL = "shell-nodes-cancel";
        LISTED_TITLE = "shell-nodes-listed-title";
        LISTED_TEXT = "shell-nodes-listed-text";
        LISTED_LOCKED = "shell-nodes-listed-locked";
        REMOVE = "shell-nodes-remove";
        REMOVE_NAMED(Named) = "shell-nodes-remove-named";
        REMOVE_TITLE = "shell-nodes-remove-title";
        REMOVE_TEXT = "shell-nodes-remove-text";
        REMOVE_SEEN = "shell-nodes-remove-seen";
        REMOVE_AGAIN = "shell-nodes-remove-again";
        REMOVE_KEEP = "shell-nodes-remove-keep";
        REMOVED_TITLE = "shell-nodes-removed-title";
        REMOVED_TEXT(Named) = "shell-nodes-removed-text";
        NOT_REMOVED_TITLE = "shell-nodes-not-removed-title";
        NOT_REMOVED_TEXT = "shell-nodes-not-removed-text";
        NOT_REMOVED_REFUSED_TEXT = "shell-nodes-not-removed-refused-text";
        FULL_TITLE = "shell-nodes-full-title";
        FULL_TEXT = "shell-nodes-full-text";
        FULL_LOCKED = "shell-nodes-full-locked";
    }
}

/// The account page of the settings.
pub mod account {
    use crate::text::key::group;

    group! {
        HANDLE_LABEL = "shell-account-handle-label";
        HANDLE_NONE = "shell-account-handle-none";
        HANDLE_BY_NAME = "shell-account-handle-by-name";
        HANDLE_FULL_ONLY = "shell-account-handle-full-only";
        HANDLE_WITHDRAWN = "shell-account-handle-withdrawn";
        NUMBER_MISSING = "shell-account-number-missing";
    }
}

/// The card of the privacy page with the switch of the last messages in the chat
/// list. The words of the switch are those of [`crate::text::requests::setting`].
pub mod previews {
    use crate::text::key::group;

    group! {
        CARD = "shell-previews-card";
        TITLE = "shell-previews-title";
        TEXT = "shell-previews-text";
        STATE = "shell-previews-state";
    }
}

/// The accessibility page of the settings.
pub mod accessibility {
    use crate::text::key::group;

    group! {
        TITLE = "shell-accessibility-title";
        CARD = "shell-accessibility-card";
        INTRO = "shell-accessibility-intro";
        EACH_TITLE = "shell-accessibility-each-title";
        EACH_TEXT = "shell-accessibility-each-text";
        FIRST_TITLE = "shell-accessibility-first-title";
        FIRST_TEXT = "shell-accessibility-first-text";
        LAST_TITLE = "shell-accessibility-last-title";
        LAST_TEXT = "shell-accessibility-last-text";
        GROUP = "shell-accessibility-group";
        READER = "shell-accessibility-reader";
    }
}

/// The devices page of the settings.
pub mod devices {
    use crate::text::key::group;

    group! {
        INTRO = "shell-devices-intro";
        LOADING = "shell-devices-loading";
        EMPTY = "shell-devices-empty";
        THIS_DEVICE = "shell-devices-this-device";
        FINGERPRINT = "shell-devices-fingerprint";
        STATE_STANDBY = "shell-devices-state-standby";
        STATE_REVOKED = "shell-devices-state-revoked";
        STATE_REMOVED = "shell-devices-state-removed";
        REMOVE_HERE = "shell-devices-remove-here";
        REMOVE = "shell-devices-remove";
        LINK = "shell-devices-link";
        REMOVAL_NO_ANSWER = "shell-devices-removal-no-answer";
        REMOVAL_REFUSED = "shell-devices-removal-refused";
        REMOVAL_MESSAGES = "shell-devices-removal-messages";
        REMOVAL_LOCAL = "shell-devices-removal-local";
        NOT_READ_TITLE = "shell-devices-not-read-title";
        STORE_TEXT = "shell-devices-store-text";
    }
}

/// The name of an own device: the row, the dialog, and why a name was not saved
/// or not removed.
pub mod device_name {
    use crate::text::key::group;

    group! {
        STAYS = "shell-device-name-stays";
        GIVE = "shell-device-name-give";
        CHANGE = "shell-device-name-change";
        REMOVE = "shell-device-name-remove";
        TITLE = "shell-device-name-title";
        FIELD = "shell-device-name-field";
        SAVING = "shell-device-name-saving";
        EMPTY_HELP = "shell-device-name-empty-help";
        TOO_LONG_HELP = "shell-device-name-too-long-help";
        CONTROL_HELP = "shell-device-name-control-help";
        FAILED_TITLE = "shell-device-name-failed-title";
        FAILED_TEXT = "shell-device-name-failed-text";
        REMOVE_FAILED_TITLE = "shell-device-name-remove-failed-title";
        NOT_LISTED_TEXT = "shell-device-name-not-listed-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    bar::ALL,
    home::ALL,
    side::ALL,
    locking::ALL,
    link::ALL,
    notice::ALL,
    not_built::ALL,
    add::ALL,
    contact_devices::ALL,
    chat::ALL,
    name::ALL,
    trust::ALL,
    delete::ALL,
    alias::ALL,
    time::ALL,
    language::ALL,
    nodes::ALL,
    account::ALL,
    previews::ALL,
    accessibility::ALL,
    devices::ALL,
    device_name::ALL,
];
