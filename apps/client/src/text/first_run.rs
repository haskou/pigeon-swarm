// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the first-run screens.

/// Notices shown on more than one screen.
pub mod notice {
    use crate::text::key::group;

    group! {
        PASSWORD_ONLY_BANNER_TITLE = "first-run-notice-password-only-banner-title";
        PASSWORD_ONLY_BANNER_TEXT = "first-run-notice-password-only-banner-text";
        UNKNOWN_PROTECTION_BANNER_TITLE = "first-run-notice-unknown-protection-banner-title";
        UNKNOWN_PROTECTION_BANNER_TEXT = "first-run-notice-unknown-protection-banner-text";
        SYSTEM_LOGIN_TITLE = "first-run-notice-system-login-title";
        SYSTEM_LOGIN_TEXT = "first-run-notice-system-login-text";
        NO_KEY_STORE_NOW_TITLE = "first-run-notice-no-key-store-now-title";
        NO_KEY_STORE_NOW_TEXT = "first-run-notice-no-key-store-now-text";
        KEY_STORE_LOST_TITLE = "first-run-notice-key-store-lost-title";
        KEY_STORE_LOST_TEXT = "first-run-notice-key-store-lost-text";
        TARGET_REFUSED_TITLE = "first-run-notice-target-refused-title";
        TARGET_REFUSED_TEXT = "first-run-notice-target-refused-text";
        OPEN_ELSEWHERE_TITLE = "first-run-notice-open-elsewhere-title";
        OPEN_ELSEWHERE_TEXT = "first-run-notice-open-elsewhere-text";
        FOLDER_TAKEN_TITLE = "first-run-notice-folder-taken-title";
        FOLDER_TAKEN_TEXT = "first-run-notice-folder-taken-text";
        NODE_UNREACHABLE_TITLE = "first-run-notice-node-unreachable-title";
        NODE_UNREACHABLE_TEXT = "first-run-notice-node-unreachable-text";
        SEED_STEP_STARTS_AGAIN_TITLE = "first-run-notice-seed-step-starts-again-title";
        SEED_STEP_STARTS_AGAIN_TEXT = "first-run-notice-seed-step-starts-again-text";
    }
}

/// What each marker says is not built yet.
pub mod not_built {
    use crate::text::key::group;

    group! {
        LINK_DEVICE = "first-run-not-built-link-device";
        NODE_DISCOVERY = "first-run-not-built-node-discovery";
        UNLOCK_OPEN_ON_THIS_SYSTEM = "first-run-not-built-unlock-open-on-this-system";
    }
}

/// The welcome screen.
pub mod welcome {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-welcome-title";
        BODY = "first-run-welcome-body";
        FACT_ENCRYPTED = "first-run-welcome-fact-encrypted";
        FACT_NO_PHONE = "first-run-welcome-fact-no-phone";
        CREATE = "first-run-welcome-create";
        EXISTING = "first-run-welcome-existing";
        INTERRUPTED_TITLE = "first-run-welcome-interrupted-title";
        INTERRUPTED_TEXT = "first-run-welcome-interrupted-text";
        FOLDER_MISSING_TITLE = "first-run-welcome-folder-missing-title";
        FOLDER_MISSING_TEXT = "first-run-welcome-folder-missing-text";
        FOLDER_UNUSABLE_TITLE = "first-run-welcome-folder-unusable-title";
        FOLDER_UNUSABLE_TEXT = "first-run-welcome-folder-unusable-text";
    }
}

/// The page of a folder with a messages file and no key file.
pub mod no_key {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-no-key-title";
        TEXT = "first-run-no-key-text";
        PUT_BACK = "first-run-no-key-put-back";
        NEW_FOLDER = "first-run-no-key-new-folder";
    }
}

/// The unlock screen.
pub mod unlock {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-unlock-title";
        LEAD = "first-run-unlock-lead";
        PASSWORD_LABEL = "first-run-unlock-password-label";
        UNLOCK = "first-run-unlock-unlock";
        FORGOT = "first-run-unlock-forgot";
        RESTORE = "first-run-unlock-restore";
        UNLOCKING = "first-run-unlock-unlocking";
        UNLOCKING_BODY = "first-run-unlock-unlocking-body";
        ANYWAY_TITLE = "first-run-unlock-anyway-title";
        ANYWAY_TEXT = "first-run-unlock-anyway-text";
        ANYWAY_LABEL = "first-run-unlock-anyway-label";
        SPENT_LINE = "first-run-unlock-spent-line";
        IMPROVING = "first-run-unlock-improving";
        IMPROVING_BODY = "first-run-unlock-improving-body";
        WRONG_PASSWORD = "first-run-unlock-wrong-password";
        RETRY = "first-run-unlock-retry";
        TRY_ANYWAY_LABEL = "first-run-unlock-try-anyway-label";
        MEMORY_TITLE = "first-run-unlock-memory-title";
        RETRY_LINE = "first-run-unlock-retry-line";
        TRY_ANYWAY_LINE = "first-run-unlock-try-anyway-line";
        ALLOC_FAILED_TITLE = "first-run-unlock-alloc-failed-title";
        ALLOC_FAILED_TEXT = "first-run-unlock-alloc-failed-text";
        TEMPORARY_TITLE = "first-run-unlock-temporary-title";
        TEMPORARY_TEXT = "first-run-unlock-temporary-text";
        TEMPORARY_SUPPORT = "first-run-unlock-temporary-support";
        ANOTHER_STORE_TITLE = "first-run-unlock-another-store-title";
        ANOTHER_STORE_TEXT = "first-run-unlock-another-store-text";
        ANOTHER_STORE_RETRY_LINE = "first-run-unlock-another-store-retry-line";
        ANOTHER_STORE_GONE_ACTION = "first-run-unlock-another-store-gone-action";
        ANOTHER_STORE_GONE_TITLE = "first-run-unlock-another-store-gone-title";
        ANOTHER_STORE_GONE_TEXT = "first-run-unlock-another-store-gone-text";
        ANOTHER_STORE_GONE_CONFIRM = "first-run-unlock-another-store-gone-confirm";
        ANOTHER_STORE_GONE_CANCEL = "first-run-unlock-another-store-gone-cancel";
        ANOTHER_STORE_GONE_LINE = "first-run-unlock-another-store-gone-line";
        LOST_TITLE = "first-run-unlock-lost-title";
        LOST_NOTICE_TEXT = "first-run-unlock-lost-notice-text";
        LOST_BODY = "first-run-unlock-lost-body";
        LINK = "first-run-unlock-link";
        ADAPTER_FAULT_TITLE = "first-run-unlock-adapter-fault-title";
        ADAPTER_FAULT_TEXT = "first-run-unlock-adapter-fault-text";
        ADAPTER_SUPPORT = "first-run-unlock-adapter-support";
        ANOTHER_BUILD_TITLE = "first-run-unlock-another-build-title";
        ANOTHER_BUILD_TEXT = "first-run-unlock-another-build-text";
        CLOSE_APP_LABEL = "first-run-unlock-close-app-label";
        LOST_NOTICE_TITLE = "first-run-unlock-lost-notice-title";
        MEMORY_SHORT(Memory) = "first-run-unlock-memory-short";
        LOCKED_TITLE = "first-run-unlock-locked-title";
        LOCKED_TEXT = "first-run-unlock-locked-text";
        LOCKED_DRAFT = "first-run-unlock-locked-draft";
        LOCKED_SEND = "first-run-unlock-locked-send";
        REMOVED_TITLE = "first-run-unlock-removed-title";
        REMOVED_TEXT = "first-run-unlock-removed-text";
        CONFIRMED_TITLE = "first-run-unlock-confirmed-title";
        CONFIRMED_TEXT = "first-run-unlock-confirmed-text";
        DAMAGED_TITLE = "first-run-unlock-damaged-title";
        DAMAGED_TEXT = "first-run-unlock-damaged-text";
        NOT_OPENED_TITLE = "first-run-unlock-not-opened-title";
        NOT_OPENED_FILES = "first-run-unlock-not-opened-files";
        NOT_OPENED_MISSING = "first-run-unlock-not-opened-missing";
        NOT_OPENED_SELF_TEST = "first-run-unlock-not-opened-self-test";
        NOT_OPENED_NODE = "first-run-unlock-not-opened-node";
        NOT_OPENED_SESSION = "first-run-unlock-not-opened-session";
        NOT_OPENED_BUSY = "first-run-unlock-not-opened-busy";
        NOT_OPENED_UNKNOWN = "first-run-unlock-not-opened-unknown";
        NOT_HANDED_TITLE = "first-run-unlock-not-handed-title";
        NOT_HANDED_NOT_OPEN = "first-run-unlock-not-handed-not-open";
        NOT_HANDED_NOT_TAKEN = "first-run-unlock-not-handed-not-taken";
    }
}

/// The existing screen.
pub mod existing {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-existing-title";
        BODY = "first-run-existing-body";
        LINK_TITLE = "first-run-existing-link-title";
        LINK_TEXT = "first-run-existing-link-text";
        RESTORE_TITLE = "first-run-existing-restore-title";
        RESTORE_TEXT = "first-run-existing-restore-text";
    }
}

/// The node screen.
pub mod node {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-node-title";
        BODY = "first-run-node-body";
        OPENED_BODY = "first-run-node-opened-body";
        ADDRESS_LABEL = "first-run-node-address-label";
        ADDRESS_PLACEHOLDER = "first-run-node-address-placeholder";
        ADDRESS_HELP = "first-run-node-address-help";
        CONNECT = "first-run-node-connect";
        CHECKING_BUTTON = "first-run-node-checking-button";
        MALFORMED_HELP = "first-run-node-malformed-help";
        NO_PEER_ID_HELP = "first-run-node-no-peer-id-help";
        REACHED_CHIP = "first-run-node-reached-chip";
        FACT_NAME = "first-run-node-fact-name";
        ID_LABEL = "first-run-node-id-label";
        ID_ENDS = "first-run-node-id-ends";
        COPY = "first-run-node-copy";
        COPY_ID = "first-run-node-copy-id";
        COPIED = "first-run-node-copied";
        NOT_COPIED = "first-run-node-not-copied";
        REACHED_TEXT = "first-run-node-reached-text";
        REACHED_BY_ID_TEXT = "first-run-node-reached-by-id-text";
        REACHED_SAVED_TEXT = "first-run-node-reached-saved-text";
        FIRST_TIME = "first-run-node-first-time";
        USE_THIS = "first-run-node-use-this";
        SEE_TITLE = "first-run-node-see-title";
        SEE_TEXT = "first-run-node-see-text";
        SEE_TEXT_ADDRESS = "first-run-node-see-text-address";
        ERROR_NAME_TITLE = "first-run-node-error-name-title";
        ERROR_NAME_TEXT = "first-run-node-error-name-text";
        ERROR_PORT_TITLE = "first-run-node-error-port-title";
        ERROR_PORT_TEXT = "first-run-node-error-port-text";
        ERROR_NO_ADDRESS_TITLE = "first-run-node-error-no-address-title";
        ERROR_NO_ADDRESS_TEXT = "first-run-node-error-no-address-text";
        ERROR_REFUSED_TITLE = "first-run-node-error-refused-title";
        ERROR_REFUSED_TEXT = "first-run-node-error-refused-text";
        ERROR_UNREACHABLE_TITLE = "first-run-node-error-unreachable-title";
        ERROR_UNREACHABLE_TEXT = "first-run-node-error-unreachable-text";
        ERROR_OTHER_ID_TITLE = "first-run-node-error-other-id-title";
        ERROR_OTHER_ID_TEXT = "first-run-node-error-other-id-text";
        ERROR_DESTINATION_TITLE = "first-run-node-error-destination-title";
        ERROR_DESTINATION_TEXT = "first-run-node-error-destination-text";
        ERROR_CONNECTION_TITLE = "first-run-node-error-connection-title";
        ERROR_CONNECTION_TEXT = "first-run-node-error-connection-text";
        CHOOSE_ANOTHER = "first-run-node-choose-another";
        ERROR_NOT_SAVED_TITLE = "first-run-node-error-not-saved-title";
        ERROR_NOT_SAVED_TEXT = "first-run-node-error-not-saved-text";
    }
}

/// The protect screen.
pub mod protect {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-protect-title";
        LEVEL_HARDWARE = "first-run-protect-level-hardware";
        PASSWORD_LABEL = "first-run-protect-password-label";
        PASSWORD_HELP = "first-run-protect-password-help";
        REPEAT_LABEL = "first-run-protect-repeat-label";
        REPEAT_PLACEHOLDER = "first-run-protect-repeat-placeholder";
        USE_PASSWORD_ONLY_INSTEAD = "first-run-protect-use-password-only-instead";
        LOWER_TITLE = "first-run-protect-lower-title";
        LOWER_BODY = "first-run-protect-lower-body";
        LOWER_CANCEL = "first-run-protect-lower-cancel";
        LOWER_CONFIRM = "first-run-protect-lower-confirm";
        MISMATCH_HELP = "first-run-protect-mismatch-help";
        EDGE_SPACE_TITLE = "first-run-protect-edge-space-title";
        EDGE_SPACE_TEXT = "first-run-protect-edge-space-text";
        PASSWORD_SHORT_HELP = "first-run-protect-password-short-help";
        CHARACTER_HELP(Figured) = "first-run-protect-character-help";
        PASSWORD_REFUSED_HELP = "first-run-protect-password-refused-help";
        MEMORY_TITLE = "first-run-protect-memory-title";
        MEMORY_SHORT(Memory) = "first-run-protect-memory-short";
        UNCLASSIFIED_TITLE = "first-run-protect-unclassified-title";
        UNCLASSIFIED_TEXT = "first-run-protect-unclassified-text";
        SHOW_REPEAT = "first-run-protect-show-repeat";
    }
}

/// The seed screen.
pub mod seed {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-seed-title";
        GATE_BODY = "first-run-seed-gate-body";
        GATE_POINT_PRIVATE = "first-run-seed-gate-point-private";
        GATE_POINT_PAPER = "first-run-seed-gate-point-paper";
        GATE_POINT_ONCE = "first-run-seed-gate-point-once";
        SHOW_MY_SEED = "first-run-seed-show-my-seed";
        SCREEN_READER_TITLE = "first-run-seed-screen-reader-title";
        SCREEN_READER_TEXT = "first-run-seed-screen-reader-text";
        DISCARDED_TITLE = "first-run-seed-discarded-title";
        DISCARDED_TEXT = "first-run-seed-discarded-text";
        INTERRUPTED_TITLE = "first-run-seed-interrupted-title";
        INTERRUPTED_TEXT = "first-run-seed-interrupted-text";
        LEFT_AT_UNLOCK_TEXT = "first-run-seed-left-at-unlock-text";
        COULD_NOT_MAKE_TITLE = "first-run-seed-could-not-make-title";
        COULD_NOT_MAKE_TEXT = "first-run-seed-could-not-make-text";
        SHOWN_BODY = "first-run-seed-shown-body";
        CHECK_LETTERS = "first-run-seed-check-letters";
        LOOK_ALIKES = "first-run-seed-look-alikes";
        KEEP_OFFLINE_TITLE = "first-run-seed-keep-offline-title";
        KEEP_OFFLINE_TEXT = "first-run-seed-keep-offline-text";
        NEW_SEED_TITLE = "first-run-seed-new-seed-title";
        NEW_SEED_TEXT = "first-run-seed-new-seed-text";
        WRITTEN_DOWN = "first-run-seed-written-down";
        STOP_TITLE = "first-run-seed-stop-title";
        STOP_BODY = "first-run-seed-stop-body";
        STOP_SETUP = "first-run-seed-stop-setup";
        KEEP_GOING = "first-run-seed-keep-going";
    }
}

/// The check screen.
pub mod check {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-check-title";
        ANSWER_HELP = "first-run-check-answer-help";
        ANSWER_PLACEHOLDER = "first-run-check-answer-placeholder";
        ANSWER_MALFORMED = "first-run-check-answer-malformed";
        ONE_TRY_TITLE = "first-run-check-one-try-title";
        ONE_TRY_TEXT = "first-run-check-one-try-text";
        START_AGAIN = "first-run-check-start-again";
        CHECK = "first-run-check-check";
        MISMATCH_TITLE = "first-run-check-mismatch-title";
        MISMATCH_NOTICE_TITLE = "first-run-check-mismatch-notice-title";
        MISMATCH_NOTICE_TEXT = "first-run-check-mismatch-notice-text";
        SHOW_A_NEW_SEED = "first-run-check-show-a-new-seed";
        SHOW_GROUP = "first-run-check-show-group";
        BODY(Numbered) = "first-run-check-body";
        LABEL(Numbered) = "first-run-check-label";
    }
}

/// The finishing screen.
pub mod finishing {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-finishing-title";
        CREATING = "first-run-finishing-creating";
        PUBLISHING = "first-run-finishing-publishing";
        OPENING = "first-run-finishing-opening";
        SEED_USED_UP_TITLE = "first-run-finishing-seed-used-up-title";
        SEED_USED_UP_TEXT = "first-run-finishing-seed-used-up-text";
        INCOMPLETE_TITLE = "first-run-finishing-incomplete-title";
        INCOMPLETE_TEXT = "first-run-finishing-incomplete-text";
        CREATE_UNCLASSIFIED_TITLE = "first-run-finishing-create-unclassified-title";
        CREATE_UNCLASSIFIED_TEXT = "first-run-finishing-create-unclassified-text";
        BACK_TO_START = "first-run-finishing-back-to-start";
        UNREACHABLE_TITLE = "first-run-finishing-unreachable-title";
        UNREACHABLE_TEXT = "first-run-finishing-unreachable-text";
        ADDRESS_REFUSED_TITLE = "first-run-finishing-address-refused-title";
        ADDRESS_REFUSED_TEXT = "first-run-finishing-address-refused-text";
        CLOSED_TITLE = "first-run-finishing-closed-title";
        CLOSED_TEXT = "first-run-finishing-closed-text";
        PUBLISH_UNCLASSIFIED_TITLE = "first-run-finishing-publish-unclassified-title";
        PUBLISH_UNCLASSIFIED_TEXT = "first-run-finishing-publish-unclassified-text";
        SESSION_TEMPORARY_TITLE = "first-run-finishing-session-temporary-title";
        SESSION_TEMPORARY_TEXT = "first-run-finishing-session-temporary-text";
        SESSION_UNCLASSIFIED_TITLE = "first-run-finishing-session-unclassified-title";
        SESSION_UNCLASSIFIED_TEXT = "first-run-finishing-session-unclassified-text";
        KEEP_OPEN_TITLE = "first-run-finishing-keep-open-title";
        KEEP_OPEN_TEXT = "first-run-finishing-keep-open-text";
    }
}

/// The screen of an account that is signed for a node and was not confirmed.
pub mod not_publishable {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-not-publishable-title";
        BODY = "first-run-not-publishable-body";
        FAULT_TITLE = "first-run-not-publishable-fault-title";
        FAULT_REFUSED = "first-run-not-publishable-fault-refused";
        FAULT_CONNECTION_LOST = "first-run-not-publishable-fault-connection-lost";
        FAULT_NOT_SERVED_BACK = "first-run-not-publishable-fault-not-served-back";
        FAULT_UNKNOWN = "first-run-not-publishable-fault-unknown";
        SEED_TITLE = "first-run-not-publishable-seed-title";
        SEED_TEXT = "first-run-not-publishable-seed-text";
        FAULT_ADDRESS = "first-run-not-publishable-fault-address";
        CLOSED_TEXT = "first-run-not-publishable-closed-text";
        FULL_TITLE = "first-run-not-publishable-full-title";
        FULL_TEXT = "first-run-not-publishable-full-text";
        LATER_TEXT = "first-run-not-publishable-later-text";
        TRY_AGAIN = "first-run-not-publishable-try-again";
        OTHER_ADDRESS = "first-run-not-publishable-other-address";
        SENDING_TITLE = "first-run-not-publishable-sending-title";
        UNSENDABLE_TITLE = "first-run-not-publishable-unsendable-title";
        UNSENDABLE_TEXT = "first-run-not-publishable-unsendable-text";
        REMOVED_TITLE = "first-run-not-publishable-removed-title";
        REMOVED_TEXT = "first-run-not-publishable-removed-text";
        ADDRESS_BODY = "first-run-not-publishable-address-body";
        ADDRESS_REACHED = "first-run-not-publishable-address-reached";
        ADDRESS_WRONG_TITLE = "first-run-not-publishable-address-wrong-title";
        ADDRESS_WRONG_TEXT = "first-run-not-publishable-address-wrong-text";
        ADDRESS_REFUSED_TEXT = "first-run-not-publishable-address-refused-text";
    }
}

/// The screen of an account that was never signed.
pub mod not_finished {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-not-finished-title";
        TEXT = "first-run-not-finished-text";
        SEED_TEXT = "first-run-not-finished-seed-text";
        BACKUP_TEXT = "first-run-not-finished-backup-text";
        NEW_ACCOUNT = "first-run-not-finished-new-account";
        REMOVE_TITLE = "first-run-not-finished-remove-title";
        REMOVE_TEXT = "first-run-not-finished-remove-text";
        REMOVE_NOTE = "first-run-not-finished-remove-note";
        KEEP = "first-run-not-finished-keep";
        REMOVE_CONFIRM = "first-run-not-finished-remove-confirm";
        REMOVING = "first-run-not-finished-removing";
        KEPT_TITLE = "first-run-not-finished-kept-title";
        KEPT_TEXT = "first-run-not-finished-kept-text";
        PARTLY_TITLE = "first-run-not-finished-partly-title";
        PARTLY_TEXT = "first-run-not-finished-partly-text";
        LEFT_TITLE = "first-run-not-finished-left-title";
        LEFT_ENTRY = "first-run-not-finished-left-entry";
        LEFT_FILE = "first-run-not-finished-left-file";
        LEFT_DAMAGED = "first-run-not-finished-left-damaged";
        UNREAD_TITLE = "first-run-not-finished-unread-title";
        UNREAD_TEXT = "first-run-not-finished-unread-text";
    }
}

/// The names screen.
pub mod names {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-names-title";
        BODY = "first-run-names-body";
        DISPLAY_NAME_LABEL = "first-run-names-display-name-label";
        DISPLAY_NAME_HELP = "first-run-names-display-name-help";
        USERNAME_LABEL = "first-run-names-username-label";
        USERNAME_HELP = "first-run-names-username-help";
        FIND_TITLE = "first-run-names-find-title";
        FIND_TEXT = "first-run-names-find-text";
        DONE = "first-run-names-done";
        SAVING = "first-run-names-saving";
        RADIO_NOT_PUBLISHED_TITLE = "first-run-names-radio-not-published-title";
        RADIO_FULL_USERNAME_TITLE = "first-run-names-radio-full-username-title";
        RADIO_BY_NAME_TITLE = "first-run-names-radio-by-name-title";
        RADIO_NOT_PUBLISHED_TEXT = "first-run-names-radio-not-published-text";
        RADIO_FULL_USERNAME_TEXT = "first-run-names-radio-full-username-text";
        DISPLAY_NAME_REFUSED_HELP = "first-run-names-display-name-refused-help";
        NOT_SAVED_TITLE = "first-run-names-not-saved-title";
        NOT_SAVED_TEXT = "first-run-names-not-saved-text";
    }
}

/// The ready screen.
pub mod ready {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-ready-title";
        BODY = "first-run-ready-body";
        NODE = "first-run-ready-node";
        PROTECTED_BY = "first-run-ready-protected-by";
        NUMBER_LABEL = "first-run-ready-number-label";
        NUMBER_HELP = "first-run-ready-number-help";
        OPEN = "first-run-ready-open";
        TIER_HARDWARE = "first-run-ready-tier-hardware";
        TIER_SYSTEM_LOGIN = "first-run-ready-tier-system-login";
        TIER_PASSWORD_ONLY = "first-run-ready-tier-password-only";
        TIER_UNRECOGNISED = "first-run-ready-tier-unrecognised";
        OPEN_FAULT_TITLE = "first-run-ready-open-fault-title";
        OPEN_FAULT_TEXT = "first-run-ready-open-fault-text";
    }
}

/// The restore screen.
pub mod restore {
    use crate::text::key::group;

    group! {
        NODE_BODY = "first-run-restore-node-body";
        TITLE = "first-run-restore-title";
        BODY = "first-run-restore-body";
        SEED_LABEL = "first-run-restore-seed-label";
        SEED_PLACEHOLDER = "first-run-restore-seed-placeholder";
        SHOW_SEED = "first-run-restore-show-seed";
        NEW_PROFILE_NOTE = "first-run-restore-new-profile-note";
        CLIPBOARD_HELP = "first-run-restore-clipboard-help";
        CLIPBOARD_HELP_MANUAL = "first-run-restore-clipboard-help-manual";
        FIELD_CLEARED = "first-run-restore-field-cleared";
        TOO_SHORT_HELP = "first-run-restore-too-short-help";
        CHARACTER_HELP(Figured) = "first-run-restore-character-help";
        TOO_LONG_HELP = "first-run-restore-too-long-help";
        BETWEEN_HELP = "first-run-restore-between-help";
        GROUPS_HELP(Counted) = "first-run-restore-groups-help";
        UNCLASSIFIED_HELP = "first-run-restore-unclassified-help";
        READING = "first-run-restore-reading";
        LOOKING_TITLE = "first-run-restore-looking-title";
        LOOKING_BODY = "first-run-restore-looking-body";
        NUMBER_LABEL = "first-run-restore-number-label";
        FOUND_TITLE = "first-run-restore-found-title";
        FOUND_BODY = "first-run-restore-found-body";
        FOUND_LINE = "first-run-restore-found-line";
        NO = "first-run-restore-no";
        YES = "first-run-restore-yes";
        NONE_TITLE = "first-run-restore-none-title";
        NONE_TEXT = "first-run-restore-none-text";
        CHECK_SEED = "first-run-restore-check-seed";
        NOTHING_CHANGED = "first-run-restore-nothing-changed";
        NOTHING_LEFT = "first-run-restore-nothing-left";
        NODE_REFUSED_TITLE = "first-run-restore-node-refused-title";
        NODE_REFUSED_TEXT = "first-run-restore-node-refused-text";
        LIST_MISSING_TITLE = "first-run-restore-list-missing-title";
        LIST_MISSING_TEXT = "first-run-restore-list-missing-text";
        RECORDS_TITLE = "first-run-restore-records-title";
        RECORDS_TEXT = "first-run-restore-records-text";
        UNCLASSIFIED_TITLE = "first-run-restore-unclassified-title";
        UNCLASSIFIED_TEXT = "first-run-restore-unclassified-text";
        BUSY_TITLE = "first-run-restore-busy-title";
        BUSY_TEXT = "first-run-restore-busy-text";
        FAILED_TITLE = "first-run-restore-failed-title";
        KEPT_TITLE = "first-run-restore-kept-title";
        KEPT_TEXT = "first-run-restore-kept-text";
        TYPE_AGAIN = "first-run-restore-type-again";
        FINISH = "first-run-restore-finish";
        DONE_TITLE = "first-run-restore-done-title";
        DONE_TEXT = "first-run-restore-done-text";
        DONE_HISTORY = "first-run-restore-done-history";
        DONE_DEVICES = "first-run-restore-done-devices";
        REMOVED_TITLE = "first-run-restore-removed-title";
        REMOVED_TEXT = "first-run-restore-removed-text";
        REVOKED_TITLE = "first-run-restore-revoked-title";
        REVOKED_TEXT = "first-run-restore-revoked-text";
        STOPPED_TITLE = "first-run-restore-stopped-title";
        STOPPED_TEXT = "first-run-restore-stopped-text";
        STOPPED_NODE = "first-run-restore-stopped-node";
        STOPPED_NOTE = "first-run-restore-stopped-note";
        DEVICES_CHANGED_TITLE = "first-run-restore-devices-changed-title";
        DEVICES_CHANGED_TEXT = "first-run-restore-devices-changed-text";
        LIST_NOT_TAKEN_TITLE = "first-run-restore-list-not-taken-title";
        LIST_NOT_TAKEN_TEXT = "first-run-restore-list-not-taken-text";
        NOT_LISTED_TITLE = "first-run-restore-not-listed-title";
        NOT_LISTED_TEXT = "first-run-restore-not-listed-text";
        FOLDER_TAKEN_TEXT = "first-run-restore-folder-taken-text";
        OTHER_ACCOUNT_TITLE = "first-run-restore-other-account-title";
        OTHER_ACCOUNT_TEXT = "first-run-restore-other-account-text";
        STUCK_TITLE = "first-run-restore-stuck-title";
        STUCK_TEXT = "first-run-restore-stuck-text";
        DEVICE_REMOVED_TEXT = "first-run-restore-device-removed-text";
        REMOVAL_HIDDEN_TITLE = "first-run-restore-removal-hidden-title";
        REMOVAL_HIDDEN_TEXT = "first-run-restore-removal-hidden-text";
        GIVE_UP_TITLE = "first-run-restore-give-up-title";
        GIVE_UP_TEXT = "first-run-restore-give-up-text";
        GIVE_UP_ACTION = "first-run-restore-give-up-action";
        GIVE_UP_NOTE = "first-run-restore-give-up-note";
        GIVE_UP_CHECKING_TITLE = "first-run-restore-give-up-checking-title";
        GIVE_UP_CHECKING_TEXT = "first-run-restore-give-up-checking-text";
        GIVE_UP_QUESTION = "first-run-restore-give-up-question";
        GIVE_UP_KEEP = "first-run-restore-give-up-keep";
        GIVE_UP_CONTACTS(Counted) = "first-run-restore-give-up-contacts";
        GIVE_UP_REMOVED_BODY = "first-run-restore-give-up-removed-body";
        GIVE_UP_REMOVED_NOTE = "first-run-restore-give-up-removed-note";
        GIVE_UP_STUCK_BODY = "first-run-restore-give-up-stuck-body";
        GIVE_UP_STUCK_FIRST = "first-run-restore-give-up-stuck-first";
        GIVE_UP_STUCK_COPY = "first-run-restore-give-up-stuck-copy";
        GIVE_UP_STUCK_NOTE = "first-run-restore-give-up-stuck-note";
        GIVE_UP_BUSY_TITLE = "first-run-restore-give-up-busy-title";
        GIVE_UP_LEFT_GONE = "first-run-restore-give-up-left-gone";
        DELETED_TITLE = "first-run-restore-deleted-title";
        DELETED_TEXT = "first-run-restore-deleted-text";
        GIVEN_UP_TEXT = "first-run-restore-given-up-text";
        NOT_GIVEN_UP_TITLE = "first-run-restore-not-given-up-title";
        NOT_GIVEN_UP_TEXT = "first-run-restore-not-given-up-text";
        OTHER_NODE_TITLE = "first-run-restore-other-node-title";
        OTHER_NODE_TEXT(Named) = "first-run-restore-other-node-text";
        OTHER_NODE_WAIT(Counted) = "first-run-restore-other-node-wait";
        MEMORY_TEXT = "first-run-restore-memory-text";
        KEY_STORE_TEXT = "first-run-restore-key-store-text";
        FAILED_TEXT = "first-run-restore-failed-text";
    }
}

/// How to restore in a new profile folder.
pub mod restore_folder {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-restore-folder-title";
        TEXT = "first-run-restore-folder-text";
        LINE_LINUX = "first-run-restore-folder-line-linux";
        LINE_MACOS = "first-run-restore-folder-line-macos";
        PATH = "first-run-restore-folder-path";
        THEN = "first-run-restore-folder-then";
        DOUBLE_CLICK_MACOS = "first-run-restore-folder-double-click-macos";
        DOUBLE_CLICK_LINUX = "first-run-restore-folder-double-click-linux";
        NOTHING = "first-run-restore-folder-nothing";
        KEEP = "first-run-restore-folder-keep";
    }
}

pub mod start_line;

/// How to use a new profile folder for any account. The line and the notes on
/// it are those of [`restore_folder`].
pub mod new_folder {
    use crate::text::key::group;

    group! {
        TITLE = "first-run-new-folder-title";
        TEXT = "first-run-new-folder-text";
        THEN = "first-run-new-folder-then";
        KEEP = "first-run-new-folder-keep";
    }
}

/// The words a screen reader says for the characters of an account number or a
/// seed, the name of a check letter and the label of a group of the seed. They
/// are the same for every seed, so they are formatted before any seed exists
/// ([`crate::text::spoken`]).
pub mod spoken {
    use crate::text::key::group;

    group! {
        ZERO = "first-run-spoken-zero";
        ONE = "first-run-spoken-one";
        TWO = "first-run-spoken-two";
        THREE = "first-run-spoken-three";
        FOUR = "first-run-spoken-four";
        FIVE = "first-run-spoken-five";
        SIX = "first-run-spoken-six";
        SEVEN = "first-run-spoken-seven";
        EIGHT = "first-run-spoken-eight";
        NINE = "first-run-spoken-nine";
        LETTER_O = "first-run-spoken-letter-o";
        LETTER_L = "first-run-spoken-letter-l";
        LETTER_Y = "first-run-spoken-letter-y";
        LETTER_B = "first-run-spoken-letter-b";
        LETTER_V = "first-run-spoken-letter-v";
        CHECK_LETTER = "first-run-spoken-check-letter";
        GROUP(Numbered) = "first-run-spoken-group";
    }
}

/// The line of the setup steps.
pub mod steps {
    use crate::text::key::group;

    group! {
        STEP(Position) = "first-run-steps-step";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    notice::ALL,
    not_built::ALL,
    welcome::ALL,
    no_key::ALL,
    unlock::ALL,
    existing::ALL,
    node::ALL,
    protect::ALL,
    seed::ALL,
    check::ALL,
    finishing::ALL,
    not_publishable::ALL,
    not_finished::ALL,
    names::ALL,
    ready::ALL,
    restore::ALL,
    restore_folder::ALL,
    new_folder::ALL,
    spoken::ALL,
    steps::ALL,
];
