// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the texts about a change of the devices of the account.

/// What a change is, by the kind of its part.
pub mod kind {
    use crate::text::key::group;

    group! {
        ADDED_TITLE = "notices-added-title";
        ADDED_TEXT = "notices-added-text";
        ADDED_REMOVED_TITLE = "notices-added-removed-title";
        ADDED_REMOVED_TEXT = "notices-added-removed-text";
        ADDED_REMOVED_MANY_TITLE(Counted) = "notices-added-removed-many-title";
        ADDED_REMOVED_MANY_TEXT = "notices-added-removed-many-text";
        SIBLING_TITLE = "notices-sibling-title";
        SIBLING_TEXT = "notices-sibling-text";
        REMOVED_TEXT = "notices-removed-text";
        DISPLACED_TITLE = "notices-displaced-title";
        DISPLACED_TEXT = "notices-displaced-text";
        FULL_TITLE = "notices-full-title";
        FULL_TEXT = "notices-full-text";
    }
}

/// The notice around the parts of a change.
pub mod change {
    use crate::text::key::group;

    group! {
        TITLE = "notices-change-title";
        PARTS(Figured) = "notices-parts";
        MORE(Counted) = "notices-more";
        SEEN = "notices-seen";
        CHANGED = "notices-changed";
    }
}

/// The question and its answers.
pub mod answer {
    use crate::text::key::group;

    group! {
        QUESTION = "notices-question";
        NOT_MINE = "notices-not-mine";
        MINE = "notices-mine";
        NOTE = "notices-answer-note";
        LATER = "notices-later";
        LATER_NOTE = "notices-later-note";
        SAVING = "notices-saving";
        NOT_SAVED_TITLE = "notices-not-saved-title";
        NOT_SAVED_TEXT = "notices-not-saved-text";
    }
}

/// The bar at the top of the window while a change waits.
pub mod bar {
    use crate::text::key::group;

    group! {
        WAITING(Counted) = "notices-bar";
        SPOKEN = "notices-bar-spoken";
        VIEW = "notices-bar-open";
    }
}

/// The changes cannot be read.
pub mod unreadable {
    use crate::text::key::group;

    group! {
        TITLE = "notices-unreadable-title";
        TEXT = "notices-unreadable-text";
        REMOVED_TEXT = "notices-unreadable-removed-text";
        READING = "notices-reading";
    }
}

/// The screen of a removed device.
pub mod this_device {
    use crate::text::key::group;

    group! {
        READ = "notices-removed-read";
    }
}

/// What such a change says about the recovery seed.
pub mod seed {
    use crate::text::key::group;

    group! {
        LINE = "notices-seed-line";
        HELP_LINK = "notices-help-link";
    }
}

/// The guide for a seed that may be exposed.
pub mod guide {
    use crate::text::key::group;

    group! {
        SAVED = "notices-help-saved";
        TITLE = "notices-help-title";
        NEW_TITLE = "notices-help-new-title";
        NEW_TEXT = "notices-help-new-text";
        HOW_TITLE = "notices-help-how-title";
        HOW_TEXT = "notices-help-how-text";
        HOW_PATH = "notices-help-how-path";
        HOW_NEW = "notices-help-how-new";
        HOW_WRONG = "notices-help-how-wrong";
        HOW_AGAIN = "notices-help-how-again";
        OLD_TITLE = "notices-help-old-title";
        OLD_TEXT = "notices-help-old-text";
        LOSE_TITLE = "notices-help-lose-title";
        LOSE_CONTACTS_TITLE = "notices-help-lose-contacts-title";
        LOSE_CONTACTS_TEXT = "notices-help-lose-contacts-text";
        LOSE_USERNAME_TITLE = "notices-help-lose-username-title";
        LOSE_USERNAME_TEXT = "notices-help-lose-username-text";
        LOSE_HISTORY_TITLE = "notices-help-lose-history-title";
        LOSE_HISTORY_TEXT = "notices-help-lose-history-text";
        CHECK_TITLE = "notices-help-check-title";
        CHECK_TEXT = "notices-help-check-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[
    kind::ALL,
    change::ALL,
    answer::ALL,
    bar::ALL,
    unreadable::ALL,
    this_device::ALL,
    seed::ALL,
    guide::ALL,
];
