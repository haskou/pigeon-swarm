// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the change of the password of this device.

/// The form.
pub mod form {
    use crate::text::key::group;

    group! {
        TITLE = "password-title";
        BODY = "password-body";
        CURRENT = "password-current";
        NEW = "password-new";
        REPEAT = "password-repeat";
        SHOW_CURRENT = "password-show-current";
        SHOW_NEW = "password-show-new";
        CLEARED = "password-cleared";
    }
}

/// A change that runs.
pub mod busy {
    use crate::text::key::group;

    group! {
        TITLE = "password-busy-title";
        TEXT = "password-busy-text";
        CARD = "password-busy-card";
    }
}

/// How a change ended. The texts of one that is not confirmed are the same on
/// the page, over the chats and on the unlock screen.
pub mod end {
    use crate::text::key::group;

    group! {
        DONE_TITLE = "password-done-title";
        DONE_TEXT = "password-done-text";
        DONE_OLD_COPY = "password-done-old-copy";
        UNSURE_TITLE = "password-unsure-title";
        UNSURE_TEXT = "password-unsure-text";
        NOT_CHANGED_TITLE = "password-not-changed-title";
        NOT_CHANGED_TEXT = "password-not-changed-text";
    }
}

/// When a new password does not help. The guide for a seed that may be exposed
/// follows it ([`crate::text::notices::guide`]).
pub mod compromised {
    use crate::text::key::group;

    group! {
        OPEN = "password-compromised-open";
        TITLE = "password-compromised-title";
        COPIED = "password-compromised-copied";
        KEYS = "password-compromised-keys";
        SEEN = "password-compromised-seen";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[form::ALL, busy::ALL, end::ALL, compromised::ALL];
