// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the page Security and recovery.

/// The page and its cards.
pub mod page {
    use crate::text::key::group;

    group! {
        INTRO = "security-intro";
        PASSWORD_TEXT = "security-password-text";
        PROTECTION_TITLE = "security-protection-title";
        HARDWARE_TEXT = "security-hardware-text";
        UNKNOWN_TEXT = "security-unknown-text";
        SYSTEM_LOGIN_TEXT = "security-system-login-text";
        PASSWORD_ONLY_TEXT = "security-password-only-text";
        CAPTURE = "security-capture";
        SEED_TITLE = "security-seed-title";
        SEED_ONCE = "security-seed-once";
        SEED_PAPER = "security-seed-paper";
        ACCOUNT_NUMBER = "security-account-number";
        CHECK_OPEN = "security-check-open";
        DEVICES_TEXT = "security-devices-text";
        DEVICES_OPEN = "security-devices-open";
        EXPOSED_TITLE = "security-exposed-title";
        EXPOSED_TEXT = "security-exposed-text";
    }
}

/// The check of the paper copy: its form.
pub mod check {
    use crate::text::key::group;

    group! {
        TITLE = "security-check-title";
        BODY = "security-check-body";
        LABEL = "security-check-label";
        PLACEHOLDER = "security-check-placeholder";
        SHOW = "security-check-show";
        BUSY = "security-check-busy";
    }
}

/// What the check came to.
pub mod answer {
    use crate::text::key::group;

    group! {
        RIGHT_TITLE = "security-check-right-title";
        RIGHT_TEXT = "security-check-right-text";
        RIGHT_NO_NUMBER = "security-check-right-no-number";
        OTHER_TITLE = "security-check-other-title";
        OTHER_TEXT = "security-check-other-text";
        GROUP(Groups) = "security-check-group";
        GROUPS_OF_MANY(Groups) = "security-check-groups";
        NO_SEED = "security-check-no-seed";
        NOT_RUN_TITLE = "security-check-not-run-title";
        NOT_RUN_TEXT = "security-check-not-run-text";
    }
}

/// The keys of every group of this file.
pub const GROUPS: &[&[crate::text::KeyInfo]] = &[page::ALL, check::ALL, answer::ALL];
