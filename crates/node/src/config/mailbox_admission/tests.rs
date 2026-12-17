// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the admission of new mailboxes: the mode word, the validation of
//! the three flags together, and the policy they make.

use std::num::NonZeroU64;

use clap::Parser as _;

use super::*;
use crate::{
    config::{Config, test_support::parse},
    registration::prefix_share::DEFAULT_PREFIX_DIVISOR,
};

fn args(
    mode: MailboxAdmissionMode,
    max_mailboxes: Option<u64>,
    prefix_divisor: u32,
) -> MailboxAdmissionArgs {
    MailboxAdmissionArgs {
        mode,
        max_mailboxes,
        prefix_divisor,
    }
}

fn quota(max_mailboxes: u64) -> NonZeroU64 {
    NonZeroU64::new(max_mailboxes).unwrap()
}

#[test]
fn the_mode_is_one_of_three_lower_case_words() {
    for (word, mode) in [
        ("closed", MailboxAdmissionMode::Closed),
        ("token", MailboxAdmissionMode::Token),
        ("open", MailboxAdmissionMode::Open),
    ] {
        assert_eq!(MailboxAdmissionMode::parse(word), Ok(mode));
        assert_eq!(mode.word(), word);
    }
    for other in [
        "", "Open", "OPEN", "yes", "true", "token ", " closed", "tokens",
    ] {
        assert!(MailboxAdmissionMode::parse(other).is_err(), "{other:?}");
    }
}

#[test]
fn a_node_without_flags_is_closed_with_no_quota_and_the_default_divisor() {
    let config = parse(&[]);
    assert_eq!(config.mailbox_admission, MailboxAdmissionArgs::default());
    assert_eq!(config.mailbox_admission.mode, MailboxAdmissionMode::Closed);
    assert_eq!(config.mailbox_admission.max_mailboxes, None);
    assert_eq!(
        config.mailbox_admission.prefix_divisor,
        DEFAULT_PREFIX_DIVISOR
    );
}

#[test]
fn a_mode_that_is_not_one_of_the_three_is_a_usage_error() {
    for extra in [
        &["--mailbox-admission", "yes"][..],
        &["--mailbox-admission=OPEN"],
        &["--mailbox-admission", ""],
    ] {
        let mut arguments = vec!["pigeon-node"];
        arguments.extend_from_slice(extra);
        assert!(Config::try_parse_from(arguments).is_err(), "{extra:?}");
    }
}

#[test]
fn the_divisor_flag_is_checked_against_its_range_when_the_flags_are_validated() {
    // The range table is `PrefixDivisor::new` (registration/prefix_share/tests.rs);
    // here one refused and one accepted value show that `validate` asks it.
    assert_eq!(
        args(MailboxAdmissionMode::Open, Some(100), 1).validate(),
        Err(MailboxAdmissionError::DivisorOutOfRange)
    );
    assert_eq!(
        args(MailboxAdmissionMode::Open, Some(100), 2).validate(),
        Ok(())
    );
    let refused = parse(&[
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "100",
        "--mailbox-prefix-divisor",
        "1",
    ])
    .validate()
    .unwrap_err();
    assert!(refused.contains("--mailbox-prefix-divisor"), "{refused}");
}

#[test]
fn the_default_divisor_of_the_flag_is_the_constant() {
    let definition = crate::config::definition::command();
    let flag = definition
        .get_arguments()
        .find(|argument| argument.get_id() == id::MAILBOX_PREFIX_DIVISOR)
        .unwrap();
    let default = flag
        .get_default_values()
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(default, [DEFAULT_PREFIX_DIVISOR.to_string()]);
}

#[test]
fn the_three_flags_are_valid_only_in_company() {
    let divisor = DEFAULT_PREFIX_DIVISOR;
    assert_eq!(
        args(MailboxAdmissionMode::Closed, None, divisor).validate(),
        Ok(())
    );
    for mode in [MailboxAdmissionMode::Token, MailboxAdmissionMode::Open] {
        assert_eq!(args(mode, Some(5), divisor).validate(), Ok(()));
        assert_eq!(
            args(mode, None, divisor).validate(),
            Err(MailboxAdmissionError::MissingQuota)
        );
    }
    assert_eq!(
        args(MailboxAdmissionMode::Closed, Some(5), divisor).validate(),
        Err(MailboxAdmissionError::QuotaWithoutAdmission)
    );
    for mode in [
        MailboxAdmissionMode::Closed,
        MailboxAdmissionMode::Token,
        MailboxAdmissionMode::Open,
    ] {
        assert_eq!(
            args(mode, Some(0), divisor).validate(),
            Err(MailboxAdmissionError::ZeroQuota)
        );
    }
}

#[test]
fn the_policy_follows_the_mode_and_carries_the_quota_and_the_divisor() {
    assert_eq!(
        args(MailboxAdmissionMode::Closed, None, 64).policy(),
        AdmissionPolicy::Closed
    );
    assert_eq!(
        args(MailboxAdmissionMode::Token, Some(9), 5).policy(),
        AdmissionPolicy::Token {
            max_mailboxes: quota(9)
        }
    );
    assert_eq!(
        args(MailboxAdmissionMode::Open, Some(9), 5).policy(),
        AdmissionPolicy::Open {
            max_mailboxes: quota(9),
            prefix_divisor: PrefixDivisor::new(5).unwrap(),
        }
    );
}

#[test]
fn flags_that_cannot_work_close_the_node_and_never_open_it() {
    for broken in [
        args(MailboxAdmissionMode::Token, None, 64),
        args(MailboxAdmissionMode::Open, None, 64),
        args(MailboxAdmissionMode::Token, Some(0), 64),
        args(MailboxAdmissionMode::Open, Some(0), 64),
        args(MailboxAdmissionMode::Open, Some(9), 1),
        args(MailboxAdmissionMode::Closed, Some(9), 64),
    ] {
        assert_eq!(broken.policy(), AdmissionPolicy::Closed, "{broken:?}");
    }
}
