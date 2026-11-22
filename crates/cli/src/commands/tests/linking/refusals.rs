// SPDX-License-Identifier: AGPL-3.0-only
//! Test L7 (holder SL-HOLD-M15-LINK section 2): every way a linking ends
//! without a link has its own line, word for word, and is one
//! [`CommandError::Linking`], so the binary exits 1 with `pigeon-cli: ` before
//! it (the exit code itself is pinned through the binary in
//! `tests/notices/linking`). The SDK outcomes the commands print map to their
//! line through exhaustive matches in `commands/linking/refusal.rs`.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::keystore::{KeyLossReason, TemporaryReason};
use pigeon_sdk::{
    DeviceId, LinkingError, ProfileError, SendError,
    error::{SdkError, TransportError},
    linking::{NotSent, RefusalOutcome, StepFourError, WipeReason},
    linking_code::LinkingCodeError,
    new_device_draft::{ActivationError, PublishKeysError},
};

use crate::commands::{
    CommandError,
    linking::{
        LinkingFailure, SENT_NOTE, SendStage, after_send as told_after_the_send, gate_refused,
        refusal_told, send_refused, send_stage, step_four_failure, wiped,
    },
};

fn line(failure: LinkingFailure) -> String {
    let error: CommandError = failure.into();
    assert!(matches!(error, CommandError::Linking(_)), "{error:?}");
    error.to_string()
}

fn after_send(text: &str) -> String {
    format!("{text} {SENT_NOTE}")
}

const WIPED: &str = "everything received was wiped and nothing was written";

#[test]
fn every_new_device_end_has_its_own_line() {
    let table = [
        (
            line(LinkingFailure::NotPublished(
                LinkingError::CodeUnknownOrExpired,
            )),
            "the linking code has expired or is unknown; no code was shown".to_owned(),
        ),
        (
            line(LinkingFailure::PasswordUnusable),
            "the password of the new profile cannot be used; no code was shown".to_owned(),
        ),
        (
            line(LinkingFailure::CodeExpired),
            "not linked: the code expired before an existing device sent its account; nothing \
             was received"
                .to_owned(),
        ),
        (
            line(LinkingFailure::AnotherDeviceAnswered),
            "not linked: two different accounts answered the linking invitation; nothing was \
             accepted"
                .to_owned(),
        ),
        (
            line(LinkingFailure::NewDeviceFailed(LinkingError::NewDeviceKeys)),
            format!("not linked: {}; {WIPED}", LinkingError::NewDeviceKeys),
        ),
        (
            line(LinkingFailure::CancelledWhileInviting),
            "cancelled: nothing was received; the code no longer works (at the latest when its 2 \
             minutes end)"
                .to_owned(),
        ),
        (
            line(LinkingFailure::CancelledAfterAcceptance),
            format!("cancelled: {WIPED}"),
        ),
        (
            line(LinkingFailure::NewDeviceNumbersNotConfirmed { told: true }),
            format!(
                "not linked: the account numbers were not confirmed; {WIPED}. The existing \
                 device was told."
            ),
        ),
        (
            line(LinkingFailure::NewDeviceNumbersNotConfirmed { told: false }),
            format!(
                "not linked: the account numbers were not confirmed; {WIPED}. The existing \
                 device ends the linking within 10 minutes."
            ),
        ),
        (
            line(LinkingFailure::NoReplyInTime),
            format!("not linked: no answer within 10 minutes; {WIPED}"),
        ),
        (
            line(LinkingFailure::NotListedInTime),
            format!(
                "not linked: the existing device did not list this device within 12 minutes; \
                 {WIPED}"
            ),
        ),
        (
            line(LinkingFailure::KeyRevoked),
            "not linked: the account's device list revokes this device's key; everything \
             received was wiped"
                .to_owned(),
        ),
        (
            line(LinkingFailure::InitiatorNotActive),
            "not linked: the device that sent the account is not an active device of it; \
             everything received was wiped"
                .to_owned(),
        ),
    ];
    for (got, want) in table {
        assert_eq!(got, want);
    }
}

#[test]
fn the_ends_after_the_listing_name_the_device_the_account_lists() {
    let device = DeviceId::new(3).unwrap();
    let table = [
        (
            line(LinkingFailure::NotActivated {
                device,
                reason: ActivationError::NotListed,
            }),
            format!(
                "the account lists this device as device 3, but its profile could not be \
                 written: {}; everything received was wiped. Revoke device 3 from the existing \
                 device (revoke-device) and link again.",
                ActivationError::NotListed
            ),
        ),
        (
            line(LinkingFailure::KeysNotPublished {
                device,
                reason: PublishKeysError::DeviceNotListed,
            }),
            format!(
                "this device is linked as device 3 and its profile is written, but its keys were \
                 not published: {}",
                PublishKeysError::DeviceNotListed
            ),
        ),
    ];
    for (got, want) in table {
        assert_eq!(got, want);
    }
}

#[test]
fn every_existing_device_end_before_the_send_says_nothing_was_sent() {
    let table = [
        (
            line(LinkingFailure::CodeRefused(LinkingError::Code(
                LinkingCodeError::NotALinkingCode,
            ))),
            "this is not a valid linking code; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::CodeRefused(
                LinkingError::CodeUnknownOrExpired,
            )),
            "the linking code has expired or is unknown; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::CodeRefused(LinkingError::PeerIdMismatch)),
            format!("{}; nothing was sent", LinkingError::PeerIdMismatch),
        ),
        (
            line(LinkingFailure::CheckCodeNotConfirmed),
            "not sent: the check code was not confirmed; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::WrongPassword(
                ProfileError::PasswordEncoding,
            )),
            "the password is wrong; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::GateUnavailable(
                ProfileError::AccountMismatch,
            )),
            format!("{}; nothing was sent", ProfileError::AccountMismatch),
        ),
        (
            line(LinkingFailure::NoGatePassword),
            "no password was read to confirm the send; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::MailboxUnavailable(
                SdkError::OwnRecordsNotPublished,
            )),
            format!("{}; nothing was sent", SdkError::OwnRecordsNotPublished),
        ),
        (
            line(LinkingFailure::NotSent(SendError::OwnDeviceRemoved)),
            "this device was removed from its account; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::NotSent(SendError::OwnKeyStandby)),
            "this device is on standby: it links no device; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::CancelledBeforeSend),
            "cancelled: nothing was sent".to_owned(),
        ),
    ];
    for (got, want) in table {
        assert_eq!(got, want);
    }
}

#[test]
fn every_existing_device_end_after_the_send_says_the_seed_was_sent() {
    let reply = LinkingError::ReplyKeyKnown;
    let table = [
        (
            line(LinkingFailure::SendUnfinished(SendError::Linking(
                LinkingError::Transport(TransportError::TimedOut),
            ))),
            format!(
                "{}; the send did not finish and the account may have reached the new device. \
                 {SENT_NOTE}",
                LinkingError::Transport(TransportError::TimedOut)
            ),
        ),
        (
            line(LinkingFailure::CancelledAfterSend),
            after_send("cancelled: nothing was listed."),
        ),
        (
            line(LinkingFailure::ExistingNumbersNotConfirmed),
            after_send("not linked: the account numbers were not confirmed; nothing was listed."),
        ),
        (
            line(LinkingFailure::NewDeviceRefused),
            after_send(
                "not linked: the new device said the account numbers differ; nothing was listed.",
            ),
        ),
        (
            line(LinkingFailure::NoAnswerAfterSend),
            after_send("not linked: no answer within 10 minutes of the send; nothing was listed."),
        ),
        (
            line(LinkingFailure::OwnMailboxFull),
            format!(
                "not linked: this device's own mailbox holds more unread messages than one read \
                 returns, so the reply of the new device cannot be seen; no message was removed. \
                 Run `receive` to read them, then link again; nothing was listed. {SENT_NOTE}"
            ),
        ),
        (
            line(LinkingFailure::ReplyRefused(reply)),
            after_send(&format!(
                "{}; nothing was listed.",
                LinkingError::ReplyKeyKnown
            )),
        ),
        (
            line(LinkingFailure::NotTheAuthorizedAccount(
                StepFourError::NotTheAuthorizedAccount,
            )),
            format!(
                "{}; nothing was signed",
                StepFourError::NotTheAuthorizedAccount
            ),
        ),
        (
            line(LinkingFailure::ListingUnsettled(
                StepFourError::OutcomeUnknown,
            )),
            format!(
                "not linked: {}. A device list that lists the new device may have reached a \
                 node: the next device list this device signs revokes that key (revoke-device or \
                 publish-device-list).",
                StepFourError::OutcomeUnknown
            ),
        ),
        (
            line(LinkingFailure::GrantsNotStored(
                ProfileError::AccountMismatch,
            )),
            "the new device is listed, but its write grants could not be stored here: this \
             device cannot write to it until they are given again."
                .to_owned(),
        ),
    ];
    for (got, want) in table {
        assert_eq!(got, want);
    }
}

#[test]
fn only_a_node_error_of_the_send_may_have_left_the_account() {
    assert_eq!(
        send_stage(&SendError::Linking(LinkingError::Transport(
            TransportError::TimedOut
        ))),
        SendStage::MayHaveReached
    );
    for refused in [
        SendError::OwnDeviceRemoved,
        SendError::OwnKeyStandby,
        SendError::Linking(LinkingError::Ended),
        SendError::Linking(LinkingError::NotConfirmed),
        SendError::Linking(LinkingError::NoGrantForTheInitiator),
    ] {
        assert_eq!(send_stage(&refused), SendStage::NothingSent, "{refused}");
        assert!(matches!(send_refused(refused), LinkingFailure::NotSent(_)));
    }
    assert!(matches!(
        send_refused(SendError::Linking(LinkingError::Transport(
            TransportError::TimedOut
        ))),
        LinkingFailure::SendUnfinished(_)
    ));
}

#[test]
fn only_a_failed_fetch_keeps_the_listing_waiting() {
    assert!(step_four_failure(StepFourError::Fetch(SdkError::OwnRecordsNotPublished)).is_none());
    assert!(matches!(
        step_four_failure(StepFourError::NotTheAuthorizedAccount),
        Some(LinkingFailure::NotTheAuthorizedAccount(_))
    ));
    assert!(matches!(
        step_four_failure(StepFourError::Reply(LinkingError::ReplyKeyKnown)),
        Some(LinkingFailure::ReplyRefused(LinkingError::ReplyKeyKnown))
    ));
    assert!(matches!(
        step_four_failure(StepFourError::GrantsNotStored(
            ProfileError::AccountMismatch
        )),
        Some(LinkingFailure::GrantsNotStored(_))
    ));
    for unsettled in [
        StepFourError::DeadlineOver,
        StepFourError::DeviceListConflict,
        StepFourError::Refused(TransportError::TimedOut),
        StepFourError::VersionFloorNotReached,
        StepFourError::StaleNotConfirmed,
        StepFourError::OutcomeUnknown,
        StepFourError::Sdk(SdkError::OwnRecordsNotPublished),
    ] {
        assert!(matches!(
            step_four_failure(unsettled),
            Some(LinkingFailure::ListingUnsettled(_))
        ));
    }
}

#[test]
fn every_wipe_reason_has_its_line_and_a_cancel_says_what_was_held() {
    let table = [
        (WipeReason::Deadline, true, "NotListedInTime"),
        (WipeReason::Revoked, true, "KeyRevoked"),
        (WipeReason::Cancelled, true, "CancelledAfterAcceptance"),
        (WipeReason::Cancelled, false, "CancelledWhileInviting"),
        (WipeReason::ReplyTooLate, true, "NoReplyInTime"),
        (WipeReason::InitiatorNotActive, true, "InitiatorNotActive"),
        (
            WipeReason::NumbersDiffer,
            true,
            "NewDeviceNumbersNotConfirmed { told: false }",
        ),
    ];
    for (reason, accepted, want) in table {
        assert_eq!(format!("{:?}", wiped(reason, accepted)), want, "{reason:?}");
    }
}

#[test]
fn the_existing_device_was_told_only_when_the_refusal_was_put() {
    assert!(refusal_told(&RefusalOutcome::Sent));
    assert!(!refusal_told(&RefusalOutcome::NotSent(NotSent::CutOff(
        WipeReason::ReplyTooLate
    ))));
    assert!(!refusal_told(&RefusalOutcome::NotSent(NotSent::Failed(
        LinkingError::NotConfirmed
    ))));
}

/// Test L9 in process: a key store that cannot answer now, or that lost the
/// key, at the gate is its own failure, with the key store as its source for
/// the retry or restore line, never a wrong password; a refused key wrap is.
#[test]
fn a_key_store_that_cannot_answer_at_the_gate_is_never_a_wrong_password() {
    for error in [
        FactorError::Temporary(TemporaryReason::ServiceUnavailable),
        FactorError::Temporary(TemporaryReason::StoreLocked),
        FactorError::KeyLost(KeyLossReason::KeyMissing),
    ] {
        let refused = gate_refused(ProfileError::Protection(LocalProtectionError::Factor(
            error,
        )));
        assert!(
            matches!(refused, LinkingFailure::GateUnavailable(_)),
            "{refused:?}"
        );
        let error: CommandError = refused.into();
        assert!(crate::profile::key_store_text(&error).is_some(), "{error}");
    }
    assert!(matches!(
        gate_refused(ProfileError::Protection(LocalProtectionError::Malformed)),
        LinkingFailure::WrongPassword(_)
    ));
    assert!(matches!(
        gate_refused(ProfileError::AccountMismatch),
        LinkingFailure::GateUnavailable(_)
    ));
}

/// Every end after the send says that the seed is out (holder L11), also one
/// that is no failure of the linking: another device revoked this one during
/// the wait (a poll of the own mailbox refused), the store failed, standard
/// error could not be written. A failure of the linking keeps its own line,
/// and a key-store error keeps its retry or restore line as the source.
#[test]
fn an_error_of_this_device_after_the_send_still_says_the_seed_was_sent() {
    let removed = told_after_the_send(SdkError::OwnDeviceRemoved);
    assert!(
        matches!(
            removed,
            CommandError::Linking(LinkingFailure::FailedAfterSend(_))
        ),
        "{removed:?}"
    );
    assert_eq!(
        removed.to_string(),
        after_send(&format!(
            "{}; nothing was listed.",
            CommandError::from(SdkError::OwnDeviceRemoved)
        ))
    );

    let kept = told_after_the_send(LinkingFailure::NoAnswerAfterSend);
    assert_eq!(
        kept.to_string(),
        line(LinkingFailure::NoAnswerAfterSend),
        "a failure of the linking is not wrapped"
    );

    let store = told_after_the_send(ProfileError::Protection(LocalProtectionError::Factor(
        FactorError::Temporary(TemporaryReason::StoreLocked),
    )));
    assert!(store.to_string().ends_with(SENT_NOTE), "{store}");
    assert_eq!(
        crate::profile::key_store_text(&store),
        Some(crate::profile::RETRY_TEXT)
    );
}
