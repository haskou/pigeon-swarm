// SPDX-License-Identifier: AGPL-3.0-only
//! Test L7 (section 2): every way a linking ends without a link has its own
//! line, word for word, and is one [`CommandError::Linking`], so the binary
//! exits 1 with `pigeon-cli: ` before it (the exit code itself is pinned
//! through the binary in `tests/notices/linking`). The SDK outcomes the
//! commands print map to their line through exhaustive matches in
//! `commands/linking/refusal.rs`.

use std::{error::Error, ffi::OsString, io, path::Path};

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::{
    error_chain::chain_text,
    keystore::{KeyLossReason, TemporaryReason},
};
use pigeon_sdk::{
    DeviceId, LinkingError, OwnProfilePart, ProfileError, SendError,
    error::{SdkError, TransportError},
    linking::{NotSent, RefusalOutcome, StepFourError, WipeReason, Withdrawal},
    linking_code::LinkingCodeError,
    new_device_draft::{ActivationError, LeftoverClass, PublishKeysError},
};

use crate::commands::{
    CommandError,
    linking::{
        LinkingFailure, SENT_NOTE, SendStage, after_send as told_after_the_send,
        cancelled_while_inviting, gate_refused, refusal_told, send_refused, send_stage,
        step_four_failure, wiped, with_the_withdrawal,
    },
};

fn line(failure: LinkingFailure) -> String {
    let error: CommandError = failure.into();
    assert!(matches!(error, CommandError::Linking(_)), "{error:?}");
    chain_text(&error)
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
            "no code was shown: the linking code has expired or is unknown".to_owned(),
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
            format!("not linked; {WIPED}: {}", LinkingError::NewDeviceKeys),
        ),
        (
            line(LinkingFailure::CancelledWhileInviting),
            "cancelled: nothing was received; the code no longer works (at the latest when its 2 \
             minutes end)"
                .to_owned(),
        ),
        (
            line(LinkingFailure::CancelledCodeMayBeLive),
            "cancelled: nothing was received; the node did not confirm that the code was \
             withdrawn, so it may still work until its 2 minutes end"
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
                "the account lists this device as device 3: revoke device 3 from the existing \
                 device (revoke-device) and link again. Its profile could not be written and \
                 everything received was wiped: {}",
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

/// ADR 0025 R19: a profile the activation wrote (it did not open, or its
/// directory sync failed after the rename) is the profile of a listed device,
/// so its line says to open it again and never to revoke the device; a refusal
/// before the write keeps the revoke line.
#[test]
fn a_written_profile_is_never_told_to_revoke_the_device() {
    let device = DeviceId::new(3).unwrap();
    for reason in [
        ActivationError::NotOpened(ProfileError::DeviceIdMismatch),
        ActivationError::WrittenUnsynced(io::Error::other("directory sync failed").into()),
    ] {
        let cause = reason.source().map(ToString::to_string).unwrap();
        let printed = line(LinkingFailure::activation_failed(device, reason));
        assert!(!printed.to_lowercase().contains("revoke"), "{printed}");
        assert!(
            printed.starts_with(
                "this device is linked as device 3 and its profile is written, but it was not \
                 opened"
            ),
            "{printed}"
        );
        assert!(
            printed.contains("open it again with the same --profile path and password"),
            "{printed}"
        );
        assert_eq!(printed.matches(&cause).count(), 1, "{printed}");
    }
    let not_written = line(LinkingFailure::activation_failed(
        device,
        ActivationError::NotListed,
    ));
    assert!(
        not_written.starts_with(
            "the account lists this device as device 3: revoke device 3 from the existing device"
        ),
        "{not_written}"
    );
}

/// The directory the leftover lines are tested with.
const LEFTOVER_DIRECTORY: &str = "/data/pigeon";

/// The names the SDK lists for a database called `database_name`: its key file, its staging
/// database and the journal of that.
fn leftover_names(database_name: &str) -> Vec<OsString> {
    ["rootkey", "creating", "creating-journal"]
        .map(|tail| OsString::from(format!("{database_name}.{tail}")))
        .to_vec()
}

fn leftover_line(class: LeftoverClass, directory: &str, file_names: &[OsString]) -> String {
    LinkingFailure::leftover_line(class, Path::new(directory), file_names)
}

/// ADR 0025 R19: files proved the leftover of an activation, whose removal
/// failed, are named with their directory, and the user gets both ways out.
#[test]
fn the_not_removed_line_names_the_directory_and_the_files_of_the_list() {
    assert_eq!(
        leftover_line(
            LeftoverClass::NotRemoved,
            LEFTOVER_DIRECTORY,
            &leftover_names("profile.db")
        ),
        "the files of a device activation that did not finish could not all be removed from \
         /data/pigeon: remove profile.db.rootkey, profile.db.creating and \
         profile.db.creating-journal there, or link this device again with the same --profile \
         path, which removes them first"
    );
}

/// The list is the whole of what is named: a shorter list names fewer files,
/// and one file is named alone.
#[test]
fn the_not_removed_line_names_exactly_the_listed_files() {
    let named = |names: &[&str]| {
        let names: Vec<OsString> = names.iter().map(OsString::from).collect();
        leftover_line(LeftoverClass::NotRemoved, LEFTOVER_DIRECTORY, &names)
    };
    assert!(
        named(&["a.db.x"]).contains("remove a.db.x there"),
        "{}",
        named(&["a.db.x"])
    );
    assert!(
        named(&["a.db.x", "a.db.y"]).contains("remove a.db.x and a.db.y there"),
        "{}",
        named(&["a.db.x", "a.db.y"])
    );
}

/// A path that could not be checked (its lock held by another pigeon, a name
/// unreadable) may hold a live profile: its line names no file to remove,
/// whatever list it is given.
#[test]
fn the_not_checked_line_names_no_file_to_remove() {
    let names = leftover_names("profile.db");
    let printed = leftover_line(LeftoverClass::NotChecked, LEFTOVER_DIRECTORY, &names);
    assert_eq!(
        printed,
        "the files of a device activation that did not finish at /data/pigeon could not be \
         checked (another pigeon may be using this profile path): link this device again with \
         the same --profile path once it has ended, which removes them first"
    );
    for named in &names {
        assert!(
            !printed.contains(&*named.to_string_lossy()),
            "{named:?}: {printed}"
        );
    }
}

/// A control character in the directory or in a file name (a newline, a
/// carriage return, a terminal escape) is escaped: the line stays one line with
/// no control character, and two paths that differ only there print differently.
#[test]
fn a_path_with_a_newline_stays_one_line() {
    let directory = "/data/a\nb\r\u{1b}[2Jc";
    let names = leftover_names("pro\nfile.db");
    for class in [LeftoverClass::NotRemoved, LeftoverClass::NotChecked] {
        let printed = leftover_line(class, directory, &names);
        assert_eq!(printed.lines().count(), 1, "{class:?}: {printed:?}");
        assert!(
            !printed.chars().any(char::is_control),
            "{class:?}: {printed:?}"
        );
        for visible in ["/data/a", "[2Jc"] {
            assert!(printed.contains(visible), "{class:?}: {printed:?}");
        }
        let without_the_newline = leftover_line(class, "/data/ab\r\u{1b}[2Jc", &names);
        assert_ne!(printed, without_the_newline, "{class:?}");
    }
    let name_with_a_newline = leftover_line(LeftoverClass::NotRemoved, LEFTOVER_DIRECTORY, &names);
    assert!(
        name_with_a_newline.contains("pro\\nfile.db.rootkey"),
        "{name_with_a_newline:?}"
    );
    assert_ne!(
        name_with_a_newline,
        leftover_line(
            LeftoverClass::NotRemoved,
            LEFTOVER_DIRECTORY,
            &leftover_names("profile.db")
        )
    );
}

#[test]
fn every_existing_device_end_before_the_send_says_nothing_was_sent() {
    let table = [
        (
            line(LinkingFailure::CodeRefused(LinkingError::Code(
                LinkingCodeError::NotALinkingCode,
            ))),
            "nothing was sent: this is not a valid linking code".to_owned(),
        ),
        (
            line(LinkingFailure::CodeRefused(
                LinkingError::CodeUnknownOrExpired,
            )),
            "nothing was sent: the linking code has expired or is unknown".to_owned(),
        ),
        (
            line(LinkingFailure::CodeRefused(LinkingError::PeerIdMismatch)),
            format!("nothing was sent: {}", LinkingError::PeerIdMismatch),
        ),
        (
            line(LinkingFailure::CheckCodeNotConfirmed),
            "not sent: the check code was not confirmed; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::WrongPassword),
            "the password is wrong; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::GateUnavailable(
                ProfileError::AccountMismatch,
            )),
            format!("nothing was sent: {}", ProfileError::AccountMismatch),
        ),
        (
            line(LinkingFailure::NoGatePassword),
            "no password was read to confirm the send; nothing was sent".to_owned(),
        ),
        (
            line(LinkingFailure::MailboxUnavailable(
                SdkError::OwnRecordsNotPublished,
            )),
            format!("nothing was sent: {}", SdkError::OwnRecordsNotPublished),
        ),
        (
            line(LinkingFailure::NotSent(SendError::OwnDeviceRemoved)),
            "nothing was sent: this device was removed from its account".to_owned(),
        ),
        (
            line(LinkingFailure::NotSent(SendError::OwnKeyStandby)),
            "nothing was sent: this device is on standby: it links no device".to_owned(),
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
                "{SENT_NOTE} The send did not finish and the account may have reached the new \
                 device: {}",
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
            format!(
                "{SENT_NOTE} Nothing was listed: {}",
                LinkingError::ReplyKeyKnown
            ),
        ),
        (
            line(LinkingFailure::NotTheAuthorizedAccount(
                StepFourError::NotTheAuthorizedAccount,
            )),
            format!(
                "nothing was signed: {}",
                StepFourError::NotTheAuthorizedAccount
            ),
        ),
        (
            line(LinkingFailure::ListingUnsettled(
                StepFourError::OutcomeUnknown,
            )),
            format!(
                "not linked. A device list that lists the new device may have reached a node: \
                 the next device list this device signs revokes that key (revoke-device or \
                 publish-device-list): {}",
                StepFourError::OutcomeUnknown
            ),
        ),
        (
            line(LinkingFailure::GrantsNotStored(
                ProfileError::AccountMismatch,
            )),
            format!(
                "this device cannot write to the new device until its write grants are given \
                 again; the new device is listed, but they could not be stored here: {}",
                ProfileError::AccountMismatch
            ),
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
        LinkingFailure::WrongPassword
    ));
    assert!(matches!(
        gate_refused(ProfileError::AccountMismatch),
        LinkingFailure::GateUnavailable(_)
    ));
}

/// Every end after the send says that the seed is out, also one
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
        chain_text(&removed),
        format!(
            "{SENT_NOTE} Nothing was listed: {}",
            CommandError::from(SdkError::OwnDeviceRemoved)
        )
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
    assert!(store.to_string().starts_with(SENT_NOTE), "{store}");
    assert_eq!(
        crate::profile::key_store_text(&store),
        Some(crate::profile::RETRY_TEXT)
    );
}

/// The part of the own profile that cannot be read, and the cause the send
/// keeps of it, as the line of the failure prints them.
const UNREADABLE_PART: &str = "what the provisioning carries of this device cannot be read";

#[test]
fn an_unreadable_part_of_the_profile_prints_the_part_and_its_cause_once() {
    let cause = SdkError::ClockUnusable.to_string();
    let error = CommandError::from(LinkingFailure::NotSent(SendError::OwnProfileUnreadable {
        part: OwnProfilePart::Device,
        source: Some(Box::new(SdkError::ClockUnusable)),
    }));
    let printed = crate::failure::lines(&error);
    assert_eq!(
        printed,
        [format!("nothing was sent: {UNREADABLE_PART}: {cause}")],
        "one line, no key store line"
    );
    assert_eq!(
        printed[0].matches(UNREADABLE_PART).count(),
        1,
        "{printed:?}"
    );
    assert_eq!(printed[0].matches(&cause).count(), 1, "{printed:?}");
}

#[test]
fn a_send_that_did_not_finish_prints_its_cause_once_after_the_note() {
    let cause = LinkingError::Transport(TransportError::TimedOut);
    let error = CommandError::from(LinkingFailure::SendUnfinished(SendError::Linking(
        cause.clone(),
    )));
    let printed = chain_text(&error);
    assert!(printed.starts_with(SENT_NOTE), "{printed}");
    assert_eq!(printed.matches(&cause.to_string()).count(), 1, "{printed}");
}

#[test]
fn a_failure_after_the_send_prints_its_cause_once_after_the_note() {
    let cause = CommandError::from(SdkError::OwnDeviceRemoved).to_string();
    let error = told_after_the_send(SdkError::OwnDeviceRemoved);
    let printed = chain_text(&error);
    assert_eq!(printed, format!("{SENT_NOTE} Nothing was listed: {cause}"));
    assert_eq!(printed.matches(&cause).count(), 1, "{printed}");
}

#[test]
fn a_wrong_password_of_the_gate_prints_no_refusal_of_the_key_wraps() {
    let refused = gate_refused(ProfileError::Protection(LocalProtectionError::Malformed));
    assert_eq!(
        crate::failure::lines(&CommandError::from(refused)),
        ["the password is wrong; nothing was sent"]
    );
}

#[test]
fn a_cancel_while_inviting_says_the_code_may_live_only_when_the_node_did_not_confirm() {
    for withdrawal in [Withdrawal::Confirmed, Withdrawal::NothingOpen] {
        assert!(
            matches!(
                cancelled_while_inviting(withdrawal),
                LinkingFailure::CancelledWhileInviting
            ),
            "{withdrawal:?}"
        );
    }
    assert!(matches!(
        cancelled_while_inviting(Withdrawal::Unconfirmed),
        LinkingFailure::CancelledCodeMayBeLive
    ));
}

#[test]
fn an_end_of_the_inviting_phase_adds_the_live_code_only_when_the_node_did_not_confirm() {
    let failed = || CommandError::from(LinkingFailure::NewDeviceFailed(LinkingError::Ended));
    for withdrawal in [Withdrawal::Confirmed, Withdrawal::NothingOpen] {
        let ended = with_the_withdrawal(failed(), withdrawal);
        assert!(
            matches!(
                ended,
                CommandError::Linking(LinkingFailure::NewDeviceFailed(_))
            ),
            "{withdrawal:?}: {ended:?}"
        );
    }
    let ended = with_the_withdrawal(failed(), Withdrawal::Unconfirmed);
    assert!(
        matches!(
            ended,
            CommandError::Linking(LinkingFailure::InvitationMayBeLive { .. })
        ),
        "{ended:?}"
    );
    assert_eq!(
        chain_text(&ended),
        format!(
            "the node did not confirm that the code was withdrawn, so it may still work until \
             its 2 minutes end: not linked; {WIPED}: {}",
            LinkingError::Ended
        )
    );
}
