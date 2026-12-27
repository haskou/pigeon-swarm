// SPDX-License-Identifier: AGPL-3.0-only
//! The open that tells a confirmed account from an unfinished one by type, the resend that
//! turns an unfinished profile into a confirmed one, and the start that only a confirmed one
//! has (ADR 0014 section 2.13, ADR 0028 section 2.9).
//!
//! Every state is made the way a profile comes to it: a creation whose first send was lost, a
//! creation that was never signed, an honest publication, a recovery mark, a linking record.
//! The closing of a test says which state it expects of the profile it opens.

use std::{future::poll_fn, sync::Arc, task::Poll};

use pigeon_platform::{keystore::Availability, monotonic::ManualMonotonicClock};
use pigeon_proto::directory::{DirectoryResponse, ErrorCode as DirectoryErrorCode, RecordKind};
use pigeon_store::error::{PrekeyError, StoreError};

use super::{
    Created, PASSWORD, TestClock, created_identity,
    first_resend::{Connector, IDENTITY_DOC, lost_at, remove_this_device, request},
    node_at, reopened_profile_at,
};
use crate::{
    ConfirmedProfile, OpenedAccount, Profile, ProfileError, ResendOutcome, UnfinishedProfile,
    UnfinishedState,
    error::{SdkError, StoreCause, TransportError, is_refusal},
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    profile::{
        ProtectionLevel, UnlockMode, UnlockRefusal,
        environment::ProfileEnvironment,
        test_environment::{CountingKeyStore, Script, with_key_store},
        tests::unlock_refusal::LOW_MEMORY,
    },
    scripted::ScriptedDirectories,
};

const RECOVERY_MARK: &str = "recovery.made.v1";

/// The open of the file of `created`, as a front end makes it: with the password alone, after the
/// identity that made the file is gone. `plant` runs on the profile before it is closed.
pub(super) fn open_after(
    created: Created,
    plant: impl FnOnce(&Profile),
) -> (tempfile::TempDir, OpenedAccount) {
    plant(&created.identity.profile);
    let Created {
        directory,
        identity,
        ..
    } = created;
    drop(identity);
    let opened = open_in(&directory, None).expect("the file opens with its password");
    (directory, opened)
}

pub(super) fn open_in(
    directory: &tempfile::TempDir,
    try_anyway: Option<crate::profile::TryAnyway>,
) -> Result<OpenedAccount, ProfileError> {
    OpenedAccount::open_in(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
        try_anyway,
    )
}

/// The profile of an open that must be unfinished, with the state it must have opened with.
pub(super) fn unfinished_in(
    opened: OpenedAccount,
    expected: &UnfinishedState,
) -> UnfinishedProfile {
    match opened {
        OpenedAccount::Unfinished(profile) => {
            assert_eq!(profile.state(), expected);
            profile
        }
        OpenedAccount::Confirmed(_) => panic!("opened confirmed, expected {expected:?}"),
        OpenedAccount::RestoreKeysNotPublished => {
            panic!("opened as a restore without published keys, expected {expected:?}")
        }
    }
}

fn confirmed_in(opened: OpenedAccount) -> ConfirmedProfile {
    match opened {
        OpenedAccount::Confirmed(profile) => profile,
        OpenedAccount::Unfinished(profile) => {
            panic!(
                "opened unfinished ({:?}), expected confirmed",
                profile.state()
            )
        }
        OpenedAccount::RestoreKeysNotPublished => {
            panic!("opened as a restore without published keys, expected confirmed")
        }
    }
}

/// An identity whose first publication was signed, kept and never confirmed.
pub(super) async fn unconfirmed_account() -> (Created, Connector, FaultPlan) {
    lost_at(IDENTITY_DOC).await
}

pub(super) fn unconfirmed_at_node_1() -> UnfinishedState {
    UnfinishedState::Unconfirmed {
        node_address: node_at(1),
    }
}

/// An identity whose first publication an honest node confirmed.
pub(super) async fn published_account() -> Created {
    let mut created = created_identity();
    created
        .identity
        .publish(&ScriptedDirectories::honest(), &request(), &TestClock)
        .await
        .unwrap();
    created
}

fn the_lock_is_free(directory: &tempfile::TempDir) -> bool {
    !matches!(
        Profile::open_existing_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open(),
        )
        .err(),
        Some(ProfileError::AlreadyOpen)
    )
}

#[tokio::test]
async fn a_never_signed_account_opens_unfinished_as_never_signed() {
    let (_directory, opened) = open_after(created_identity(), |_| {});

    drop(unfinished_in(opened, &UnfinishedState::NotSigned));
}

#[tokio::test]
async fn an_unconfirmed_account_opens_unfinished_with_the_node_of_its_records() {
    let (created, _connector, _plan) = unconfirmed_account().await;

    let (_directory, opened) = open_after(created, |_| {});

    drop(unfinished_in(opened, &unconfirmed_at_node_1()));
}

#[tokio::test]
async fn an_account_a_node_confirmed_opens_confirmed() {
    let (_directory, opened) = open_after(published_account().await, |_| {});

    drop(confirmed_in(opened));
}

#[tokio::test]
async fn a_recovery_whose_keys_are_published_opens_confirmed() {
    let (_directory, opened) = open_after(published_account().await, |profile| {
        profile.plant_record(RECOVERY_MARK, &[1]);
    });

    drop(confirmed_in(opened));
}

#[tokio::test]
async fn a_linked_profile_that_never_signed_a_first_record_opens_confirmed() {
    let (_directory, opened) = open_after(created_identity(), |profile| {
        profile.plant_listing_seen_at_activation(2);
    });

    drop(confirmed_in(opened));
}

#[tokio::test]
async fn a_restore_whose_keys_are_not_published_opens_as_that_answer_and_frees_the_lock() {
    let (created, _connector, _plan) = unconfirmed_account().await;

    let (directory, opened) = open_after(created, |profile| {
        profile.plant_record(RECOVERY_MARK, &[1]);
    });

    assert!(matches!(opened, OpenedAccount::RestoreKeysNotPublished));
    assert!(
        the_lock_is_free(&directory),
        "no profile is kept in that answer"
    );
}

#[tokio::test]
async fn a_damaged_first_publication_record_opens_as_no_account_and_frees_the_lock() {
    let (created, _connector, _plan) = unconfirmed_account().await;
    created
        .identity
        .profile
        .plant_record("publication.pending.v1", b"damaged");
    let Created {
        directory,
        identity,
        ..
    } = created;
    drop(identity);

    let refused = open_in(&directory, None);

    assert!(
        matches!(refused, Err(ProfileError::StoredRecordMalformed(_))),
        "a state that cannot be read is never read as confirmed"
    );
    assert!(the_lock_is_free(&directory));
}

#[tokio::test]
async fn a_damaged_recovery_mark_opens_as_no_account_and_frees_the_lock() {
    let (created, _connector, _plan) = unconfirmed_account().await;
    created.identity.profile.plant_record(RECOVERY_MARK, b"2");
    let Created {
        directory,
        identity,
        ..
    } = created;
    drop(identity);

    let refused = open_in(&directory, None);

    assert!(matches!(
        refused,
        Err(ProfileError::StoredRecordMalformed(_))
    ));
    assert!(the_lock_is_free(&directory));
}

fn low_memory() -> ProfileEnvironment {
    ProfileEnvironment::with_ports(
        Box::new(LOW_MEMORY),
        Box::new(ManualMonotonicClock::stopped()),
    )
}

#[tokio::test]
async fn the_token_of_try_anyway_opens_the_unfinished_account_once_through_the_one_open() {
    let (created, _connector, _plan) = unconfirmed_account().await;
    let (directory, opened) = open_after(created, |_| {});
    drop(opened);
    let path = directory.path().join("profile.db");
    let open = |token| OpenedAccount::open_in(&path, PASSWORD.as_bytes(), &low_memory(), token);

    let refused = open(None)
        .err()
        .expect("a reading below the check refuses the plain open");
    assert!(matches!(
        refused.unlock_refusal(),
        Some(UnlockRefusal::NotEnoughMemory(_))
    ));
    let token = refused
        .try_anyway()
        .expect("a refusal for memory gives a token");
    let opened = open(Some(token)).expect("the token opens the profile");
    drop(unfinished_in(opened, &unconfirmed_at_node_1()));

    let again = open(None)
        .err()
        .expect("the next plain open checks the reading again");
    assert!(matches!(
        again.unlock_refusal(),
        Some(UnlockRefusal::NotEnoughMemory(_))
    ));
}

#[test]
fn an_unfinished_and_a_confirmed_profile_tell_the_protection_of_each_level() {
    for (script, level) in [
        (
            Script::answering(Availability::Absent),
            ProtectionLevel::PasswordOnly,
        ),
        (Script::present(), ProtectionLevel::SystemLogin),
    ] {
        let (unfinished, confirmed) = with_key_store(&CountingKeyStore::new(script), || {
            let (_never_directory, never_signed) = open_after(created_identity(), |_| {});
            let (_linked_directory, linked) = open_after(created_identity(), |profile| {
                profile.plant_listing_seen_at_activation(2);
            });
            (
                unfinished_in(never_signed, &UnfinishedState::NotSigned).protection(),
                confirmed_in(linked).protection(),
            )
        });

        for protection in [unfinished, confirmed] {
            assert_eq!(protection.level(), level);
            assert_eq!(protection.mode(), UnlockMode::Password);
        }
    }
}

#[tokio::test]
async fn a_resend_the_node_serves_back_gives_a_confirmed_profile_after_one_dial() {
    let (created, connector, plan) = unconfirmed_account().await;
    let (_directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &unconfirmed_at_node_1());
    let dialled = plan.calls(Op::Connect(Connection::Directory));

    let outcome = unfinished.resend(&connector, &node_at(1), &TestClock).await;

    let ResendOutcome::Confirmed(confirmed) = outcome else {
        panic!("the honest node confirmed the kept records");
    };
    assert_eq!(plan.calls(Op::Connect(Connection::Directory)), dialled + 1);
    assert!(
        confirmed.device_account().is_ok(),
        "the confirmed profile reads its device account"
    );
}

#[tokio::test]
async fn a_failed_resend_gives_the_unfinished_profile_back_with_its_error_and_the_lock_held() {
    let (created, connector, plan) = unconfirmed_account().await;
    let (directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &unconfirmed_at_node_1());
    plan.set_rules([Rule::on(Op::PublishBundle).fails(TransportError::TimedOut)]);

    let outcome = unfinished.resend(&connector, &node_at(1), &TestClock).await;

    let ResendOutcome::StillUnfinished { profile, error } = outcome else {
        panic!("the bundle was lost, the profile is not confirmed");
    };
    assert_eq!(error, SdkError::Transport(TransportError::TimedOut));
    assert_eq!(profile.state(), &unconfirmed_at_node_1());
    assert!(
        matches!(
            Profile::open_existing_in(
                &directory.path().join("profile.db"),
                PASSWORD.as_bytes(),
                &ProfileEnvironment::for_open()
            )
            .err(),
            Some(ProfileError::AlreadyOpen)
        ),
        "the unfinished profile that came back holds the lock"
    );

    plan.set_rules([]);
    let again = profile.resend(&connector, &node_at(1), &TestClock).await;
    assert!(
        matches!(again, ResendOutcome::Confirmed(_)),
        "the same kept bytes finish when the node answers"
    );
}

/// What a resend came to when `change` ran on the profile right before the call `op`, which the
/// honest node then answered or, when `lost`, never got.
async fn resend_changed_at(
    op: Op,
    lost: bool,
    change: impl Fn(&Profile) + Send + Sync + 'static,
) -> ResendOutcome {
    let (created, connector, plan) = unconfirmed_account().await;
    let (path, seed) = (created.database_path(), created.seed.clone());
    let (_directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &unconfirmed_at_node_1());
    let hook = Arc::new(move || change(&reopened_profile_at(&path, &seed).unwrap()));
    let mut rules = vec![Rule::on(op).runs(hook)];
    if lost {
        rules.push(Rule::on(op).fails(TransportError::TimedOut));
    }
    plan.set_rules(rules);
    unfinished.resend(&connector, &node_at(1), &TestClock).await
}

/// The state and the error of a resend that must not have confirmed the profile.
fn still_unfinished_in(outcome: ResendOutcome) -> (UnfinishedState, SdkError) {
    let ResendOutcome::StillUnfinished { profile, error } = outcome else {
        panic!("the resend confirmed the profile");
    };
    (profile.state().clone(), error)
}

/// The last call of a resend: after it, the send ends `Ok`.
const LAST_CALL: Op = Op::FetchRecord(RecordKind::DeviceList);

#[tokio::test]
async fn a_profile_that_reads_confirmed_after_a_failed_send_is_confirmed() {
    let outcome = resend_changed_at(Op::PublishBundle, true, |profile| {
        profile.plant_listing_seen_at_activation(2);
    })
    .await;

    assert!(matches!(outcome, ResendOutcome::Confirmed(_)));
}

#[tokio::test]
async fn a_profile_that_reads_unfinished_after_a_send_that_ended_well_is_not_confirmed() {
    let outcome = resend_changed_at(LAST_CALL, false, |profile| {
        profile.forget_record("own.records.v1");
    })
    .await;

    assert_eq!(
        still_unfinished_in(outcome),
        (UnfinishedState::NotSigned, SdkError::FirstRecordsNotKept)
    );
}

#[tokio::test]
async fn a_state_that_cannot_be_read_after_the_send_leaves_the_state_the_profile_had() {
    // A mark of a recovery that is not exactly the mark makes the state unreadable.
    let damage = |profile: &Profile| profile.plant_record(RECOVERY_MARK, b"2");

    let after_an_answer = resend_changed_at(LAST_CALL, false, damage).await;
    let after_a_failure = resend_changed_at(Op::PublishBundle, true, damage).await;

    assert_eq!(
        still_unfinished_in(after_an_answer),
        (
            unconfirmed_at_node_1(),
            SdkError::Store(StoreCause(StoreError::Prekey(
                PrekeyError::PrivatePrekeysChanged
            )))
        ),
        "the error of the read"
    );
    assert_eq!(
        still_unfinished_in(after_a_failure),
        (
            unconfirmed_at_node_1(),
            SdkError::Transport(TransportError::TimedOut)
        ),
        "the error of the send"
    );
}

#[tokio::test]
async fn a_removed_device_with_unconfirmed_first_records_stays_unfinished() {
    let (created, connector, plan) = unconfirmed_account().await;
    remove_this_device(&created);
    let (_directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &unconfirmed_at_node_1());
    let dialled = plan.calls(Op::Connect(Connection::Directory));

    let outcome = unfinished.resend(&connector, &node_at(1), &TestClock).await;

    let ResendOutcome::StillUnfinished { profile, error } = outcome else {
        panic!("a removed device sends nothing and confirms nothing");
    };
    assert_eq!(error, SdkError::OwnDeviceRemoved);
    assert_eq!(profile.state(), &unconfirmed_at_node_1());
    assert_eq!(plan.calls(Op::Connect(Connection::Directory)), dialled);
}

#[tokio::test]
async fn a_dropped_resend_frees_the_lock_and_keeps_the_records() {
    let (created, connector, plan) = unconfirmed_account().await;
    let (directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &unconfirmed_at_node_1());
    plan.set_rules([Rule::on(Op::PublishBundle).delays()]);
    let sent = plan.calls(Op::PublishBundle);

    let address = node_at(1);
    let mut resend = Box::pin(unfinished.resend(&connector, &address, &TestClock));
    let mut polls = 0;
    while plan.calls(Op::PublishBundle) == sent {
        polls += 1;
        assert!(polls < 1_000_000, "the bundle is never published");
        let ended = poll_fn(|context| Poll::Ready(resend.as_mut().poll(context).is_ready())).await;
        assert!(!ended, "the node never answers the bundle");
        tokio::task::yield_now().await;
    }
    drop(resend);

    let again = open_in(&directory, None).expect("the dropped resend freed the lock");
    drop(unfinished_in(again, &unconfirmed_at_node_1()));
}

/// The answer of a node that takes no new account to the call `op`, in the form of a mailbox
/// answer (`directory_form` is false) or of a directory answer.
fn closed_answer(op: Op, directory_form: bool) -> Rule {
    if directory_form {
        Rule::on(op).answers(DirectoryResponse::error(
            DirectoryErrorCode::RegistrationClosed,
        ))
    } else {
        Rule::on(op).fails(TransportError::Rejected(
            pigeon_proto::mailbox_v1::ErrorCode::RegistrationClosed,
        ))
    }
}

#[tokio::test]
async fn a_node_closed_to_new_accounts_refuses_the_first_publication_and_the_resend_by_name() {
    let mut forms = 0;
    for directory_form in [false, true] {
        for op in [
            IDENTITY_DOC,
            Op::PublishRecord(RecordKind::DeviceList),
            Op::PublishBundle,
            Op::PublishPrekeys,
        ] {
            let rule = closed_answer(op, directory_form);
            // The first publication.
            let mut created = created_identity();
            let plan = FaultPlan::new([rule.clone()]);
            let connector = Faulty::new(ScriptedDirectories::honest(), plan.clone());
            let published = created
                .identity
                .publish(&connector, &request(), &TestClock)
                .await;
            assert_eq!(
                published.err(),
                Some(SdkError::RegistrationClosed),
                "{op:?}"
            );
            assert_eq!(
                created.identity.profile.first_publication().unwrap(),
                crate::FirstPublication::Unconfirmed {
                    node_address: node_at(1)
                },
                "{op:?}: the kept state stays unconfirmed"
            );

            // The resend of the same kept records.
            plan.set_rules([rule]);
            let resent = created
                .identity
                .profile
                .resend_first_publication(&connector, &node_at(1), &TestClock)
                .await;
            assert_eq!(resent.err(), Some(SdkError::RegistrationClosed), "{op:?}");
            assert_eq!(
                created.identity.profile.first_publication().unwrap(),
                crate::FirstPublication::Unconfirmed {
                    node_address: node_at(1)
                }
            );
            forms += 1;
        }
    }
    assert_eq!(forms, 8);
}

#[test]
fn the_closed_answer_is_still_a_refusal_in_both_forms_and_a_failure_of_the_node_is_not_closed() {
    use crate::registration::is_registration_closed;

    let mailbox = TransportError::Rejected(pigeon_proto::mailbox_v1::ErrorCode::RegistrationClosed);
    let directory = TransportError::DirectoryRefused {
        code: DirectoryErrorCode::RegistrationClosed,
        current: None,
    };
    assert!(is_registration_closed(&mailbox) && is_refusal(&mailbox));
    assert!(is_registration_closed(&directory) && is_refusal(&directory));
    for other in [
        TransportError::Rejected(pigeon_proto::mailbox_v1::ErrorCode::Denied),
        TransportError::DirectoryRefused {
            code: DirectoryErrorCode::Stale,
            current: None,
        },
        TransportError::TimedOut,
    ] {
        assert!(!is_registration_closed(&other), "{other:?}");
    }
}
