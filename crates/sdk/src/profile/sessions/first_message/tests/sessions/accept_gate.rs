// SPDX-License-Identifier: AGPL-3.0-only
//! The answer to a message request and a first send, for an account whose own keys are marked
//! changed (ADR 0025 section 10, "Verification"; ADR 0021 section 2.5): both are refused with one
//! typed error, before any node is asked when the mark is stored already, and only the contact and
//! its mark may have changed after it. The profile files are compared whole, before and after.
//! Real profiles, sessions and records; the node is the mesh double.

use pigeon_store::error::{ContactError, StoreError};

use super::{
    confirmation::{alices_devices, alices_list},
    identity_change::{conflicting_doc, marks_a_change_of, verifies},
    outbox_paths::set_before_directory,
    pending_scene::{Kept, parties, reconfirms, start},
    request_delete::holds_request_of,
    revoked_support::revoking_list,
    send_conflict::OtherHandle,
    *,
};
use crate::{
    error::StoreCause, messenger::SendReport,
    profile::directory::stored_contacts::tests::set_before_accept_commit,
};

/// The two user actions that make the writer of an open request an accepted correspondent.
#[derive(Clone, Copy, Debug)]
enum Action {
    Accept,
    FirstSend,
}

const ACTIONS: [Action; 2] = [Action::Accept, Action::FirstSend];

impl Action {
    async fn run(self, run: &mut Kept<'_>) -> Result<SendReport, SdkError> {
        match self {
            Self::Accept => {
                let accepted = run
                    .messenger
                    .accept(&mut run.inbox, &run.card, &run.network)
                    .await?;
                Ok(accepted.into_reply().unwrap())
            }
            Self::FirstSend => run.send(b"to bob").await,
        }
    }
}

type Rows = Vec<(String, Vec<u8>)>;

/// The names of the rows that are not the same in `before` and `after`, in order.
fn changed_rows(before: &Rows, after: &Rows) -> Vec<String> {
    let mut names: Vec<String> = before
        .iter()
        .filter(|row| !after.contains(row))
        .chain(after.iter().filter(|row| !before.contains(row)))
        .map(|(name, _)| name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn trust_row(of: &Party) -> String {
    format!(
        "trust.v1.{}",
        pigeon_crypto::hex::encode(of.account_id().as_bytes())
    )
}

/// Alice, to whom Bob wrote a first message that nobody answered, and Bob.
pub(super) async fn asked() -> (
    Party,
    Party,
    super::history::OneNode,
    pigeon_platform::clock::ManualClock,
) {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let first = send(&bob, &mut alice, b"may I?").await.unwrap();
    open(&alice, &first).unwrap();
    (alice, bob, node, clock)
}

/// A hook in which another handle of the profile of `alice` stores the mark of `bob`.
fn another_handle_marks(alice: &Party, bob: &Party) -> impl FnMut() + 'static {
    let other = OtherHandle::of(alice, bob);
    let (peer, doc, list) = (
        bob.account_id(),
        conflicting_doc(bob),
        bob.device_list.clone(),
    );
    move || {
        let refused = other.profile.accept_contact_crypto(&peer, &doc, &list);
        assert!(refused.is_err());
    }
}

/// The account of `bob` was not accepted, nothing went to any node for him, and his request
/// waits as before.
fn assert_not_accepted(run: &Kept<'_>, bob: &Party) {
    assert!(
        !run.alice
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
    assert!(holds_request_of(run.alice, bob), "the request still waits");
    assert_eq!(run.mesh.intro_attempts() + run.mesh.all_put_attempts(), 0);
}

#[tokio::test]
async fn a_stored_mark_refuses_both_actions_before_any_node_and_changes_no_row() {
    for verified in [false, true] {
        for action in ACTIONS {
            let (alice, bob, node, clock) = asked().await;
            let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
            if verified {
                verifies(&alice, &bob);
            }
            marks_a_change_of(&alice.profile, &bob);
            let (before, requests) = (every_row_of(&alice), run.requests());

            let refused = action.run(&mut run).await;

            assert_eq!(
                refused.err(),
                Some(SdkError::ChangedIdentityNotAccepted),
                "{action:?}, verified: {verified}"
            );
            assert_eq!(run.requests(), requests, "{action:?}: no node was asked");
            assert_eq!(every_row_of(&alice), before, "{action:?}: nothing changed");
            assert_not_accepted(&run, &bob);
        }
    }
}

#[tokio::test]
async fn a_mark_stored_while_the_node_is_asked_refuses_both_actions_and_is_all_that_changed() {
    for active in [true, false] {
        for action in ACTIONS {
            let (alice, bob, node, clock) = asked().await;
            let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
            if !active {
                // Decided before the list with no active device, which would be another error.
                run.serve(revoking_list(&bob, FIRST_VERSION + 1)).await;
            }
            // The other handle is opened first: an open writes rows of its own.
            let marks = another_handle_marks(&alice, &bob);
            let before = every_row_of(&alice);
            let hook = set_before_directory(marks);

            let refused = action.run(&mut run).await;
            drop(hook);

            assert_eq!(
                refused.err(),
                Some(SdkError::ChangedIdentityNotAccepted),
                "{action:?}, active: {active}"
            );
            if active {
                assert_eq!(
                    changed_rows(&before, &every_row_of(&alice)),
                    [trust_row(&bob)],
                    "{action:?}"
                );
            }
            assert_not_accepted(&run, &bob);
        }
    }
}

/// A list of Bob at the version Alice holds that is another list: the contact rules refuse it.
fn fork_of_the_list(bob: &Party) -> Vec<u8> {
    let mut devices = alices_devices(bob);
    devices
        .add(
            DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    alices_list(bob, FIRST_VERSION, &devices)
}

#[tokio::test]
async fn refused_records_give_the_refusal_of_the_acceptance_only_when_the_account_is_marked() {
    for marked in [false, true] {
        for action in ACTIONS {
            let (alice, bob, node, clock) = asked().await;
            let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
            run.serve(fork_of_the_list(&bob)).await;
            let hook = marked.then(|| set_before_directory(another_handle_marks(&alice, &bob)));

            let refused = action.run(&mut run).await;
            drop(hook);

            let error = refused.unwrap_err();
            if marked {
                assert_eq!(error, SdkError::ChangedIdentityNotAccepted, "{action:?}");
            } else {
                assert!(
                    matches!(error, SdkError::PeerRecord(_)),
                    "{action:?}: {error:?}"
                );
            }
            assert_not_accepted(&run, &bob);
        }
    }
}

#[tokio::test]
async fn a_mark_stored_between_the_two_commits_refuses_both_actions_and_is_all_that_changed() {
    for action in ACTIONS {
        let (alice, bob, node, clock) = asked().await;
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
        // The other handle is opened first: an open writes rows of its own.
        let marks = another_handle_marks(&alice, &bob);
        let before = every_row_of(&alice);
        let hook = set_before_accept_commit(marks);

        let refused = action.run(&mut run).await;
        drop(hook);

        assert_eq!(
            refused.err(),
            Some(SdkError::ChangedIdentityNotAccepted),
            "{action:?}"
        );
        assert_eq!(
            changed_rows(&before, &every_row_of(&alice)),
            [trust_row(&bob)],
            "{action:?}: the contact is read again in the transaction that accepts"
        );
        assert_not_accepted(&run, &bob);
    }
}

#[tokio::test]
async fn a_contact_changed_between_the_two_commits_accepts_nobody_and_sends_nothing() {
    for action in ACTIONS {
        let (alice, bob, node, clock) = asked().await;
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
        let other = OtherHandle::of(&alice, &bob);
        let (peer, doc, newer) = (
            bob.account_id(),
            bob.identity_doc.clone(),
            alices_list(&bob, FIRST_VERSION + 1, &alices_devices(&bob)),
        );
        let hook = set_before_accept_commit(move || {
            other
                .profile
                .accept_contact_crypto(&peer, &doc, &newer)
                .unwrap();
        });

        let refused = action.run(&mut run).await;
        drop(hook);

        assert_eq!(
            refused.err(),
            Some(SdkError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactChanged
            )))),
            "{action:?}"
        );
        assert_not_accepted(&run, &bob);
    }
}

/// The control of the refusals, and the way out: the same mark, reconfirmed, lets each action go.
#[tokio::test]
async fn a_reconfirmed_account_is_accepted_by_both_actions_and_the_request_ends() {
    for action in ACTIONS {
        let (alice, bob, node, clock) = asked().await;
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
        marks_a_change_of(&alice.profile, &bob);
        assert!(action.run(&mut run).await.is_err());
        reconfirms(&alice, &bob);

        let report = action.run(&mut run).await.unwrap();

        assert!(!report.identity_changed(), "{action:?}");
        assert!(
            alice
                .profile
                .is_correspondent_crypto(&bob.account_id())
                .unwrap()
        );
        assert!(!holds_request_of(&alice, &bob), "{action:?}");
    }
}

/// An account that was accepted before the mark keeps the gate of a send: verified is blocked with
/// the error of a verified contact, unverified goes with the warning.
#[tokio::test]
async fn an_account_accepted_before_the_mark_keeps_the_gate_of_a_send() {
    for verified in [false, true] {
        for action in ACTIONS {
            let (alice, bob, node, clock) = asked().await;
            let mut run = Kept::stored(&alice, &bob, node, clock).await;
            if verified {
                verifies(&alice, &bob);
            }
            marks_a_change_of(&alice.profile, &bob);

            let outcome = action.run(&mut run).await;

            if verified {
                assert_eq!(outcome.err(), Some(SdkError::VerifiedIdentityChanged));
            } else {
                assert!(outcome.unwrap().identity_changed(), "{action:?}");
            }
        }
    }
}
