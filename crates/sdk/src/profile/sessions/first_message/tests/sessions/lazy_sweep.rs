// SPDX-License-Identifier: AGPL-3.0-only
//! When the rows of a key that a contact revoked are swept (ADR 0011 section 2.6 point 6.5): the
//! open leaves them, and no session, queued copy or received grant of an account is used before
//! the rows of that account are swept. Real profiles and signed lists; the rows are planted back,
//! as a crash would leave them.

use pigeon_core::outbox::state::{DeliveryState, DropReason};
use pigeon_crypto::identity_records::device_list::RemoteDevice;

use super::{
    own_support::holds_grant,
    revoked_support::*,
    revoked_sweep_rows::{
        Sibling, alice_with_a_session, copy_state, learn_revoked_siblings, plant_grant_and_copy,
    },
    *,
};
use crate::{
    error::StoreCause,
    profile::{QueueCopy, directory::revoked_rows::fault_hook},
};
use pigeon_store::error::StoreError;

/// The session, the grant and the queued copy of a revoked device of a contact.
struct LeftOver {
    sibling: Sibling,
    copy: QueueCopy,
}

impl LeftOver {
    /// Plants the three for `sibling`, with `row` as the session.
    fn of(owner: &Party, sibling: Sibling, row: &[u8]) -> Self {
        plant(owner, &sibling.row_name, row);
        let copy = plant_grant_and_copy(owner, &sibling.device);
        Self { sibling, copy }
    }

    /// Whether the three are there; the sweep removes them together.
    fn is_there(&self, owner: &Party) -> bool {
        let device = &self.sibling.device;
        let there = [
            value_at(owner, &self.sibling.row_name).is_some(),
            holds_grant(owner, device.account_id(), device.key()),
            copy_state(owner, device, &self.copy)
                != Some(DeliveryState::Dropped(DropReason::Revoked)),
        ];
        assert!(
            there == [true; 3] || there == [false; 3],
            "the session, the grant and the copy go together: {there:?}"
        );
        there[0]
    }
}

/// Alice with a session with Bob and one with Carol, each of whom revoked a sibling device.
async fn two_contacts() -> (Party, [Party; 2], [Vec<u8>; 2]) {
    let (alice, bob, bobs_row) = alice_with_a_session().await;
    let mut carol = party("carol", 3).await;
    send(&alice, &mut carol, b"hello carol").await.unwrap();
    let carols_row = alice.row_for(&carol).unwrap();
    (alice, [bob, carol], [bobs_row, carols_row])
}

/// One use of what is stored for the account of a device: the name of the case and the use, which
/// must find nothing of the revoked `device`.
type Use = (&'static str, fn(&Party, &RemoteDevice));

const USES: [Use; 10] = [
    ("the copy that goes next", |owner, device| {
        let head = owner
            .profile
            .queue_head(&address_of(device), &OwnMailboxes::unread(b"public"))
            .unwrap();
        assert!(head.is_none());
    }),
    ("the pending texts", |owner, device| {
        let pending = owner.profile.pending_copies(&address_of(device)).unwrap();
        assert!(pending.is_empty());
    }),
    ("the copies that wait for an answer", |owner, device| {
        let due = owner.profile.due_copies(&address_of(device), u64::MAX);
        assert_eq!(due.unwrap().len(), 0);
    }),
    ("whether a copy that waits is due", |owner, device| {
        let due = owner
            .profile
            .holds_due_copy(&address_of(device), &public(), u64::MAX);
        assert!(!due.unwrap());
    }),
    ("the end of the copies past their age", |owner, device| {
        owner
            .profile
            .expire_queued_for_account(device.account_id(), &OwnMailboxes::unread(b"public"))
            .unwrap();
    }),
    (
        "the drop of the copies of other devices",
        |owner, device| {
            let dropped = owner
                .profile
                .drop_outside(device.account_id(), &[])
                .unwrap();
            assert_eq!(dropped, 0);
        },
    ),
    ("what the outbox still holds", |owner, device| {
        owner.profile.outbox_left_rows(device.account_id()).unwrap();
    }),
    ("the grant of a device", |owner, device| {
        assert!(
            owner
                .profile
                .held_grant(device, &public())
                .unwrap()
                .is_none()
        );
    }),
    ("the version of a grant", |owner, device| {
        let version = owner.profile.held_grant_version(device, &public());
        assert!(version.unwrap().is_none());
    }),
    ("whether the account gave a grant", |owner, device| {
        assert!(
            !owner
                .profile
                .sweep_and_check_grants_of(device.account_id())
                .unwrap()
        );
    }),
];

fn address_of(device: &RemoteDevice) -> SessionRecordAddress {
    SessionRecordAddress::of(device).unwrap()
}

#[tokio::test]
async fn no_send_and_no_receive_meets_a_left_over_row_before_the_sweep() {
    let (mut alice, [mut bob, carol], [bobs_row, carols_row]) = two_contacts().await;
    let bobs = learn_revoked_siblings(&alice, &bob, &[9]).remove(0);
    let carols = learn_revoked_siblings(&alice, &carol, &[9]).remove(0);
    let bobs = LeftOver::of(&alice, bobs, &bobs_row);
    let carols = LeftOver::of(&alice, carols, &carols_row);

    alice.restart();

    assert!(bobs.is_there(&alice) && carols.is_there(&alice), "the open");
    send(&alice, &mut bob, b"again").await.unwrap();
    assert!(!bobs.is_there(&alice), "swept before the send");
    assert!(carols.is_there(&alice), "of another account");

    alice.restart();
    let to_alice = send(&bob, &mut alice, b"hello alice").await.unwrap();
    open(&alice, &to_alice).unwrap();

    assert!(!carols.is_there(&alice), "every account, before a receive");
    assert_eq!(alice.row_for(&carol), Some(carols_row), "the live key");
}

#[tokio::test]
async fn every_use_of_a_stored_row_of_a_contact_comes_after_the_sweep_of_its_rows() {
    let (mut alice, [bob, carol], [bobs_row, carols_row]) = two_contacts().await;
    let carols = learn_revoked_siblings(&alice, &carol, &[9]).remove(0);
    let carols = LeftOver::of(&alice, carols, &carols_row);
    let mut devices = learn_revoked_siblings(&alice, &bob, &[2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);

    for (case, used) in USES {
        let left = LeftOver::of(&alice, devices.remove(0), &bobs_row);
        alice.restart();
        assert!(left.is_there(&alice), "{case}: the open");

        used(&alice, &left.sibling.device);

        assert!(!left.is_there(&alice), "{case}");
        assert!(carols.is_there(&alice), "{case}: another account");
    }
}

#[tokio::test]
async fn the_grants_of_a_revoked_key_are_not_listed_for_a_new_device() {
    let (mut alice, [bob, carol], [bobs_row, carols_row]) = two_contacts().await;
    let bobs = learn_revoked_siblings(&alice, &bob, &[9]).remove(0);
    let carols = learn_revoked_siblings(&alice, &carol, &[9]).remove(0);
    let bobs = LeftOver::of(&alice, bobs, &bobs_row);
    let carols = LeftOver::of(&alice, carols, &carols_row);
    plant_grant_and_copy(&alice, &bob.remote());
    alice.restart();
    assert!(bobs.is_there(&alice) && carols.is_there(&alice), "the open");

    let listed = alice.profile.received_grants().unwrap();

    assert_eq!(listed.len(), 1, "the grant of the live key alone");
    assert!(!bobs.is_there(&alice) && !carols.is_there(&alice));
}

#[tokio::test]
async fn a_failed_sweep_fails_that_send_and_is_tried_again() {
    let (mut alice, [mut bob, _carol], [bobs_row, _]) = two_contacts().await;
    let bobs = learn_revoked_siblings(&alice, &bob, &[9]).remove(0);
    let bobs = LeftOver::of(&alice, bobs, &bobs_row);
    alice.restart();
    let stored = snapshot(&alice);

    {
        let _fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
        for _ in 0..2 {
            assert_eq!(
                send(&alice, &mut bob, b"again").await.err(),
                Some(SdkError::Store(StoreCause(StoreError::BackendFault(None))))
            );
        }
        assert!(snapshot(&alice) == stored, "nothing was sealed or swept");
    }
    send(&alice, &mut bob, b"again").await.unwrap();

    assert!(!bobs.is_there(&alice), "the next send swept first");
}

#[tokio::test]
async fn a_failed_sweep_fails_that_receive_and_the_blob_opens_later() {
    let (mut alice, [bob, carol], [_, carols_row]) = two_contacts().await;
    let sibling = learn_revoked_siblings(&alice, &carol, &[9]).remove(0);
    let left_over = LeftOver::of(&alice, sibling, &carols_row);
    let sealed = send(&bob, &mut alice, b"hello alice").await.unwrap();
    alice.restart();
    let stored = snapshot(&alice);

    {
        let _fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
        assert!(matches!(
            open(&alice, &sealed),
            Err(ReceiveError::Store(StoreCause(StoreError::BackendFault(
                None
            ))))
        ));
        assert!(snapshot(&alice) == stored, "nothing was opened or swept");
    }

    assert!(open(&alice, &sealed).is_ok(), "the same blob opens");
    assert!(!left_over.is_there(&alice), "and the sweep ran before it");
}

#[tokio::test]
async fn an_idle_thread_sweeps_one_account_a_step_and_then_has_none_left() {
    let (mut alice, [bob, carol], [bobs_row, carols_row]) = two_contacts().await;
    let bobs = learn_revoked_siblings(&alice, &bob, &[9]).remove(0);
    let carols = learn_revoked_siblings(&alice, &carol, &[9]).remove(0);
    let bobs = LeftOver::of(&alice, bobs, &bobs_row);
    let carols = LeftOver::of(&alice, carols, &carols_row);
    alice.restart();

    {
        let _fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
        assert_eq!(
            alice.profile.sweep_next_contact(),
            Err(StoreError::BackendFault(None))
        );
    }
    let steps: [_; 4] = std::array::from_fn(|_| {
        let more = alice.profile.sweep_next_contact();
        (more, [&bobs, &carols].map(|left| left.is_there(&alice)))
    });

    let (more, [bobs_left, carols_left]) = &steps[0];
    assert_eq!(more, &Ok(true));
    assert_ne!(bobs_left, carols_left, "the first step swept one of them");
    assert_eq!(steps[1], (Ok(true), [false; 2]), "the second the other");
    assert_eq!(
        steps[2..],
        [(Ok(false), [false; 2]), (Ok(false), [false; 2])]
    );
}

/// The sweep costs a read of the contact, so an account is swept once in an open and not at each
/// use. The rows are planted again behind the profile, which no writer of it does.
#[tokio::test]
async fn an_account_is_swept_once_in_an_open() {
    let (mut alice, [bob, carol], rows) = two_contacts().await;
    let siblings = [&bob, &carol].map(|peer| learn_revoked_siblings(&alice, peer, &[9]).remove(0));
    let plant_rows = |alice: &Party| {
        for (sibling, row) in siblings.iter().zip(&rows) {
            plant(alice, &sibling.row_name, row);
        }
    };
    let rows_there = |alice: &Party| {
        siblings
            .each_ref()
            .map(|sibling| value_at(alice, &sibling.row_name).is_some())
    };
    let use_bobs = |alice: &Party| {
        let account = siblings[0].device.account_id();
        alice.profile.outbox_left_rows(account).unwrap();
    };
    plant_rows(&alice);
    alice.restart();

    use_bobs(&alice);
    assert_eq!(rows_there(&alice), [false, true]);
    plant_rows(&alice);
    use_bobs(&alice);
    assert_eq!(rows_there(&alice), [true, true], "the account of a use");
    alice.profile.sweep_contacts().unwrap();
    assert_eq!(rows_there(&alice), [true, false], "of the whole sweep");
    plant_rows(&alice);
    alice.profile.sweep_contacts().unwrap();
    use_bobs(&alice);
    assert_eq!(rows_there(&alice), [true, true], "after the whole sweep");

    alice.restart();
    alice.profile.sweep_contacts().unwrap();
    assert_eq!(rows_there(&alice), [false, false], "the next open");
}
