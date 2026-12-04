// SPDX-License-Identifier: AGPL-3.0-only
//! What a revocation the user confirmed does to the own-device notice (ADR 0027
//! sections 2.3 and 2.8): the revocation is the intended change of
//! its operation, so this device raises no notice for it, and nothing else of
//! the list it signs is exempt. The failure rule of A9 is the other intended
//! change that a key of the join can carry, and the bench has a real baseline,
//! so a tombstone that the signer forgot to record raises its notice here.

use pigeon_core::own_list::OwnListChange;
use pigeon_crypto::identity_records::device_list::{
    DeviceStatus, observation::notice::OwnDeviceNoticeKind,
};
use pigeon_proto::directory::ErrorCode;

use super::{Bench, Op, floor::is_directory_refusal, new_key};
use crate::{
    error::SdkError,
    linking::Publish,
    own_list::{
        OwnListOutcome, RevocationWitness,
        operation::Work,
        plan::{KeepKind, Plan, plan},
    },
};

#[tokio::test]
async fn a_revocation_of_another_device_raises_no_notice_and_starts_the_rotation() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    assert_eq!(
        bench.scene.pending(),
        [],
        "the baseline and the linking are quiet"
    );

    let outcome = bench.run(Op::RevokeDevice).await.unwrap();

    assert!(matches!(outcome, OwnListOutcome::Published { .. }));
    let published = bench.verified(bench.node.published().last().unwrap().clone());
    assert!(matches!(
        published.devices().status(&second),
        Some(DeviceStatus::Revoked(_))
    ));
    assert_eq!(bench.scene.pending(), [], "the user chose it");
    assert_eq!(
        bench.scene.rotation_mark_keys(),
        Some(vec![second.serialize().to_vec()]),
        "the keep starts the rotation of the write keys"
    );
}

#[tokio::test]
async fn removing_this_device_raises_no_notice_and_leaves_a_removed_device() {
    let mut bench = Bench::with_second().await;

    let outcome = bench.run(Op::RevokeOwn).await.unwrap();

    assert!(matches!(outcome, OwnListOutcome::Published { .. }));
    let published = bench.verified(bench.node.published().last().unwrap().clone());
    assert!(matches!(
        published.devices().status(&bench.scene.own_key()),
        Some(DeviceStatus::Revoked(_))
    ));
    assert_eq!(
        bench.scene.pending(),
        [],
        "no ThisDeviceRemoved for the user's own act"
    );
    assert_eq!(bench.scene.rotation_mark_keys(), None, "it rotates nothing");
    assert!(matches!(
        bench.scene.profile.refuse_sending_when_removed(),
        Err(SdkError::OwnDeviceRemoved)
    ));
}

#[tokio::test]
async fn a_change_a_sibling_made_stays_a_notice_beside_the_revocation_the_user_chose() {
    let mut bench = Bench::with_second().await;
    let sibling_made = new_key();
    // A sibling device listed another key; the node serves its list, which
    // this device fetches (and observes) before it signs the revocation.
    bench.node.serve(bench.sibling(3, &[sibling_made]));

    bench.run(Op::RevokeDevice).await.unwrap();

    let pending = bench.scene.pending();
    assert_eq!(
        pending
            .iter()
            .map(|stored| stored.notice().kind())
            .collect::<Vec<_>>(),
        vec![OwnDeviceNoticeKind::DeviceAdded],
        "only the key the sibling added raises a notice"
    );
    assert_eq!(
        pending[0].notice().key().map(|(_, key)| key),
        Some(sibling_made)
    );
}

#[tokio::test]
async fn the_tombstone_of_the_failure_rule_is_this_devices_own_change_and_raises_no_notice() {
    let mut bench = Bench::with_second().await;
    let offered = new_key();
    bench.node.script(&[Publish::Refuse(ErrorCode::Internal)]);
    let refused = bench.link(offered).await;
    assert!(
        is_directory_refusal(&refused, ErrorCode::Internal),
        "the node refused the list: {:?}",
        refused.as_ref().err()
    );
    assert_eq!(
        bench.scene.pending(),
        [],
        "the listing of the offered key is quiet"
    );
    let next = new_key();
    bench.node.script(&[]);

    bench.link(next).await.unwrap();

    let published = bench.verified(bench.node.published().last().unwrap().clone());
    assert!(
        matches!(
            published.devices().status(&offered),
            Some(DeviceStatus::Revoked(_))
        ),
        "the next list revokes the key the failed linking offered"
    );
    assert!(matches!(
        published.devices().status(&next),
        Some(DeviceStatus::Active(_))
    ));
    assert_eq!(
        bench.scene.pending(),
        [],
        "the tombstone is recorded as intended (ADR 0027 section 2.3), so it raises no SiblingRemoved"
    );
}

/// The change the plan of a revocation signs for `witness`, over the list the
/// bench's node serves (no key of it is revoked).
fn planned_change(bench: &Bench, witness: RevocationWitness) -> OwnListChange {
    let served = bench.held();
    let base = bench
        .profile()
        .next_list_base(&bench.fixture.account_id, &[&served], None)
        .unwrap();
    let planned = plan(
        &Work::Revoke(witness),
        &base,
        &served,
        bench.profile(),
        None,
    )
    .unwrap();
    let Plan::Sign(change, kind) = planned else {
        panic!("a key that is not revoked is signed, not settled");
    };
    assert!(kind == KeepKind::Revocation, "the keep carries the witness");
    change
}

#[tokio::test]
async fn the_removal_of_this_device_is_signed_as_its_own_change_and_a_sibling_as_a_chosen_one() {
    let bench = Bench::with_second().await;
    assert_eq!(
        planned_change(&bench, RevocationWitness::for_test(None)),
        OwnListChange::RemoveThisDevice(bench.scene.own_key()),
        "the witness of the own key signs the removal of this device"
    );
    let second = bench.second.unwrap();
    assert_eq!(
        planned_change(&bench, RevocationWitness::for_test(Some(second))),
        OwnListChange::RevokeChosen(second),
        "the witness of a sibling signs the revocation the user chose"
    );
}
