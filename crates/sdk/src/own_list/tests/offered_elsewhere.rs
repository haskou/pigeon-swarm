// SPDX-License-Identifier: AGPL-3.0-only
//! The key of a failed linking that another device of the account revoked
//! first, and the lists a gated call signs again because no node serves what
//! this device kept (ADR 0025 section 9.9, "The A9 failure rule" and "The
//! record of K"; R12, R13).
//!
//! Device A offered key K in a linking that failed: K is recorded and A refuses
//! to hand out its records. Only a list that A signs and keeps, and that
//! revokes K, ends the record. No list a node serves does, not even one that
//! revokes K, and neither does a fetch without a gate. A key that a full list
//! dropped below its floor counts as revoked: it never stops A from signing
//! (ADR 0011 section 2.6, point 7.2).

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, DeviceStatus},
    },
    registration_id::RegistrationId,
};
use pigeon_proto::directory::ErrorCode;

use super::{Bench, Op, device, new_key};
use crate::{
    error::SdkError,
    linking::Publish,
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, PublishFailure, fetch_served,
        publish_noting_the_keep, publish_own_device_list, served_shows_revoked,
    },
    profile::own_observation::tests::key_larger_than,
    recovery::TypedSeedProof,
    test_signing::live,
};

/// The seed of account B of the shared mothers: not the account of the bench.
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// A list of `version` with `devices`, signed by another account B.
fn signed_by_another_account(version: u64, devices: &DeviceSet) -> Vec<u8> {
    let stranger = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();
    let identity = stranger.identity().unwrap();
    let identity_pq = stranger.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    crate::test_signing::device_list(&signer, version, devices).unwrap()
}

impl Bench {
    /// A reconcile that receives no list besides the one the node serves.
    async fn reconcile_alone(&mut self) -> Result<OwnListOutcome, PublishFailure> {
        let operation = OwnListOperation::Reconcile {
            spent: self.spent(),
            received: &[],
        };
        let subject = self.fixture.subject();
        publish_noting_the_keep(
            &mut self.directory,
            &self.scene.profile,
            &subject,
            operation,
        )
        .await
    }

    /// The gated revocation of `key`.
    async fn revoke_key(
        &mut self,
        key: DeviceAuthPublicKey,
    ) -> Result<OwnListOutcome, PublishFailure> {
        let operation = OwnListOperation::DeviceRevocation(self.spent(), key);
        let subject = self.fixture.subject();
        publish_noting_the_keep(
            &mut self.directory,
            &self.scene.profile,
            &subject,
            operation,
        )
        .await
    }

    /// The devices of the list this device kept.
    fn kept_devices(&self) -> DeviceSet {
        self.verified(self.kept_bytes()).devices().clone()
    }

    /// Whether the records of this device may be handed out: the guard of every
    /// send that carries the own records.
    fn hands_records_out(&self) -> bool {
        let records = self
            .scene
            .profile
            .published_records(&self.fixture.account_id)
            .unwrap()
            .unwrap();
        records.records_to_hand_out().is_ok()
    }

    /// Asserts that the record of offered keys is empty.
    fn assert_nothing_recorded(&self, case: &str) {
        assert_eq!(self.recorded(), Vec::<DeviceAuthPublicKey>::new(), "{case}");
    }

    /// The keys of the record of offered keys.
    fn recorded(&self) -> Vec<DeviceAuthPublicKey> {
        self.scene
            .profile
            .offered_keys()
            .unwrap()
            .keys()
            .copied()
            .collect()
    }

    /// A fetch that no gate stands behind, as the sends and the re-check make
    /// it: the plain observation, and the one that learns.
    async fn fetch_without_the_gate(&mut self, learning: bool) {
        if learning {
            let id = self.fixture.account_id;
            let served = self.directory.fetch_device_list(*id.as_bytes()).await;
            served
                .unwrap()
                .observe_to_learn(&self.scene.profile, &id, &self.fixture.keys)
                .unwrap();
        } else {
            let subject = self.fixture.subject();
            fetch_served(&mut self.directory, &self.scene.profile, &subject)
                .await
                .unwrap();
        }
    }
}

/// Device A with a failed linking: key K is recorded and the node serves the
/// list before the linking, which did not reach it.
struct FailedLinking {
    bench: Bench,
    offered: DeviceAuthPublicKey,
}

impl FailedLinking {
    async fn new() -> Self {
        let mut bench = Bench::with_second().await;
        let offered = new_key();
        bench.node.script(&[Publish::Refuse(ErrorCode::Internal)]);
        let refused = bench.link(offered).await;
        assert!(
            matches!(refused, Err(OwnListError::Refused(_))),
            "precondition: the node refused: {:?}",
            refused.err()
        );
        bench.node.script(&[]);
        let failed = Self { bench, offered };
        assert_eq!(failed.bench.recorded(), [offered], "precondition");
        assert!(!failed.bench.hands_records_out(), "precondition");
        failed
    }

    /// Another device of the account revokes `keys` in a list one above the
    /// kept one, which the node serves.
    fn served_revoking(&self, keys: &[DeviceAuthPublicKey]) -> Vec<u8> {
        let mut devices = self.bench.kept_devices();
        for key in keys {
            devices.revoke(key).unwrap();
        }
        let list = self
            .bench
            .scene
            .list(self.bench.kept_version() + 1, &devices);
        self.bench.node.serve(list.clone());
        list
    }

    /// The list this device last sent to the node.
    fn last_sent(&self) -> VerifiedOwnList {
        let sent = self.bench.node.published();
        self.bench.verified(sent.last().unwrap().clone())
    }

    /// The device A after a restart of the application.
    fn restart(self) -> Self {
        let Self { bench, offered } = self;
        Self {
            bench: bench.restart(),
            offered,
        }
    }
}

fn published_version(outcome: &Result<OwnListOutcome, PublishFailure>) -> Option<u64> {
    match outcome {
        Ok(OwnListOutcome::Published { version, .. }) => Some(*version),
        Ok(_) | Err(_) => None,
    }
}

fn is_revoked(list: &VerifiedOwnList, key: &DeviceAuthPublicKey) -> bool {
    matches!(list.devices().status(key), Some(DeviceStatus::Revoked(_)))
}

/// Story: another device revokes K and the node serves it. The gated reconcile
/// signs one list above everything A knows, with K revoked; K leaves the record
/// and A hands its records out and links again.
#[tokio::test]
async fn a_gated_reconcile_signs_the_join_when_another_device_revoked_the_offered_key() {
    let mut a = FailedLinking::new().await;
    let kept = a.bench.kept_version();
    a.served_revoking(&[a.offered]);

    let outcome = a.bench.reconcile_alone().await;

    assert_eq!(published_version(&outcome), Some(kept + 2), "{outcome:?}");
    assert!(is_revoked(&a.last_sent(), &a.offered));
    a.bench.assert_nothing_recorded("the record is empty");
    assert!(a.bench.hands_records_out());
    let linked = a.bench.link(new_key()).await;
    assert!(
        matches!(linked, Ok(OwnListOutcome::Published { .. })),
        "a new linking works: {:?}",
        linked.err()
    );
}

/// The user revokes K on A, though the served list shows it revoked already:
/// one list is signed, K leaves the record, and the revocation is no change of
/// A's own, so no notice is raised beside the one of the fetch.
#[tokio::test]
async fn revoking_the_offered_key_again_signs_the_join_and_raises_no_notice_of_its_own() {
    let mut a = FailedLinking::new().await;
    let served = a.served_revoking(&[a.offered]);
    a.bench.scene.receive(&served).unwrap();
    let noticed = a.bench.scene.kinds();
    let sent = a.bench.node.published().len();

    let outcome = a.bench.revoke_key(a.offered).await;

    assert!(published_version(&outcome).is_some(), "{outcome:?}");
    assert_eq!(a.bench.node.published().len() - sent, 1, "one list");
    a.bench.assert_nothing_recorded("the record is empty");
    assert!(a.bench.hands_records_out());
    assert_eq!(
        a.bench.scene.kinds(),
        noticed,
        "no notice beyond the fetch's"
    );
}

/// The user revokes another key that the served list shows revoked already, and
/// K is recorded: the join is signed, because the recorded key is a change that
/// this device owes.
#[tokio::test]
async fn revoking_another_key_the_served_list_shows_revoked_still_clears_the_offered_key() {
    let mut a = FailedLinking::new().await;
    let second = a.bench.second.unwrap();
    a.served_revoking(&[a.offered, second]);

    let outcome = a.bench.revoke_key(second).await;

    assert!(published_version(&outcome).is_some(), "{outcome:?}");
    assert!(is_revoked(&a.last_sent(), &a.offered));
    assert!(is_revoked(&a.last_sent(), &second));
    a.bench.assert_nothing_recorded("the record is empty");
}

/// A served list that does not verify changes nothing: K stays recorded, the
/// kept bytes are the same, nothing is sent and the records are not handed out.
/// The twin is the story above, with a list that verifies.
#[tokio::test]
async fn a_served_list_that_does_not_verify_changes_nothing() {
    for case in ["a damaged signature", "a damaged body", "another account"] {
        let mut a = FailedLinking::new().await;
        let mut revoked = a.bench.kept_devices();
        revoked.revoke(&a.offered).unwrap();
        let version = a.bench.kept_version() + 1;
        let good = a.bench.scene.list(version, &revoked);
        let served = match case {
            "a damaged signature" => {
                let mut bytes = good;
                *bytes.last_mut().unwrap() ^= 1;
                bytes
            }
            "a damaged body" => {
                let mut bytes = good;
                let middle = bytes.len() / 2;
                bytes[middle] ^= 1;
                bytes
            }
            _ => signed_by_another_account(version, &revoked),
        };
        a.bench.node.serve(served);
        let kept = a.bench.kept_bytes();
        let sent = a.bench.node.published().len();

        let refused = a.bench.reconcile_alone().await;

        assert!(refused.is_err(), "{case}: {refused:?}");
        assert_eq!(a.bench.recorded(), [a.offered], "{case}");
        assert_eq!(a.bench.kept_bytes(), kept, "{case}: nothing was kept");
        assert_eq!(a.bench.node.published().len(), sent, "{case}: nothing sent");
        assert!(!a.bench.hands_records_out(), "{case}");
    }
}

/// A fetch without a gate clears nothing, whether the served list revokes K or
/// not, and adopts nothing: K stays recorded and the kept list is the same.
#[tokio::test]
async fn a_fetch_without_the_gate_never_clears_the_offered_key() {
    for (revokes_k, learning) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut a = FailedLinking::new().await;
        let mut devices = a.bench.kept_devices();
        if revokes_k {
            devices.revoke(&a.offered).unwrap();
        } else {
            devices.add(device(5), new_key()).unwrap();
        }
        let version = a.bench.kept_version() + 1;
        a.bench.node.serve(a.bench.scene.list(version, &devices));
        let kept = a.bench.kept_bytes();

        a.bench.fetch_without_the_gate(learning).await;

        let case = format!("revokes K: {revokes_k}, learning: {learning}");
        assert_eq!(a.bench.recorded(), [a.offered], "{case}");
        assert_eq!(a.bench.kept_bytes(), kept, "{case}: not adopted");
        assert!(!a.bench.hands_records_out(), "{case}");
    }
}

/// A served list that does not revoke K changes nothing on a fetch without a
/// gate, and the gated reconcile then signs the revocation of K.
#[tokio::test]
async fn the_gated_reconcile_revokes_the_offered_key_a_served_list_leaves_listed() {
    let mut a = FailedLinking::new().await;
    let mut devices = a.bench.kept_devices();
    devices.add(device(5), new_key()).unwrap();
    let version = a.bench.kept_version() + 1;
    a.bench.node.serve(a.bench.scene.list(version, &devices));
    a.bench.fetch_without_the_gate(true).await;
    assert_eq!(a.bench.recorded(), [a.offered], "the fetch cleared nothing");

    let outcome = a.bench.reconcile_alone().await;

    assert_eq!(
        published_version(&outcome),
        Some(version + 1),
        "{outcome:?}"
    );
    assert!(is_revoked(&a.last_sent(), &a.offered));
    a.bench.assert_nothing_recorded("the record is empty");
}

/// A served list with the version of the kept one, other content and K revoked
/// is joined, never swapped in: A signs one version higher. The twin lists K as
/// active, where A has signed before.
#[tokio::test]
async fn a_served_list_with_the_kept_version_and_other_content_is_joined_and_signed_over() {
    for revokes_k in [true, false] {
        let mut a = FailedLinking::new().await;
        let version = a.bench.kept_version();
        let added = new_key();
        let mut devices = a.bench.kept_devices();
        if revokes_k {
            devices.revoke(&a.offered).unwrap();
        }
        devices.add(device(5), added).unwrap();
        a.bench.node.serve(a.bench.scene.list(version, &devices));

        let outcome = a.bench.reconcile_alone().await;

        let case = format!("served revokes K: {revokes_k}");
        assert_eq!(published_version(&outcome), Some(version + 1), "{case}");
        let sent = a.last_sent();
        assert!(is_revoked(&sent, &a.offered), "{case}");
        assert!(sent.devices().status(&added).is_some(), "{case}: the join");
        a.bench.assert_nothing_recorded(&case);
    }
}

/// The application stops after the keep and before the request: K is not
/// recorded after the restart, the kept list revokes it, and the next
/// reconcile publishes one version above the kept list, because no node serves
/// it.
#[tokio::test]
async fn a_stop_after_the_keep_leaves_the_key_settled_and_the_next_reconcile_publishes() {
    let mut a = FailedLinking::new().await;
    a.served_revoking(&[a.offered]);
    a.bench.node.script(&[Publish::Hang { stored: false }]);
    let node = a.bench.node.clone();
    let count = node.published().len() + 1;
    let ended = tokio::select! {
        outcome = a.bench.reconcile_alone() => Some(outcome),
        () = super::wait_for_publishes(&node, count) => None,
    };
    assert!(ended.is_none(), "the request must hang: {ended:?}");
    let kept = a.bench.kept_version();

    let mut a = a.restart();

    a.bench.assert_nothing_recorded("the keep settled K");
    assert_eq!(a.bench.kept_version(), kept);
    assert!(a.bench.hands_records_out());
    a.bench.node.script(&[]);
    let outcome = a.bench.reconcile_alone().await;
    assert_eq!(published_version(&outcome), Some(kept + 1), "{outcome:?}");
}

/// A kept list newer than the served one with the same devices is signed over
/// again: no node serves it, and a new device refuses a served list older than
/// the one it was given.
#[tokio::test]
async fn a_kept_list_newer_than_the_served_one_with_the_same_devices_is_signed_again() {
    let mut bench = Bench::with_second().await;
    bench.node.script(&[Publish::Hang { stored: false }]);
    bench.abandon_at_request(Op::Reconcile, 2).await;
    let kept = bench.kept_version();
    let sibling_list = bench.scene.list(kept - 1, &bench.kept_devices());
    bench.node.serve(sibling_list);
    bench.node.script(&[]);

    let outcome = bench.reconcile_alone().await;

    assert_eq!(published_version(&outcome), Some(kept + 1), "{outcome:?}");
}

/// A served list that puts A on standby makes the reconcile sign nothing, and
/// K stays recorded.
#[tokio::test]
async fn a_served_list_that_puts_this_device_on_standby_makes_the_reconcile_sign_nothing() {
    let mut a = FailedLinking::new().await;
    let own = a.bench.scene.own_key();
    let mut devices = a.bench.kept_devices();
    devices.revoke(&a.offered).unwrap();
    let mut rival = DeviceSet::new();
    rival.add(device(1), key_larger_than(&own)).unwrap();
    let devices = devices.merge(&rival).unwrap();
    let version = a.bench.kept_version() + 1;
    a.bench.node.serve(a.bench.scene.list(version, &devices));
    let sent = a.bench.node.published().len();

    let refused = a.bench.reconcile_alone().await;

    assert!(
        matches!(&refused, Err(failure) if matches!(failure.error, OwnListError::Sdk(SdkError::OwnKeyStandby))),
        "{refused:?}"
    );
    assert_eq!(a.bench.node.published().len(), sent, "nothing was signed");
    assert_eq!(a.bench.recorded(), [a.offered]);
}

/// A served list that removes A makes the reconcile sign nothing, and K stays
/// recorded.
#[tokio::test]
async fn a_served_list_that_removes_this_device_makes_the_reconcile_sign_nothing() {
    let mut a = FailedLinking::new().await;
    let own = a.bench.scene.own_key();
    a.served_revoking(&[a.offered, own]);
    let sent = a.bench.node.published().len();

    let refused = a.bench.reconcile_alone().await;

    assert!(
        matches!(&refused, Err(failure) if matches!(failure.error, OwnListError::Sdk(SdkError::OwnDeviceRemoved))),
        "{refused:?}"
    );
    assert_eq!(a.bench.node.published().len(), sent, "nothing was signed");
    assert_eq!(a.bench.recorded(), [a.offered]);
}

/// A lost answer is read as taken only from a served list that shows what the
/// call wanted at or above the version it signed: a served list at the floor or
/// below it never is, for a reconcile and for a revocation. The list stays kept.
#[tokio::test]
async fn a_lost_answer_is_not_taken_from_a_served_list_below_the_version_signed() {
    for op in [Op::Reconcile, Op::RevokeDevice] {
        for version in [1, 2] {
            let mut bench = Bench::with_second().await;
            let second = bench.second.unwrap();
            let floor = bench.kept_version();
            let mut devices = bench.scene.first_devices();
            devices.add(device(2), second).unwrap();
            if op == Op::RevokeDevice {
                devices.revoke(&second).unwrap();
            } else {
                devices.add(device(3), bench.third).unwrap();
            }
            bench.node.script(&[Publish::Lost { stored: false }]);
            bench
                .node
                .serve_after_publish(vec![bench.scene.list(version, &devices)]);

            let outcome = bench.run_noting_the_keep(op).await;

            let failure = outcome.expect_err(&format!("{op:?} at {version}: not taken"));
            assert!(failure.kept, "{op:?} at {version}: the list is kept");
            assert!(bench.kept_version() > floor, "{op:?} at {version}");
        }
    }
}

impl FailedLinking {
    /// A list that the node serves, which a floor above `added_at(K)` made
    /// drop K: this device, the second device and nothing else, at a version far
    /// above the kept one. `floor` is its checkpoint floor.
    fn serve_a_full_list_that_dropped_the_offered_key(&self, floor: u64) -> Vec<u8> {
        let scene = &self.bench.scene;
        let second = self.bench.second.unwrap();
        let entries = [live(1, scene.own_key(), 1), live(2, second, 2)];
        let list = scene.checkpoint_list(50, floor, 1, &entries);
        self.bench.node.serve(list.clone());
        list
    }
}

/// A full list dropped the revoked key of the failed linking: its floor is
/// above the version that listed K, and it holds no entry for K. The gated
/// reconcile signs the join all the same, K leaves the record, and the list
/// that is kept holds the floor.
#[tokio::test]
async fn a_key_a_full_list_dropped_below_its_floor_does_not_stop_the_gated_reconcile() {
    let mut a = FailedLinking::new().await;
    let listed_at = a.bench.kept_version();
    a.serve_a_full_list_that_dropped_the_offered_key(listed_at + 1);

    let outcome = a.bench.reconcile_alone().await;

    assert_eq!(published_version(&outcome), Some(51), "{outcome:?}");
    let sent = a.last_sent();
    assert_eq!(
        sent.devices().floor(),
        listed_at + 1,
        "the floor is carried"
    );
    assert!(
        sent.devices().status(&a.offered).is_none(),
        "K stays dropped"
    );
    a.bench.assert_nothing_recorded("the floor settled K");
    assert!(a.bench.hands_records_out());
}

/// The same state does not stop the revocation of another device either: a
/// stolen device can still be revoked from this one.
#[tokio::test]
async fn a_key_a_full_list_dropped_below_its_floor_does_not_stop_a_revocation() {
    let mut a = FailedLinking::new().await;
    let second = a.bench.second.unwrap();
    let listed_at = a.bench.kept_version();
    a.serve_a_full_list_that_dropped_the_offered_key(listed_at + 1);

    let outcome = a.bench.revoke_key(second).await;

    assert_eq!(published_version(&outcome), Some(51), "{outcome:?}");
    // The second device was first listed below the floor, so the signed list
    // revokes it by the floor and carries no tombstone for it.
    assert!(a.last_sent().devices().revokes(&second, 2));
    a.bench.assert_nothing_recorded("the floor settled K");
}

/// A floor that does not cover the version that listed K revokes nothing: K is
/// still listed, so this device revokes it itself and the list carries its
/// tombstone. Twin of the two above, with the floor one lower.
#[tokio::test]
async fn a_floor_that_does_not_cover_the_offered_key_leaves_it_to_be_revoked_by_this_device() {
    let mut a = FailedLinking::new().await;
    let listed_at = a.bench.kept_version();
    a.serve_a_full_list_that_dropped_the_offered_key(listed_at);

    let outcome = a.bench.reconcile_alone().await;

    assert_eq!(published_version(&outcome), Some(51), "{outcome:?}");
    assert!(
        is_revoked(&a.last_sent(), &a.offered),
        "K carries its tombstone"
    );
    a.bench.assert_nothing_recorded("the revocation settled K");
}

/// A lost answer of a revocation is taken from a served list only when it also
/// revokes every offered key this call revoked: another device's list that
/// revokes the target and leaves K active is not this call's list, so the call
/// ends in an error with the list kept. The twin has the target revoked
/// already on the node, and the fresh target.
#[tokio::test]
async fn a_lost_answer_of_a_revocation_is_not_taken_from_a_list_that_leaves_the_offered_key_active()
{
    for already_revoked in [false, true] {
        let mut a = FailedLinking::new().await;
        let second = a.bench.second.unwrap();
        if already_revoked {
            a.served_revoking(&[second]);
        }
        let mut rival = a.bench.kept_devices();
        rival.revoke(&second).unwrap();
        rival.add(device(5), new_key()).unwrap();
        let version = a.bench.node_version_after_the_call(already_revoked);
        a.bench.node.script(&[Publish::Lost { stored: false }]);
        a.bench
            .node
            .serve_after_publish(vec![a.bench.scene.list(version, &rival)]);

        let outcome = a.bench.revoke_key(second).await;

        let failure = outcome.expect_err(&format!("already revoked: {already_revoked}"));
        assert!(failure.kept, "already revoked: {already_revoked}");
        a.bench
            .assert_nothing_recorded("K left the record with the keep");
    }
}

impl Bench {
    /// The version of a list that another device signs while this call is in
    /// flight: the one the call signs, which is one above the highest list known
    /// (the kept one, or the list the node serves when it is above).
    fn node_version_after_the_call(&self, served_above_kept: bool) -> u64 {
        self.kept_version() + 1 + u64::from(served_above_kept)
    }
}

/// The user revokes the offered key K, which a full list dropped below its
/// floor: the join no longer holds K, the served list revokes it by the floor,
/// so the plan signs the join as it is, K leaves the record and the records are
/// handed out again.
#[tokio::test]
async fn revoking_the_offered_key_a_full_list_dropped_below_its_floor_clears_it() {
    let mut a = FailedLinking::new().await;
    let listed_at = a.bench.kept_version();
    a.serve_a_full_list_that_dropped_the_offered_key(listed_at + 1);

    let outcome = a.bench.revoke_key(a.offered).await;

    assert_eq!(published_version(&outcome), Some(51), "{outcome:?}");
    a.bench.assert_nothing_recorded("the floor settled K");
    assert!(a.bench.hands_records_out());
}

/// The user revokes a device that a full list dropped below its floor, and no
/// key is recorded: the served list revokes it already, so nothing is signed.
#[tokio::test]
async fn revoking_a_device_a_full_list_dropped_below_its_floor_signs_nothing() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    let own = bench.scene.own_key();
    let list = bench.scene.checkpoint_list(50, 3, 1, &[live(1, own, 1)]);
    bench.node.serve(list);
    let sent = bench.node.published().len();

    let outcome = bench.revoke_key(second).await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::Settled { version: 50 })),
        "{outcome:?}"
    );
    assert_eq!(bench.node.published().len(), sent, "nothing was signed");
}

/// A revocation of a device that the served full list still lists, below its
/// floor: the signed list drops the tombstone (the floor revokes the key), and a
/// lost answer that the node took is read back from it as taken.
#[tokio::test]
async fn a_lost_answer_is_taken_from_a_served_list_that_dropped_the_target_below_its_floor() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    let own = bench.scene.own_key();
    let listing = bench
        .scene
        .checkpoint_list(50, 3, 1, &[live(1, own, 1), live(2, second, 2)]);
    bench.node.serve(listing);
    bench.node.script(&[Publish::Lost { stored: true }]);

    let outcome = bench.revoke_key(second).await;

    assert_eq!(published_version(&outcome), Some(51), "{outcome:?}");
}

/// The served full list still lists K as active with a floor above its
/// `added_at`: the gated reconcile revokes K, the signed list drops its
/// tombstone, and the keep accepts that and ends the record.
#[tokio::test]
async fn a_signed_list_that_drops_the_offered_key_by_the_floor_settles_it() {
    let mut a = FailedLinking::new().await;
    let scene = &a.bench.scene;
    let second = a.bench.second.unwrap();
    let listed_at = a.bench.kept_version();
    let entries = [
        live(1, scene.own_key(), 1),
        live(2, second, 2),
        live(3, a.offered, listed_at),
    ];
    let list = scene.checkpoint_list(50, listed_at + 1, 1, &entries);
    a.bench.node.serve(list);

    let outcome = a.bench.reconcile_alone().await;

    assert_eq!(published_version(&outcome), Some(51), "{outcome:?}");
    assert!(a.last_sent().devices().status(&a.offered).is_none());
    a.bench.assert_nothing_recorded("the floor settled K");
    assert!(a.bench.hands_records_out());
}

/// The list another device signs at `version` with `second` revoked, K left
/// active and one more device, so its bytes differ from any list this device
/// signs.
fn rival_revoking_only(a: &FailedLinking, version: u64, extra: u8) -> Vec<u8> {
    let second = a.bench.second.unwrap();
    let mut devices = a.bench.kept_devices();
    devices.revoke(&second).unwrap();
    devices.add(device(extra), new_key()).unwrap();
    a.bench.scene.list(version, &devices)
}

/// The call does not forget K after its first keep: the first round signs the
/// join with K revoked, the node answers `STALE`, and another device's list
/// revokes the target and leaves K active. The next round signs again, because
/// the served list does not hold what this call signed; a tombstone of K that
/// no node serves is never settled by a list of another device.
#[tokio::test]
async fn a_stale_round_signs_the_revocation_again_when_the_served_list_leaves_the_offered_key_active()
 {
    let mut a = FailedLinking::new().await;
    let second = a.bench.second.unwrap();
    a.served_revoking(&[second]);
    let kept = a.bench.kept_version();
    a.bench.node.script(&[Publish::Stale(kept + 2)]);
    a.bench
        .node
        .serve_when_stale(vec![rival_revoking_only(&a, kept + 2, 5)]);
    let sent = a.bench.node.published().len();

    let outcome = a.bench.revoke_key(second).await;

    assert_eq!(published_version(&outcome), Some(kept + 3), "{outcome:?}");
    assert_eq!(a.bench.node.published().len() - sent, 2, "two rounds");
    assert!(is_revoked(&a.last_sent(), &a.offered));
    assert!(is_revoked(&a.last_sent(), &second));
}

/// The same story with the answer of the second round lost: the served list of
/// another device that leaves K active is not this call's list, so the call
/// ends in an error with the list kept.
#[tokio::test]
async fn a_lost_answer_of_a_later_round_is_not_taken_from_a_list_that_leaves_the_offered_key_active()
 {
    let mut a = FailedLinking::new().await;
    let second = a.bench.second.unwrap();
    a.served_revoking(&[second]);
    let kept = a.bench.kept_version();
    a.bench
        .node
        .script(&[Publish::Stale(kept + 2), Publish::Lost { stored: false }]);
    a.bench
        .node
        .serve_when_stale(vec![rival_revoking_only(&a, kept + 2, 5)]);
    a.bench
        .node
        .serve_after_publish(vec![rival_revoking_only(&a, kept + 3, 6)]);

    let outcome = a.bench.revoke_key(second).await;

    let failure = outcome.expect_err("the served list is not this call's");
    assert!(failure.kept);
}

/// The key of a recovery that a full list dropped below its floor is revoked:
/// finishing or giving up the recovery ends with the key revoked, not with a
/// corruption error for good. The kept list gives the key its `added_at`.
#[tokio::test]
async fn a_recovery_key_a_full_list_dropped_below_its_floor_ends_as_revoked() {
    for give_up in [false, true] {
        let mut bench = Bench::recovering();
        bench.list_recovering().await.unwrap();
        let first = bench.verified(bench.first.clone());
        let (other_id, other_key) = first.devices().active()[0];
        let served = bench
            .scene
            .checkpoint_list(50, 3, 1, &[live(other_id.get(), other_key, 1)]);
        bench.node.serve(served);
        let proof = TypedSeedProof::for_test(bench.fixture.account_id);
        let operation = if give_up {
            OwnListOperation::RecoveryGiveUp(proof)
        } else {
            OwnListOperation::RecoveryFinish(proof)
        };
        let subject = bench.fixture.subject();

        let outcome = publish_own_device_list(
            &mut bench.directory,
            &bench.scene.profile,
            &subject,
            operation,
        )
        .await;

        assert!(
            matches!(outcome, Ok(OwnListOutcome::KeyRevoked)),
            "give up {give_up}: {outcome:?}"
        );
    }
}

/// The read of a stuck exit asks the one rule too: a served full list shows the
/// recovery key revoked when its floor covers the `added_at` the kept list gives
/// the key, and not when the floor stops below it or when no list holds the key.
#[tokio::test]
async fn a_served_full_list_shows_the_recovery_key_revoked_only_by_a_floor_that_covers_it() {
    for (floor, key_is_the_recovery_key, expected) in
        [(3, true, true), (2, true, false), (3, false, false)]
    {
        let mut bench = Bench::recovering();
        bench.list_recovering().await.unwrap();
        let first = bench.verified(bench.first.clone());
        let (other_id, other_key) = first.devices().active()[0];
        let served =
            bench
                .scene
                .checkpoint_list(50, floor, 1, &[live(other_id.get(), other_key, 1)]);
        bench.node.serve(served);
        let key = if key_is_the_recovery_key {
            bench.scene.own_key()
        } else {
            new_key()
        };
        let subject = bench.fixture.subject();

        let shown =
            served_shows_revoked(&mut bench.directory, &bench.scene.profile, &subject, &key).await;

        assert!(
            matches!(shown, Ok(shown) if shown == expected),
            "floor {floor}, recovery key {key_is_the_recovery_key}: {shown:?}"
        );
    }
}
