// SPDX-License-Identifier: AGPL-3.0-only
//! A key that this device's own signed list dropped below its floor still
//! counts as revoked (ADR 0011 section 2.6, point 7.2; ADR 0025 section 9.9).
//!
//! A list that revokes a key below its own floor holds no entry for it, so
//! once this device keeps that list no kept list names the key and no later
//! fetch gives it an `added_at`. The `added_at` is read from every list this
//! call saw, from the list the device kept, and, for the key of this device,
//! from the observed set, which never drops it: the later rounds of the call
//! and a restart ask the same rule as the first round.
//!
//! The served full lists below hold the floor 3, above the version 2 that
//! listed the second device.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;

use super::{
    Bench, Op, OwnListError, OwnListOperation, OwnListOutcome, new_key, publish_own_device_list,
};
use crate::{
    error::SdkError, linking::Publish, own_list::served_shows_revoked,
    profile::own_observation::tests::Scene, recovery::TypedSeedProof, test_signing::live,
};

/// The floor of the full lists: above the version that listed the second device.
const FLOOR: u64 = 3;

/// A bench whose node serves a full list at version 50 that lists this device
/// (first listed at 1) and a second device (first listed at 2) under the floor
/// [`FLOOR`]; the profile kept only its first list.
fn serving_a_full_list() -> (Bench, DeviceAuthPublicKey) {
    let scene = Scene::new();
    scene.baseline();
    let second = new_key();
    let served = scene.checkpoint_list(
        50,
        FLOOR,
        1,
        &[
            live(scene.own_id().get(), scene.own_key(), 1),
            live(2, second, 2),
        ],
    );
    let mut bench = Bench::around(scene, served);
    bench.second = Some(second);
    (bench, second)
}

/// The list another device signs at `version`: this device and a device 5
/// first listed at 51, under the floor [`FLOOR`], with the second device listed
/// when `lists_second` says so.
fn rival(bench: &Bench, version: u64, second: DeviceAuthPublicKey, lists_second: bool) -> Vec<u8> {
    let scene = &bench.scene;
    let mut entries = vec![
        live(scene.own_id().get(), scene.own_key(), 1),
        live(5, new_key(), 51),
    ];
    if lists_second {
        entries.push(live(2, second, 2));
    }
    scene.checkpoint_list(version, FLOOR, 2, &entries)
}

/// Story 2 of the card. The first round signs the revocation of the second
/// device, which the served floor already covers: the tombstone is dropped, the
/// list holds no entry for the key. The node answers `STALE` with a list of
/// another device that still lists the second device active. The next round
/// does not plan the revocation again, it signs the join: the key is in no list
/// of the join, and the list the first round kept revokes it by the floor.
#[tokio::test]
async fn a_stale_round_after_a_revocation_a_floor_dropped_signs_the_join_when_the_served_list_lists_the_target()
 {
    let (mut bench, second) = serving_a_full_list();
    let rival = rival(&bench, 52, second, true);
    bench.node.script(&[Publish::Stale(52)]);
    bench.node.serve_when_stale(vec![rival]);

    let outcome = bench.run(Op::RevokeDevice).await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::Published { version: 53, .. })),
        "{outcome:?}"
    );
    let sent = bench.node.published();
    assert_eq!(sent.len(), 2, "two rounds");
    let last = bench.verified(sent[1].clone());
    assert!(last.devices().status(&second).is_none(), "no entry");
    assert!(last.devices().revokes(&second, 2), "the floor revokes it");
}

/// The same story where the list that answers `STALE` was built on the first
/// round's list and holds no entry for the second device either: it already
/// shows what the call wanted, so the call settles on it.
#[tokio::test]
async fn a_stale_round_after_a_revocation_a_floor_dropped_settles_on_a_list_that_holds_no_entry_for_the_target()
 {
    let (mut bench, second) = serving_a_full_list();
    let rival = rival(&bench, 52, second, false);
    bench.node.script(&[Publish::Stale(52)]);
    bench.node.serve_when_stale(vec![rival]);

    let outcome = bench.run(Op::RevokeDevice).await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::Settled { version: 52 })),
        "{outcome:?}"
    );
    assert_eq!(bench.node.published().len(), 1, "the first round only");
}

/// Story 1 of the card, in the call. The served full list lists the key of the
/// recovery below the floor; giving up signs the revocation, the signed list
/// drops the key, and the node takes it. The next round reads the served list
/// again: the key is in no list, and the list the call signed revokes it by the
/// floor, with the `added_at` of the list the first round read.
#[tokio::test]
async fn giving_up_a_recovery_whose_signed_list_dropped_its_key_below_the_floor_ends_as_revoked() {
    let mut bench = Bench::recovering();
    bench.list_recovering().await.unwrap();
    let first = bench.verified(bench.first.clone());
    let (other_id, other_key) = first.devices().active()[0];
    let served = bench.scene.checkpoint_list(
        50,
        FLOOR,
        1,
        &[
            live(other_id.get(), other_key, 1),
            live(bench.scene.own_id().get(), bench.scene.own_key(), 2),
        ],
    );
    bench.node.serve(served);
    let listed = bench.node.published().len();
    let proof = TypedSeedProof::for_test(bench.fixture.account_id);
    let subject = bench.fixture.subject();

    let outcome = publish_own_device_list(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        OwnListOperation::RecoveryGiveUp(proof),
    )
    .await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::KeyRevoked)),
        "{outcome:?}"
    );
    assert_eq!(
        bench.node.published().len() - listed,
        1,
        "one list was signed"
    );
}

/// After a restart of an anchored profile. This device removes itself from a
/// full list that lists its key below the floor, the node takes the list, and
/// the application starts again. The read of a stuck exit asks whether a served
/// list shows the key revoked: the kept list and the served one hold no entry
/// for it, and the observed set, which keeps the key of this device, gives the
/// `added_at`.
#[tokio::test]
async fn a_restarted_device_reads_its_own_key_a_signed_full_list_dropped_as_revoked() {
    let (mut bench, _) = serving_a_full_list();
    let own_key = bench.scene.own_key();
    let outcome = bench.run(Op::RevokeOwn).await;
    assert!(matches!(outcome, Ok(OwnListOutcome::Published { .. })));
    let signed = bench.node.published().pop().unwrap();
    assert!(
        bench
            .verified(signed.clone())
            .devices()
            .status(&own_key)
            .is_none(),
        "the signed list holds no entry for the key"
    );
    bench.node.serve(signed);
    let mut bench = bench.restart();
    let subject = bench.fixture.subject();

    let shown = served_shows_revoked(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        &own_key,
    )
    .await;

    assert!(matches!(shown, Ok(true)), "{shown:?}");
}

/// A key that no list this call saw and no kept list names stays unknown: the
/// extra sources never make a key revoked that nobody listed.
#[tokio::test]
async fn a_key_no_list_names_is_not_read_as_revoked_after_a_restart() {
    let (mut bench, _) = serving_a_full_list();
    let outcome = bench.run(Op::RevokeOwn).await;
    assert!(matches!(outcome, Ok(OwnListOutcome::Published { .. })));
    let signed = bench.node.published().pop().unwrap();
    bench.node.serve(signed);
    let mut bench = bench.restart();
    let subject = bench.fixture.subject();

    let shown = served_shows_revoked(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        &new_key(),
    )
    .await;

    assert!(matches!(shown, Ok(false)), "{shown:?}");
}

/// The unconfirmed recovery of the tests below, which no observed set backs:
/// it kept only its listing, so the key of this device is named by no list but
/// the ones it saw. The node serves a full list at version 50 under the floor 3
/// that lists the other device and this key (first listed at 2).
struct Unfinished {
    bench: Bench,
    other: (u8, DeviceAuthPublicKey),
}

impl Unfinished {
    async fn new() -> Self {
        let mut bench = Bench::recovering();
        // The answer of the listing is lost, so the listing is never confirmed
        // and the profile has no baseline: it holds its first kept list and the
        // mark of an unconfirmed recovery, and no observed set.
        bench.node.script(&[Publish::Lost { stored: true }]);
        let cut = bench.list_recovering().await;
        assert!(cut.is_err(), "the listing is not confirmed: {cut:?}");
        let first = bench.verified(bench.first.clone());
        let (other_id, other_key) = first.devices().active()[0];
        let this = Self {
            bench,
            other: (other_id.get(), other_key),
        };
        let served = this.full_list(50, 3, true);
        this.bench.node.serve(served);
        this
    }

    /// A full list at `version` under the floor `floor` that lists the other
    /// device and, when `lists_own_key`, this key first listed at 2.
    fn full_list(&self, version: u64, floor: u64, lists_own_key: bool) -> Vec<u8> {
        let scene = &self.bench.scene;
        let mut entries = vec![live(self.other.0, self.other.1, 1)];
        if lists_own_key {
            entries.push(live(scene.own_id().get(), scene.own_key(), 2));
        }
        scene.checkpoint_list(version, floor, 1, &entries)
    }

    async fn run(&mut self, give_up: bool) -> Result<OwnListOutcome, OwnListError> {
        let proof = TypedSeedProof::for_test(self.bench.fixture.account_id);
        let operation = if give_up {
            OwnListOperation::RecoveryGiveUp(proof)
        } else {
            OwnListOperation::RecoveryFinish(proof)
        };
        let subject = self.bench.fixture.subject();
        publish_own_device_list(
            &mut self.bench.directory,
            &self.bench.scene.profile,
            &subject,
            operation,
        )
        .await
    }

    /// The lists the node was asked to take after the recovery's listing.
    fn signed_since_listing(&self) -> Vec<pigeon_core::own_list::VerifiedOwnList> {
        self.bench
            .node
            .published()
            .into_iter()
            .skip(1)
            .map(|bytes| self.bench.verified(bytes))
            .collect()
    }

    /// The first call is cut after its list was signed and kept: the answer is
    /// lost, and the node stored the list or not. A call keeps nothing in
    /// memory but the profile, so the next call is the one after a restart.
    async fn cut_after_the_keep(mut self, stored: bool) -> Self {
        self.bench.node.script(&[Publish::Lost { stored }]);
        let cut = self.run(true).await;
        assert!(cut.is_err(), "a lost answer ends the call: {cut:?}");
        self
    }
}

/// Giving up, with a `STALE` list that still lists the key. The first round
/// signs a list without the key and the node answers `STALE` with a list of
/// another device that lists the key as it was. The next round finds the key
/// in the served list, but the join drops it: the floor of the kept list covers
/// it. It signs the join and the call ends with the key revoked, not with a
/// corruption error.
#[tokio::test]
async fn giving_up_after_a_stale_list_that_still_lists_the_key_ends_as_revoked() {
    let mut unfinished = Unfinished::new().await;
    let rival = unfinished.full_list(52, 3, true);
    unfinished.bench.node.script(&[Publish::Stale(52)]);
    unfinished.bench.node.serve_when_stale(vec![rival]);

    let outcome = unfinished.run(true).await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::KeyRevoked)),
        "{outcome:?}"
    );
    let signed = unfinished.signed_since_listing();
    assert_eq!(signed.len(), 2, "the stale round and the join");
    let own_key = unfinished.bench.scene.own_key();
    assert!(signed[1].devices().status(&own_key).is_none());
    assert!(signed[1].devices().revokes(&own_key, 2));
}

/// The answer of the list that dropped the key is lost and the node stored it:
/// after the restart the served list is that list, which no list names the key
/// in. The call ends with the key revoked and signs nothing. Finishing, which
/// asks the same question, ends the same way.
#[tokio::test]
async fn a_recovery_restarted_after_its_signed_list_was_stored_ends_as_revoked_and_signs_nothing() {
    for give_up in [true, false] {
        let unfinished = Unfinished::new().await;
        let mut unfinished = unfinished.cut_after_the_keep(true).await;
        let signed = unfinished.signed_since_listing().len();
        assert_eq!(signed, 1, "the cut call signed one list");

        let outcome = unfinished.run(give_up).await;

        assert!(
            matches!(outcome, Ok(OwnListOutcome::KeyRevoked)),
            "give up {give_up}: {outcome:?}"
        );
        assert_eq!(unfinished.signed_since_listing().len(), signed, "no list");
    }
}

/// The answer is lost and the node never got the list: after the restart the
/// node serves the old list that lists the key. The call signs the join, a
/// list without the key, and ends with the key revoked.
#[tokio::test]
async fn a_recovery_restarted_after_its_signed_list_never_landed_signs_the_join_and_ends_as_revoked()
 {
    let unfinished = Unfinished::new().await;
    let mut unfinished = unfinished.cut_after_the_keep(false).await;
    let own_key = unfinished.bench.scene.own_key();

    let outcome = unfinished.run(true).await;

    assert!(
        matches!(outcome, Ok(OwnListOutcome::KeyRevoked)),
        "{outcome:?}"
    );
    let signed = unfinished.signed_since_listing();
    assert_eq!(signed.len(), 2, "the cut call's list and the join");
    assert!(signed[1].devices().status(&own_key).is_none());
}

/// A kept list with no floor that names no entry of the key of this device is
/// not one this device signed: a profile never keeps a list without its own key
/// but one that revokes it. The call ends in the corruption error, and no source
/// of an `added_at` makes the key revoked.
#[tokio::test]
async fn a_kept_list_with_no_floor_and_no_entry_of_the_own_key_is_still_corruption() {
    let mut bench = Bench::recovering();
    // The first list of the bench names the other device only.
    bench
        .scene
        .profile
        .keep_first_unconfirmed_records(
            &bench.fixture.account_id,
            &bench.fixture.identity_doc,
            &bench.first,
        )
        .unwrap();
    let proof = TypedSeedProof::for_test(bench.fixture.account_id);
    let subject = bench.fixture.subject();

    let outcome = publish_own_device_list(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        OwnListOperation::RecoveryGiveUp(proof),
    )
    .await;

    assert!(
        matches!(
            outcome,
            Err(OwnListError::Sdk(SdkError::OwnRecordInvalid(_)))
        ),
        "{outcome:?}"
    );
}

/// After the cut call the kept list has the floor 3 and no entry of the key. A
/// served list shows the key revoked when its floor is the one that covers the
/// version below 3 that listed it, and not when the floor of the served list
/// stops below.
#[tokio::test]
async fn the_read_of_a_restarted_recovery_asks_the_floor_of_the_served_list() {
    for (floor, expected) in [(3, true), (2, false)] {
        let unfinished = Unfinished::new().await;
        let mut unfinished = unfinished.cut_after_the_keep(true).await;
        let own_key = unfinished.bench.scene.own_key();
        let served = unfinished.full_list(60, floor, false);
        unfinished.bench.node.serve(served);
        let subject = unfinished.bench.fixture.subject();

        let shown = served_shows_revoked(
            &mut unfinished.bench.directory,
            &unfinished.bench.scene.profile,
            &subject,
            &own_key,
        )
        .await;

        assert!(
            matches!(shown, Ok(shown) if shown == expected),
            "floor {floor}: {shown:?}"
        );
    }
}
