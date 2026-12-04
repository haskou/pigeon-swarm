// SPDX-License-Identifier: AGPL-3.0-only
//! Counterexamples to a revocation that no node confirmed (spec section 3.2, "A
//! revocation that no node confirmed"; row D14 of 3.2.1; section 3.8.9; ADR
//! 0027 section 2.4): the shapes an attacker, a flaky network or a second call
//! of the user can produce that the acceptance tests of the sibling module
//! `kept` do not try. Each test names its shape and the wrong result it
//! catches: a lost request whose read fails too, a request the node took with a
//! lost answer and a failed read, a second revocation of the kept key, the
//! bypass of a removed device through the next gated action, a node that lies
//! `STALE`, and two gated revocations of one profile that interleave.
//!
//! As in `kept`, everything is real except the faults: a real `pigeon-node`
//! binary, real seeds and signatures, a real `SQLCipher` profile at the test
//! cost. The faults are rules of one `FaultPlan` over the connection
//! (`Faulty`); the scene is the one of `kept` (`scene`).

use crate::support::faulty::{FaultPlan, Rule};
use pigeon_proto::directory::DirectoryResponse;
use pigeon_sdk::{
    OwnDeviceState, ReconcileError, RevocationError,
    error::{SdkError, TransportError},
};

use super::scene::{LIST_FETCH, LIST_PUBLISH, Scene};
use super::{error_of, reconciled_as, revoked_as};
use crate::support::through;

/// The version the lying node names in its `STALE`: the one the device just
/// sent, which the node does not serve.
const LIED_CURRENT: u64 = 4;

/// Every fetch of the `DeviceList` after a publish fails on the plan.
fn blind_after_the_publish() -> Rule {
    Rule::on(LIST_FETCH)
        .every()
        .after(LIST_PUBLISH)
        .fails(TransportError::TimedOut)
}

/// The publish never reaches the node, and every fetch after it fails on the
/// plan.
fn drop_publish_then_blind() -> [Rule; 2] {
    [
        Rule::on(LIST_PUBLISH)
            .every()
            .fails(TransportError::TimedOut),
        blind_after_the_publish(),
    ]
}

/// The node takes the publish, its answer is lost, and every fetch after it
/// fails on the plan.
fn lose_answer_then_blind() -> [Rule; 2] {
    [
        Rule::on(LIST_PUBLISH).every().lose(),
        blind_after_the_publish(),
    ]
}

/// The node is not asked: `STALE` naming `current` comes back in its place.
/// The fetches go through, so the node shows no newer list.
fn lie_stale(current: u64) -> Rule {
    Rule::on(LIST_PUBLISH)
        .every()
        .answers(DirectoryResponse::stale(current))
}

impl Scene {
    /// The kept state: the publish of the revocation of `B` never reached the
    /// node and no read could show it. The node serves version 2 with `B`
    /// active; `A` kept version 3, which revokes it.
    async fn kept_and_unread(&self, plan: &FaultPlan) -> RevocationError {
        plan.begin(drop_publish_then_blind());
        let result = self.revoke(&self.key_b, plan).await;
        let error = error_of(result, "the publish never reached the node");
        assert_eq!(self.kept_version(), 3, "precondition: A kept version 3");
        self.assert_served(2, &[&self.key_b], &[]).await;
        error
    }
}

/// The publish never reached the node, and the one fetch that reads the result
/// fails as well. The fetch is the read of the served list, not the cause of
/// the failure: the list was kept, so the error says it was kept, the rows show
/// `B` revoked, and the gated reconcile publishes the join above the kept
/// version.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_publish_whose_result_read_fails_too_stays_kept_and_the_gated_reconcile_publishes_it()
 {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();

    let error = scene.kept_and_unread(&plan).await;

    assert!(error.kept(), "the keep of this call returned: {error:?}");
    assert_eq!(plan.calls(LIST_PUBLISH), 1, "one list left the device");
    assert_eq!(
        scene.row_state(&scene.key_b),
        Some(OwnDeviceState::Revoked),
        "the rows show B revoked here"
    );
    plan.begin([]);
    let reconciled = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((4, true)),
        "the gated reconcile publishes the kept tombstone: {reconciled:?}"
    );
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// The node took the list, the answer was lost and the result read failed:
/// the call cannot know, so it says the list is kept. The node already serves
/// that list, so the gated reconcile that the failure text names signs
/// nothing and sends no list: it reports the served version, unpublished.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_the_node_took_whose_result_read_fails_stays_kept_and_the_reconcile_signs_nothing()
 {
    let scene = Scene::start().await;
    let plan = FaultPlan::new(lose_answer_then_blind());

    let result = scene.revoke(&scene.key_b, &plan).await;

    let error = error_of(result, "no answer and no read");
    assert!(error.kept(), "the keep of this call returned: {error:?}");
    assert_eq!(plan.calls(LIST_PUBLISH), 1, "one list left the device");
    scene
        .assert_served(
            3,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
    plan.begin([]);
    let reconciled = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((3, false)),
        "the node serves the kept list: nothing to sign: {reconciled:?}"
    );
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "no list was sent");
    assert_eq!(scene.kept_version(), 3, "no version was burnt");
}

/// The user revokes again a key whose revocation is kept and that no node
/// serves. Whether the key is already revoked is read from the served list,
/// never from the kept one: the call publishes a list that revokes it, above
/// the kept version, and does not report the revocation done while the node
/// still lists the key active.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_revocation_of_a_kept_key_that_no_node_serves_publishes_it() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    let first = scene.kept_and_unread(&plan).await;
    assert!(first.kept(), "precondition: the first call kept: {first:?}");

    plan.begin([]);
    let again = scene.revoke(&scene.key_b, &plan).await;

    assert_eq!(
        revoked_as(&again),
        Some((4, true)),
        "the second call publishes the revocation: {again:?}"
    );
    assert_eq!(plan.calls(LIST_PUBLISH), 1, "one list");
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// The bypass through the next gated action: a
/// device that kept the revocation of its own key, which no node confirmed, is
/// removed. A revocation of another device would carry the kept tombstone of
/// its own key to the node, so it is refused before any request, keeps
/// nothing, and the node still lists the own key and the chosen key active.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_revokes_no_other_device_so_its_kept_tombstone_never_leaves() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new(drop_publish_then_blind());
    let mut directory = through(&scene.address, &plan).await;
    let own = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;
    let own = error_of(own, "the self-revocation never reached the node");
    assert!(
        own.kept(),
        "precondition: the self-revocation kept: {own:?}"
    );
    assert_eq!(
        scene.row_state(&scene.key_a),
        Some(OwnDeviceState::Removed),
        "precondition: the keep removed this device"
    );

    plan.begin([]);
    let result = scene.revoke(&scene.key_c, &plan).await;

    let error = error_of(result, "a removed device revokes nothing");
    assert!(
        matches!(error, RevocationError::Sdk(SdkError::OwnDeviceRemoved)),
        "refused as removed: {error:?}"
    );
    assert!(!error.kept(), "the refused call kept nothing: {error:?}");
    assert_eq!(plan.requests().len(), 0, "no request, no fetch either");
    assert_eq!(scene.kept_version(), 3, "nothing was signed or kept");
    scene
        .assert_served(2, &[&scene.key_a, &scene.key_c], &[])
        .await;
}

/// A node lies: it answers `STALE` to the reconcile's list and serves no newer
/// list. The refusal is believed no further than a served list shows (proof of
/// `STALE`), so the device signs one list, not one per lie up to the bound of
/// LV15, and the error says that the join is kept. A clean reconcile then
/// publishes it above the kept version.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_answers_stale_without_a_newer_list_gets_one_list_and_the_join_stays_kept() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_and_unread(&plan).await;
    plan.begin([lie_stale(LIED_CURRENT)]);

    let lied = scene.reconcile(&plan).await;

    let error = error_of(lied, "the node refused as stale");
    assert!(
        matches!(error, ReconcileError::StaleNotConfirmed),
        "the refusal is not believed: {error:?}"
    );
    assert!(error.kept(), "the join is kept: {error:?}");
    assert_eq!(plan.calls(LIST_PUBLISH), 1, "one list, not one per lie");
    assert_eq!(scene.kept_version(), 4, "the reconcile kept version 4");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
    plan.begin([]);
    let finished = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&finished),
        Some((5, true)),
        "a clean reconcile publishes above the kept version: {finished:?}"
    );
    scene
        .assert_served(
            5,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// Two gated revocations of one profile run at once (two front-end actions,
/// one open): whatever order the node sees, no tombstone is lost. Both calls
/// end `Ok`, at least one of them published, the node serves `B` and `C`
/// revoked, and the list kept here is the list the node serves.
#[tokio::test(flavor = "multi_thread")]
async fn two_revocations_at_once_on_one_profile_lose_no_tombstone() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([]);

    let (of_b, of_c) = tokio::join!(
        scene.revoke(&scene.key_b, &plan),
        scene.revoke(&scene.key_c, &plan)
    );

    let (b, c) = (revoked_as(&of_b), revoked_as(&of_c));
    assert!(
        b.is_some() && c.is_some(),
        "both calls end Ok: {of_b:?}, {of_c:?}"
    );
    assert!(
        b.is_some_and(|(_, published)| published) || c.is_some_and(|(_, published)| published),
        "at least one call published: {of_b:?}, {of_c:?}"
    );
    let served = scene.served().await;
    scene
        .assert_served(
            served.version(),
            &[&scene.key_a, &scene.key_e],
            &[&scene.key_b, &scene.key_c],
        )
        .await;
    let kept = scene.kept();
    assert_eq!(kept.version(), served.version(), "kept and served versions");
    assert_eq!(
        scene.kept_devices(),
        *served.devices(),
        "the kept list is the served one"
    );
}
