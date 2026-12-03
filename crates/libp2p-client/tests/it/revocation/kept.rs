// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation that no node confirmed (spec section 3.2, "A revocation that no
//! node confirmed", and rows D14 and D21 of 3.2.1; ADR 0025 section 2.8.4; ADR
//! 0027 section 2.4): a revoking list is kept before it leaves, so after the
//! keep the key is revoked on this device whatever the answer. Whether the call
//! kept is one fact, never the error variant (`kept()`). A request with no
//! answer is followed by one fetch of the served list; the next gated list
//! carries every kept tombstone in its one list; the gated reconcile
//! (`Profile::reconcile_device_list`) finishes a kept list no node serves; a
//! removed device publishes nothing for its own kept revocation.
//!
//! Everything is real except the faults: a real `pigeon-node` binary, real
//! seeds and signatures, a real `SQLCipher` profile at the test cost, the
//! node's own checks. The faults are rules of one `FaultPlan` over the
//! connection: drop a publish, forward it and lose the answer, answer a
//! refusal, or fail the fetch. Other devices of the account are played by
//! signing `DeviceList`s with its keys.

use crate::support::faulty::{FaultPlan, Rule};
use crate::support::ids::sdk_key;
use pigeon_crypto::{identity_records::device_list::DeviceSet, mothers};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_sdk::{
    OwnDeviceState, OwnExitError, Profile, ProfileError, ReconcileError, RevocationError,
    error::{SdkError, TransportError},
};

use super::scene::{Founded, LIST_FETCH, LIST_PUBLISH, PASSWORD, Scene, directory_of};
use super::{device, error_of, new_key, reconciled_as, revoked_as};
use crate::support::{self, through};

/// A `DeviceList` publish never reaches the node and the device sees no answer.
fn drop_publish() -> Rule {
    Rule::on(LIST_PUBLISH)
        .every()
        .fails(TransportError::TimedOut)
}

/// The node takes the `DeviceList` publish, and the device sees no answer.
fn lose_publish_answer() -> Rule {
    Rule::on(LIST_PUBLISH).every().lose()
}

/// The node is not asked: it "answers" a refusal with `code`.
fn refuse_publish(code: ErrorCode) -> Rule {
    Rule::on(LIST_PUBLISH)
        .every()
        .answers(DirectoryResponse::error(code))
}

/// A fetch of the `DeviceList` fails on the wire.
fn fail_fetch() -> Rule {
    Rule::on(LIST_FETCH).every().fails(TransportError::TimedOut)
}

/// `other` (another device's list) goes to the node in place of the device's
/// publish, and the device sees no answer.
fn swap_publish(other: Vec<u8>) -> Rule {
    Rule::on(LIST_PUBLISH)
        .every()
        .substitutes(DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: other,
        })
}

impl Scene {
    /// The kept state: the publish of the revocation of
    /// `B` never reached the node. The node serves version 2 with `B` active;
    /// `A` kept version 3, which revokes `B`.
    async fn kept_but_unpublished(&self, plan: &FaultPlan) -> RevocationError {
        plan.begin([drop_publish()]);
        let result = self.revoke(&self.key_b, plan).await;
        let error = error_of(result, "the publish never reached the node");
        assert!(error.kept(), "precondition: the call kept: {error:?}");
        assert_eq!(
            plan.calls(LIST_PUBLISH),
            1,
            "one publish request left the device"
        );
        assert_eq!(self.kept_version(), 3, "precondition: A kept version 3");
        self.assert_served(2, &[&self.key_b], &[]).await;
        assert_eq!(
            self.row_state(&self.key_b),
            Some(OwnDeviceState::Revoked),
            "precondition: the rows show B revoked here"
        );
        error
    }
}

/// The publish of the revocation never reached the node, so no node serves
/// the list that revokes `B`. The call says it kept the list. The gated
/// reconcile then publishes the join above the kept version: version 4, never
/// version 3 again (a second list at version 3 would fork it), and the node
/// keeps every entry of version 2.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_that_never_reached_the_node_is_kept_and_the_gated_reconcile_publishes_it_above_the_kept_version()
 {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_but_unpublished(&plan).await;

    plan.begin([]);
    let result = scene.reconcile(&plan).await;

    assert_eq!(
        reconciled_as(&result),
        Some((4, true)),
        "the gated reconcile publishes version 4: {result:?}"
    );
    assert_eq!(plan.calls(LIST_PUBLISH), 1, "one list, signed once");
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
    assert_eq!(
        scene.kept_version(),
        4,
        "the kept list is the published one"
    );
}

/// The node took the list and the answer was lost. The result is read from
/// the list the node serves: the revocation is done and published, with
/// one list signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_whose_answer_is_lost_after_the_node_took_it_is_read_back_and_reported_published()
{
    let scene = Scene::start().await;
    let plan = FaultPlan::new([lose_publish_answer()]);

    let result = scene.revoke(&scene.key_b, &plan).await;

    assert_eq!(
        revoked_as(&result),
        Some((3, true)),
        "the revocation is read from the served list: {result:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "nothing was signed or sent again"
    );
    assert_eq!(scene.kept_version(), 3, "one list signed and kept");
    scene
        .assert_served(
            3,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// On the kept state, the next gated action (the revocation of `C`)
/// signs one list that carries the tombstone of `B` and the one of `C`, above
/// the kept version, with one publish request and no notice for either. The
/// product already builds on the kept list; the first assertion is the kept
/// fact of the call this one builds on.
#[tokio::test(flavor = "multi_thread")]
async fn the_next_gated_revocation_carries_the_kept_tombstones_in_its_one_list() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_but_unpublished(&plan).await;
    let notices = scene.profile.pending_own_device_notices().unwrap().len();

    plan.begin([]);
    let result = scene.revoke(&scene.key_c, &plan).await;

    assert_eq!(
        revoked_as(&result),
        Some((4, true)),
        "the next gated list is version 4: {result:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "one list, not one for B and one for C"
    );
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_e],
            &[&scene.key_b, &scene.key_c],
        )
        .await;
    assert_eq!(
        scene.profile.pending_own_device_notices().unwrap().len(),
        notices,
        "this device raises no notice for a revocation it made"
    );
}

/// After a confirmed revocation there is nothing to finish: the gated
/// reconcile reports the served version, signs nothing and sends no list.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_with_nothing_to_finish_signs_and_publishes_nothing() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([]);
    let revoked = scene.revoke(&scene.key_b, &plan).await;
    assert_eq!(
        revoked_as(&revoked),
        Some((3, true)),
        "precondition: the revocation is confirmed: {revoked:?}"
    );

    plan.begin([]);
    let result = scene.reconcile(&plan).await;

    assert_eq!(
        reconciled_as(&result),
        Some((3, false)),
        "the served list holds the join: {result:?}"
    );
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "no list was sent");
    assert_eq!(scene.kept_version(), 3, "the kept list is unchanged");
    scene
        .assert_served(
            3,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// On the kept state, another device publishes version 4, which
/// revokes `E` and not `B`. The reconcile signs the join of the kept list and
/// the served one above the higher of the two: version 5, in one list, and the
/// node serves `B` and `E` revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_signs_above_the_served_list_when_that_is_above_the_kept_list() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    let founded_listed = scene.listed.clone();
    scene.kept_but_unpublished(&plan).await;
    let mut other = founded_listed;
    other.revoke(&scene.key_e).unwrap();
    directory_of(&scene.address)
        .await
        .publish_record(
            RecordKind::DeviceList,
            support::signed_device_list(&scene.account, 4, &other),
            support::TestSender::new().permit(),
        )
        .await
        .unwrap();

    plan.begin([]);
    let result = scene.reconcile(&plan).await;

    assert_eq!(
        reconciled_as(&result),
        Some((5, true)),
        "the join is signed above the served version 4: {result:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "one list, accepted at the first request"
    );
    scene
        .assert_served(
            5,
            &[&scene.key_a, &scene.key_c],
            &[&scene.key_b, &scene.key_e],
        )
        .await;
}

/// The gate. On the kept state a reconcile behind the authorization
/// of another profile (another account) is refused for that cause, before any
/// request: nothing is signed or sent, and the node and the kept list are as
/// they were.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_behind_another_profiles_authorization_signs_and_sends_nothing() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_but_unpublished(&plan).await;
    let (_folder, _other, foreign) = support::confirmed_profile_for_seed(mothers::provisioning_b());

    plan.begin([]);
    let mut directory = through(&scene.address, &plan).await;
    let result = scene
        .profile
        .reconcile_device_list(foreign, &mut directory, &[])
        .await;

    let error = error_of(result, "the authorization is for another account");
    assert!(
        matches!(error, ReconcileError::Authorization(_)),
        "the cause is the authorization: {error:?}"
    );
    assert!(!error.kept(), "nothing was kept by this call");
    assert_eq!(plan.requests().len(), 0, "no request of any kind");
    assert_eq!(scene.kept_version(), 3, "the kept list is unchanged");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
}

/// The `DeviceIdentity` receiver of the reconcile is gated as the
/// `Profile` one is (one body, two receivers): behind the authorization of
/// another profile it is refused for that cause before any request, and
/// `DeviceIdentity::authorize` itself refuses a wrong password.
#[tokio::test(flavor = "multi_thread")]
async fn the_identity_receiver_of_the_reconcile_is_gated_like_the_profile_one() {
    let founded = Founded::new().await;
    let (_folder, _other, foreign) = support::confirmed_profile_for_seed(mothers::provisioning_b());
    let plan = FaultPlan::new([]);
    let mut directory = through(&founded.address, &plan).await;

    let result = founded
        .identity
        .reconcile_device_list(foreign, &mut directory, &[])
        .await;

    let error = error_of(result, "the authorization is for another account");
    assert!(
        matches!(error, ReconcileError::Authorization(_)),
        "the cause is the authorization: {error:?}"
    );
    assert!(!error.kept(), "nothing was kept by this call");
    assert_eq!(plan.requests().len(), 0, "no request of any kind");
    let wrong = founded
        .identity
        .authorize(b"not the password of this device");
    assert!(
        matches!(wrong, Err(ProfileError::Protection(_))),
        "a wrong password is a protection refusal and gives no authorization: {:?}",
        wrong.err()
    );
}

/// A device that revoked its own key and
/// kept the list that no node confirmed is removed, and a removed device
/// publishes nothing for it: neither the kept bytes nor a list signed again.
/// The gated reconcile and a second self-revocation are refused with the
/// removed error before any request (no fetch either), and the node still
/// serves the own key active.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_publishes_nothing_for_its_own_kept_revocation() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([drop_publish()]);
    let mut directory = through(&scene.address, &plan).await;
    let result = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;
    let error = error_of(result, "the publish never reached the node");
    assert!(
        error.kept(),
        "the keep of the self-revocation returned: {error:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "one publish request left the device"
    );
    assert_eq!(
        scene.row_state(&scene.key_a),
        Some(OwnDeviceState::Removed),
        "precondition: the keep removed this device"
    );
    scene.assert_served(2, &[&scene.key_a], &[]).await;

    plan.begin([]);
    let reconciled = scene.reconcile(&plan).await;
    assert!(
        matches!(
            &reconciled,
            Err(ReconcileError::Sdk(SdkError::OwnDeviceRemoved))
        ),
        "the removed device reconciles nothing: {reconciled:?}"
    );
    assert_eq!(plan.requests().len(), 0, "no request, no fetch either");

    plan.begin([]);
    let mut directory = through(&scene.address, &plan).await;
    let again = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;
    assert!(
        matches!(
            &again,
            Err(OwnExitError::Refused(SdkError::OwnDeviceRemoved))
        ),
        "the removed device revokes nothing again: {again:?}"
    );
    assert!(
        again.as_ref().err().is_some_and(|error| !error.kept()),
        "the refused second call kept nothing: {again:?}"
    );
    assert_eq!(plan.requests().len(), 0, "no request, no fetch either");
    scene.assert_served(2, &[&scene.key_a], &[]).await;
}

/// The node took the self-revocation and the answer was lost. The result is
/// read from the served list for the own key too: the
/// revocation is done and published, and the fetch needs no permit.
#[tokio::test(flavor = "multi_thread")]
async fn a_self_revocation_whose_answer_is_lost_after_the_node_is_read_back() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([lose_publish_answer()]);
    let mut directory = through(&scene.address, &plan).await;

    let result = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;

    let outcome = result
        .as_ref()
        .ok()
        .map(|revoked| (revoked.version, revoked.published));
    assert_eq!(
        outcome,
        Some((3, true)),
        "the own revocation is read from the served list: {result:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "nothing was signed or sent again"
    );
    scene
        .assert_served(
            3,
            &[&scene.key_b, &scene.key_c, &scene.key_e],
            &[&scene.key_a],
        )
        .await;
}

/// A device whose own key is on standby (a larger key holds its id in the
/// join it kept) reconciles nothing and sends nothing: the refusal comes before
/// any request.
#[tokio::test(flavor = "multi_thread")]
async fn a_standby_device_reconciles_nothing_and_sends_nothing() {
    let founded = Founded::new().await;
    let rival = loop {
        let candidate = new_key();
        if candidate.serialize() > founded.key_a.serialize() {
            break candidate;
        }
    };
    let mut other = DeviceSet::new();
    other.add(device(1), rival).unwrap();
    let other_bytes = support::signed_device_list(&founded.account, 2, &other);
    founded.sibling_publishes(2, &other).await;
    // The device joins the list it received (the gated reconcile behind its
    // own password), which keeps the join: its own key is now beside a larger key at
    // its id.
    let mut directory = directory_of(&founded.address).await;
    let authorization = founded.identity.authorize(PASSWORD.as_bytes()).unwrap();
    founded
        .identity
        .reconcile_device_list(authorization, &mut directory, &[&other_bytes])
        .await
        .unwrap();
    let Founded {
        address,
        account,
        identity,
        folder,
        key_a,
        _node: _held_node,
        ..
    } = founded;
    drop(identity);
    let profile = Profile::open_existing_in(
        &folder.path().join("a.db"),
        PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let state = profile
        .own_device_rows()
        .unwrap()
        .into_iter()
        .find(|row| *row.key() == sdk_key(&key_a))
        .map(|row| row.state());
    assert_eq!(
        state,
        Some(OwnDeviceState::Standby),
        "precondition: standby"
    );
    let plan = FaultPlan::new([]);
    let mut directory = through(&address, &plan).await;

    let result = profile
        .reconcile_device_list(
            profile.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[],
        )
        .await;

    assert!(
        matches!(&result, Err(ReconcileError::Sdk(SdkError::OwnKeyStandby))),
        "a standby device reconciles nothing: {result:?}"
    );
    assert_eq!(plan.requests().len(), 0, "no request, no fetch either");
    drop(account);
}

/// A revocation that fails before the keep (the key is in no list, so the
/// signer refuses it) kept nothing: the error says so, nothing left the device,
/// the rows are as they were and there is nothing for the reconcile to finish.
/// The revocation of a listed key then succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_that_fails_before_the_keep_is_not_kept_and_leaves_nothing_to_finish() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([]);
    let unlisted = new_key();

    let result = scene.revoke(&unlisted, &plan).await;

    let error = error_of(result, "the key is in no list");
    assert!(!error.kept(), "no keep of this call returned: {error:?}");
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "nothing left the device");
    assert_eq!(scene.kept_version(), 2, "the kept list is unchanged");
    assert_eq!(scene.row_state(&scene.key_b), Some(OwnDeviceState::Active));
    plan.begin([]);
    let reconciled = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((2, false)),
        "nothing is kept, so nothing is signed: {reconciled:?}"
    );
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "no list was sent");
    let again = scene.revoke(&scene.key_b, &plan).await;
    assert_eq!(
        revoked_as(&again),
        Some((3, true)),
        "the revocation of a listed key succeeds: {again:?}"
    );
}

/// A revocation fetches the served list before its keep,
/// so a fetch that fails on the wire ends the call with nothing kept: the error
/// says so, nothing was signed or sent, the rows are as they were and there is
/// nothing for the reconcile to finish. The revocation without the fault then
/// succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_whose_fetch_fails_is_not_kept_and_leaves_nothing_to_finish() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([fail_fetch()]);

    let result = scene.revoke(&scene.key_b, &plan).await;

    let error = error_of(result, "the fetch of the served list failed");
    assert!(!error.kept(), "no keep of this call returned: {error:?}");
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "nothing left the device");
    assert_eq!(scene.kept_version(), 2, "the kept list is unchanged");
    assert_eq!(scene.row_state(&scene.key_b), Some(OwnDeviceState::Active));
    plan.begin([]);
    let reconciled = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((2, false)),
        "nothing is kept, so nothing is signed: {reconciled:?}"
    );
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "no list was sent");
    let again = scene.revoke(&scene.key_b, &plan).await;
    assert_eq!(
        revoked_as(&again),
        Some((3, true)),
        "the revocation without the fault succeeds: {again:?}"
    );
}

/// K2b: the `published` flag of the result read is true only
/// when the bytes the node serves are the bytes this call kept, never by version
/// equality. Another device's list at the same version that also revokes `B`
/// reaches the node in place of this device's publish: the revocation is done,
/// and it is not this call's publication.
#[tokio::test(flavor = "multi_thread")]
async fn a_sibling_list_at_the_same_version_that_revokes_the_key_is_not_this_calls_publication() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    let mut sibling = scene.listed.clone();
    sibling.revoke(&scene.key_b).unwrap();
    let sibling_bytes = support::signed_device_list(&scene.account, 3, &sibling);
    plan.begin([swap_publish(sibling_bytes.clone())]);

    let result = scene.revoke(&scene.key_b, &plan).await;

    assert_eq!(
        revoked_as(&result),
        Some((3, false)),
        "the revocation is found served, in another device's list: {result:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "one publish request reached the wire"
    );
    assert_eq!(
        scene.kept_version(),
        3,
        "this device kept its own version 3"
    );
    assert_eq!(
        scene.served_bytes().await,
        sibling_bytes,
        "the node serves the sibling's list"
    );
}

/// A refusal after the keep that is neither `STALE` nor `CONFLICT` (the
/// node answers `INVALID`) still means the list is kept: the fact is the keep,
/// not a lost answer. The gated reconcile then finishes the revocation.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_after_the_keep_is_kept_and_the_gated_reconcile_finishes_it() {
    let scene = Scene::start().await;
    let plan = FaultPlan::new([refuse_publish(ErrorCode::Invalid)]);

    let result = scene.revoke(&scene.key_b, &plan).await;

    let error = error_of(result, "the node refused the publish");
    assert!(
        error.kept(),
        "the keep returned before the refusal: {error:?}"
    );
    assert_eq!(scene.kept_version(), 3, "A kept version 3");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
    plan.begin([]);
    let reconciled = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((4, true)),
        "the gated reconcile finishes it: {reconciled:?}"
    );
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// The publication of a reconcile is a publication too: when its list was kept
/// and never reached the node, the error says so, and the next gated reconcile
/// signs the join above the kept version and publishes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_publication_that_never_reached_the_node_is_kept_and_the_next_reconcile_finishes_it()
 {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_but_unpublished(&plan).await;
    plan.begin([drop_publish()]);

    let first = scene.reconcile(&plan).await;

    let error = error_of(first, "the reconcile publish never reached the node");
    assert!(
        error.kept(),
        "the keep of the reconcile returned: {error:?}"
    );
    assert_eq!(scene.kept_version(), 4, "the reconcile kept version 4");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
    plan.begin([]);
    let second = scene.reconcile(&plan).await;
    assert_eq!(
        reconciled_as(&second),
        Some((5, true)),
        "the next reconcile signs above the kept version 4: {second:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "one list, accepted at the first request"
    );
    scene
        .assert_served(
            5,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// The node took the list the reconcile signed and the answer was lost. The
/// result is read from the served list: published, one list.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_whose_answer_is_lost_after_the_node_took_it_is_read_back() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_but_unpublished(&plan).await;
    plan.begin([lose_publish_answer()]);

    let result = scene.reconcile(&plan).await;

    assert_eq!(
        reconciled_as(&result),
        Some((4, true)),
        "the joined list is found at the node: {result:?}"
    );
    assert_eq!(
        plan.calls(LIST_PUBLISH),
        1,
        "nothing was signed or sent again"
    );
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// A reconcile whose fetch of the served list fails
/// signs nothing and keeps nothing (the fetch comes before the signing), and
/// the error says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_that_cannot_fetch_the_list_signs_and_keeps_nothing() {
    let scene = Scene::start().await;
    let plan = FaultPlan::default();
    scene.kept_but_unpublished(&plan).await;
    plan.begin([fail_fetch()]);

    let result = scene.reconcile(&plan).await;

    let error = error_of(result, "the fetch of the served list failed");
    assert!(!error.kept(), "no keep of this call returned: {error:?}");
    assert_eq!(plan.calls(LIST_PUBLISH), 0, "nothing was signed or sent");
    assert_eq!(scene.kept_version(), 3, "the kept list is unchanged");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
}
