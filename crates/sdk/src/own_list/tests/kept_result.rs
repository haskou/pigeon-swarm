// SPDX-License-Identifier: AGPL-3.0-only
//! The result read of a lost answer and the kept fact of a publication (spec
//! section 3.2, "A revocation that no node confirmed"): a revocation or a
//! reconcile whose request got no answer is read from one fetch of the served
//! list, which signs and sends nothing; every error after a keep of the call
//! says so, and no error before it does.
//!
//! These are the offline killers of the generated mutants of the engine, the
//! endings and the error mapping; the end-to-end halves are the tests K1 to K6
//! and KR1 to KR7 of `tests/it/revocation/kept.rs` of `pigeon-libp2p-client`,
//! which run against the real node.

use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_proto::directory::ErrorCode;

use super::{Bench, Op, device};
use crate::{linking::Publish, own_list::OwnListOutcome};

/// How many fetches the node has answered so far.
fn fetches(bench: &Bench) -> usize {
    bench.node.requests().len() - bench.node.published().len()
}

/// What a read of the served list after a lost answer gives for `outcome`:
/// the version and whether this call's own bytes are the ones served.
fn taken(outcome: &OwnListOutcome) -> Option<(u64, bool)> {
    match outcome {
        OwnListOutcome::Published { version, .. } => Some((*version, true)),
        OwnListOutcome::Settled { version } => Some((*version, false)),
        OwnListOutcome::Confirmed { .. } | OwnListOutcome::KeyRevoked => None,
    }
}

/// A list of the version `version` that this device's account signs and that
/// revokes `bench.second`, with an extra entry so that its bytes differ from
/// the ones this device signs.
fn sibling_revoking_the_second(bench: &Bench, version: u64) -> Vec<u8> {
    let mut devices: DeviceSet = bench.scene.first_devices();
    devices.add(device(2), bench.second.unwrap()).unwrap();
    devices.revoke(&bench.second.unwrap()).unwrap();
    devices.add(device(4), bench.third).unwrap();
    // Each key under the `added_at` the kept list gives it, so the list holds
    // everything the call signed.
    let kept = bench.verified(bench.kept_bytes());
    bench
        .scene
        .list(version, &kept.devices().merge(&devices).unwrap())
}

#[tokio::test]
async fn a_revocation_taken_by_the_node_whose_answer_was_lost_is_read_back_and_published() {
    for op in [Op::RevokeDevice, Op::RevokeOwn] {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        let version = bench.kept_version() + 1;
        bench.node.script(&[Publish::Lost { stored: true }]);

        let outcome = bench.run_noting_the_keep(op).await;

        let outcome = outcome.unwrap_or_else(|failure| panic!("{op:?}: {:?}", failure.error));
        assert_eq!(taken(&outcome), Some((version, true)), "{op:?}");
        assert_eq!(bench.node.published().len() - before, 1, "{op:?}: one list");
        assert_eq!(bench.kept_version(), version, "{op:?}");
    }
}

#[tokio::test]
async fn a_sibling_list_that_shows_the_revocation_is_not_this_calls_publication() {
    let mut bench = Bench::with_second().await;
    let version = bench.kept_version() + 1;
    let sibling = sibling_revoking_the_second(&bench, version);
    bench.node.script(&[Publish::Lost { stored: false }]);
    bench.node.serve_after_publish(vec![sibling.clone()]);

    let outcome = bench.run_noting_the_keep(Op::RevokeDevice).await.unwrap();

    assert_eq!(
        taken(&outcome),
        Some((version, false)),
        "the sibling's bytes at the same version are served, not this call's"
    );
    assert_ne!(bench.node.published()[1], sibling, "the bytes differ");
}

#[tokio::test]
async fn a_lost_answer_that_no_served_list_confirms_is_an_error_with_the_list_kept() {
    for op in [Op::RevokeDevice, Op::RevokeOwn, Op::Reconcile] {
        let mut bench = Bench::with_second().await;
        let version = bench.kept_version() + 1;
        bench.node.script(&[Publish::Lost { stored: false }]);

        let failure = bench.run_noting_the_keep(op).await.unwrap_err();

        assert!(failure.kept, "{op:?}: the list is kept");
        assert_eq!(bench.kept_version(), version, "{op:?}");
        assert_eq!(bench.node.published().len(), 2, "{op:?}: the list was sent");
    }
}

#[tokio::test]
async fn a_failed_result_read_keeps_the_error_of_the_lost_answer_and_the_kept_fact() {
    for op in [Op::RevokeDevice, Op::Reconcile] {
        let mut bench = Bench::with_second().await;
        bench.node.script(&[Publish::Lost { stored: true }]);
        // The fetch of the start passes; the one of the result read fails.
        bench.node.fail_fetches_after(fetches(&bench) + 1);

        let failure = bench.run_noting_the_keep(op).await.unwrap_err();

        assert!(failure.kept, "{op:?}");
        assert_eq!(
            bench.node.published().len(),
            2,
            "{op:?}: nothing was signed or sent again"
        );
    }
}

#[tokio::test]
async fn a_fetch_that_fails_before_the_keep_keeps_nothing() {
    let mut bench = Bench::with_second().await;
    let kept = bench.kept_bytes();
    let before = bench.node.published().len();
    bench.node.fail_fetches_after(fetches(&bench));

    let failure = bench
        .run_noting_the_keep(Op::RevokeDevice)
        .await
        .unwrap_err();

    assert!(!failure.kept, "the fetch failed before the keep");
    assert_eq!(bench.kept_bytes(), kept, "nothing was kept");
    assert_eq!(bench.node.published().len(), before, "nothing was sent");
}

#[tokio::test]
async fn a_refusal_after_the_keep_is_a_kept_list_whatever_the_code() {
    for code in [ErrorCode::Internal, ErrorCode::DeviceNotActive] {
        let mut bench = Bench::with_second().await;
        bench.node.script(&[Publish::Refuse(code)]);

        let failure = bench
            .run_noting_the_keep(Op::RevokeDevice)
            .await
            .unwrap_err();

        assert!(failure.kept, "{code:?}");
    }
}

#[tokio::test]
async fn a_stale_answer_that_nothing_confirms_ends_with_the_list_kept() {
    let mut bench = Bench::with_second().await;
    bench.node.script(&[Publish::Stale(1)]);

    let failure = bench
        .run_noting_the_keep(Op::RevokeDevice)
        .await
        .unwrap_err();

    assert!(failure.kept);
}

#[tokio::test]
async fn a_reconcile_whose_answer_was_lost_is_read_back_when_the_node_took_it() {
    let mut bench = Bench::with_second().await;
    let before = bench.node.published().len();
    bench.node.script(&[Publish::Lost { stored: true }]);

    let outcome = bench.run_noting_the_keep(Op::Reconcile).await.unwrap();

    let published = bench.node.published();
    assert_eq!(published.len() - before, 1, "one list");
    assert_eq!(
        taken(&outcome),
        Some((bench.verified(published[before].clone()).version(), true))
    );
}

#[tokio::test]
async fn a_served_list_that_holds_the_join_settles_a_reconcile_whose_answer_was_lost() {
    let mut bench = Bench::with_second().await;
    // The join of the kept list and the received one, each key under the
    // `added_at` the join gives it, and one more device.
    let kept = bench.verified(bench.kept_bytes());
    let mut devices = kept.devices().merge(bench.received()[0].devices()).unwrap();
    devices.add(device(4), super::new_key()).unwrap();
    bench.node.script(&[Publish::Lost { stored: false }]);
    bench
        .node
        .serve_after_publish(vec![bench.scene.list(9, &devices)]);

    let outcome = bench.run_noting_the_keep(Op::Reconcile).await.unwrap();

    assert_eq!(taken(&outcome), Some((9, false)), "a list above the join");
}

#[tokio::test]
async fn a_served_list_below_the_join_never_settles_a_reconcile() {
    let mut bench = Bench::with_second().await;
    bench.node.script(&[Publish::Lost { stored: false }]);
    bench.node.serve_after_publish(vec![bench.first.clone()]);

    let failure = bench.run_noting_the_keep(Op::Reconcile).await.unwrap_err();

    assert!(failure.kept);
}

#[tokio::test]
async fn a_tombstone_the_served_list_lacks_is_not_held_by_it() {
    // The served list holds every key of the join as active, but not the
    // tombstone of the key this device revoked: it does not hold the join.
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    bench.run(Op::RevokeDevice).await.unwrap();
    let mut devices: DeviceSet = bench.scene.first_devices();
    devices.add(device(2), second).unwrap();
    devices.add(device(3), bench.third).unwrap();
    bench.node.script(&[Publish::Lost { stored: false }]);
    bench
        .node
        .serve_after_publish(vec![bench.scene.list(9, &devices)]);

    let failure = bench.run_noting_the_keep(Op::Reconcile).await.unwrap_err();

    assert!(failure.kept);
}

/// The kept fact of the public errors, from what the engine reported: the
/// variants that follow a keep say it, the others do not.
mod kept_fact {
    use super::super::OwnListError;
    use crate::{
        error::SdkError, identity::ReconcileError, own_list::PublishFailure,
        profile::own_exit::OwnExitError, revocation::RevocationError,
    };

    fn failure(error: OwnListError, kept: bool) -> PublishFailure {
        PublishFailure { error, kept }
    }

    fn unanswered() -> OwnListError {
        OwnListError::Sdk(SdkError::OwnDeviceRemoved)
    }

    #[test]
    fn a_revocation_error_after_a_keep_is_kept_and_before_it_is_not() {
        let after = RevocationError::from(failure(unanswered(), true));
        let before = RevocationError::from(failure(unanswered(), false));

        assert!(matches!(after, RevocationError::Kept(_)), "{after:?}");
        assert!(after.kept());
        assert!(matches!(before, RevocationError::Sdk(_)), "{before:?}");
        assert!(!before.kept());
    }

    #[test]
    fn the_typed_ends_of_the_rounds_of_a_revocation_are_kept() {
        for end in [
            OwnListError::StaleNotConfirmed,
            OwnListError::ConflictNotResolved,
            OwnListError::VersionFloorNotReached,
        ] {
            let error = RevocationError::from(failure(end, true));

            assert!(error.kept(), "{error:?}");
            assert!(!matches!(
                error,
                RevocationError::Kept(_) | RevocationError::Sdk(_)
            ));
        }
        assert!(!RevocationError::Sdk(SdkError::OwnKeyStandby).kept());
    }

    #[test]
    fn a_reconcile_error_after_a_keep_is_kept_and_before_it_is_not() {
        let after = ReconcileError::from(failure(unanswered(), true));
        let before = ReconcileError::from(failure(unanswered(), false));

        assert!(matches!(after, ReconcileError::Kept(_)), "{after:?}");
        assert!(after.kept());
        assert!(matches!(before, ReconcileError::Sdk(_)), "{before:?}");
        assert!(!before.kept());
        assert!(!ReconcileError::NoPublishedRecords.kept());
    }

    #[test]
    fn the_typed_ends_of_the_rounds_of_a_reconcile_are_kept() {
        for end in [
            OwnListError::StaleNotConfirmed,
            OwnListError::ConflictNotResolved,
            OwnListError::VersionFloorNotReached,
        ] {
            let error = ReconcileError::from(failure(end, true));

            assert!(error.kept(), "{error:?}");
            assert!(!matches!(
                error,
                ReconcileError::Kept(_) | ReconcileError::Sdk(_)
            ));
        }
    }

    #[test]
    fn an_own_exit_error_says_what_its_revocation_says() {
        let kept = OwnExitError::Revocation(RevocationError::Kept(SdkError::OwnDeviceRemoved));
        let not_kept = OwnExitError::Revocation(RevocationError::Sdk(SdkError::OwnDeviceRemoved));

        assert!(kept.kept());
        assert!(!not_kept.kept());
        assert!(!OwnExitError::Refused(SdkError::OwnDeviceRemoved).kept());
        assert!(!OwnExitError::KeyStoreNotReady.kept());
    }
}
