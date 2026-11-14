// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a `STALE` answer to the resend of a recovery, and what it
//! never does (card PS-962; ADR 0014 section 2.6 rule (b); ADR 0025 2.8.4,
//! point 2 case 4): the `sdk` against the real `pigeon-node` binary. The purge
//! scene and its flip are in `resume_publication.rs`; the faults of
//! `FaultConnector` here make a node whose floor is not the one the device
//! signed under, which the real node cannot be made to be, since a floor it
//! keeps is the one it accepted. The signed counter and the one transaction of
//! a re-sign are proven in-crate (`profile::pending_publication`).

use pigeon_sdk::profile::NodeFaultCause;

use super::{
    resume_publication::{
        batch_sequence, bundle_and_batch, bundle_version, purged_after_a_stop, resume_over,
        stopped_by,
    },
    *,
};

/// The floor a node reports at the end of the window above a first signature
/// at version 1: `1 + 1 024` (spec section 1, decision row "Re-sign window and
/// publication exits").
const END_OF_THE_WINDOW: u64 = 1 + 1_024;

/// A recovery stopped after its batch answer was lost, and the kept bytes.
async fn stopped(
    address: &str,
    first: &FirstDevice,
    directory: &tempfile::TempDir,
) -> (DirectoryRequest, DirectoryRequest) {
    bundle_and_batch(&stopped_by(Fault::LoseBatchAnswer, address, first, directory).await)
}

#[tokio::test]
async fn a_floor_at_the_end_of_the_window_is_signed_above_and_a_second_stale_answer_is_a_node_fault()
 {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let (bundle, _) = stopped(&address, &first, &directory).await;
    let connector = FaultConnector::new(Fault::BundleStaleAt(END_OF_THE_WINDOW));

    let error = resume_over(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    let RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    }) = error
    else {
        panic!("the second stale answer is a node fault: {error}");
    };
    assert_eq!(node_address, address);
    assert_eq!(cause, NodeFaultCause::StaleAfterResign);
    let bundles = connector.bundles_sent();
    assert_eq!(bundles.len(), 2, "the kept bundle, then one signed again");
    assert_eq!(bundles[0], bundle);
    assert_eq!(
        bundle_version(&bundles[1]),
        END_OF_THE_WINDOW + 1,
        "one above the floor the node reported"
    );
    assert_eq!(connector.batches_sent().len(), 0);
}

#[tokio::test]
async fn a_floor_one_above_the_window_is_a_node_fault_that_signs_nothing_and_the_next_resume_sends_the_kept_bytes()
 {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let (bundle, batch) = stopped(&address, &first, &directory).await;
    let beyond = FaultConnector::new(Fault::BundleStaleAt(END_OF_THE_WINDOW + 1));

    let error = resume_over(&beyond, &address, &first.seed, &recovered_path(&directory))
        .await
        .err()
        .unwrap();

    let RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    }) = error
    else {
        panic!("a floor beyond the window is a node fault: {error}");
    };
    assert_eq!(node_address, address);
    assert_eq!(cause, NodeFaultCause::BeyondWindow);
    assert_eq!(
        beyond.bundles_sent(),
        vec![bundle.clone()],
        "only the kept bundle"
    );
    // The record and the profile stayed: the next resume, at a node that agrees
    // with the floor it holds, sends the same bytes.
    let next = FaultConnector::new(Fault::Forward);
    let recovered = resume_over(&next, &address, &first.seed, &recovered_path(&directory))
        .await
        .unwrap();
    assert_eq!(next.bundles_sent(), vec![bundle]);
    assert_eq!(next.batches_sent(), vec![batch]);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn a_stale_answer_with_no_floor_is_a_node_fault_that_signs_nothing() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let (bundle, _) = stopped(&address, &first, &directory).await;
    let connector = FaultConnector::new(Fault::BundleStaleWithoutCurrent);

    let error = resume_over(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(
        matches!(
            error,
            RecoveryError::Profile(ProfileError::PublicationNodeFault {
                cause: NodeFaultCause::NoCurrentReported,
                ..
            })
        ),
        "{error}"
    );
    assert_eq!(connector.bundles_sent(), vec![bundle]);
}

#[tokio::test]
async fn a_stale_batch_is_signed_again_with_new_keys_and_the_bundle_is_not() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let (bundle, batch) = stopped(&address, &first, &directory).await;
    // The node reports a batch floor of 1 for the resent batch; the first batch
    // of the stop is the one whose answer was lost.
    let connector = FaultConnector::new(Fault::BatchStaleAt(1));

    let error = resume_over(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    // Every batch is answered `STALE`, so the one signed again is too: the second
    // stale answer to a message is a node fault.
    assert!(
        matches!(
            error,
            RecoveryError::Profile(ProfileError::PublicationNodeFault { .. })
        ),
        "{error}"
    );
    assert_eq!(connector.bundles_sent(), vec![bundle], "the bundle is kept");
    let batches = connector.batches_sent();
    assert_eq!(batches.len(), 2, "the kept batch, then one signed again");
    assert_eq!(batches[0], batch);
    assert_eq!(batch_sequence(&batches[1]), 2);
}

#[tokio::test]
async fn a_publication_signed_again_after_a_purge_is_the_one_a_later_resume_sends() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    purged_after_a_stop(&address, &first, &directory).await;
    // The node answers the bundle signed again `STALE` too, so the call ends in a
    // node fault after the re-sign was written.
    let refusing = FaultConnector::new(Fault::BundleStaleAt(1));
    let error = resume_over(
        &refusing,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(
            error,
            RecoveryError::Profile(ProfileError::PublicationNodeFault { .. })
        ),
        "{error}"
    );
    let signed_again = refusing.bundles_sent()[1].clone();
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .unwrap();

    assert_eq!(
        connector.bundles_sent(),
        vec![signed_again],
        "the resend is the bundle signed again, and nothing is signed a third time"
    );
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}
