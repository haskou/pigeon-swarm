// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a `STALE` answer to the resend of a recovery, and what it
//! never does (ADR 0014 section 2.6 rule (b); ADR 0025 2.8.4,
//! point 2 case 4): the `sdk` against the real `pigeon-node` binary. The purge
//! scene and its flip are in `resume_publication.rs`; the faults of
//! `FaultConnector` here make a node whose floor is not the one the device
//! signed under, which the real node cannot be made to be, since a floor it
//! keeps is the one it accepted. The exits (a floor at and beyond the end of
//! the window, no floor, a second `STALE` answer to the bundle or the batch)
//! are proven in-crate (`recovery::tests::resend`), and so are the signed
//! counter and the one transaction of a re-sign (`profile::pending_publication`);
//! the one test here reads a re-sign after a purge back through a later resume.

use super::{
    resume_publication::{purged_after_a_stop, resume_over},
    *,
};

#[tokio::test]
async fn a_publication_signed_again_after_a_purge_is_the_one_a_later_resume_sends() {
    let scene = RecoveryScene::start().await;
    purged_after_a_stop(&scene.address, &scene.first, &scene.directory).await;
    // The node answers the bundle signed again `STALE` too, so the call ends in a
    // node fault after the re-sign was written.
    let refusing = FaultConnector::new(Fault::BundleStaleAt(1));
    let error = resume_over(
        &refusing,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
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
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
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
