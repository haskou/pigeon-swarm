// SPDX-License-Identifier: AGPL-3.0-only
//! The size of a grant-only message of the rotation (spec section 3.11.1 and
//! section 4.5.5): it starts a session from a verified bundle and carries the
//! sender records, so it travels in the 16 KiB bucket with room for a grant of
//! at most 585 bytes; where the records need the 64 KiB bucket the message is
//! sent, never refused, and the round still completes.

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, in_16_kib_bucket, in_64_kib_bucket, outcomes_of, scene::Scene,
};
use crate::messenger::RoundOutcome;

#[tokio::test]
async fn a_grant_of_the_longest_network_id_still_travels_in_the_16_kib_bucket() {
    // 255 bytes of network id: 1 + 1 + 255 + 32 + 32 + 8 = 329 bytes, then the node field
    // (a length byte and the node of the own mailbox).
    let mut scene = Scene::new(&[b'n'; 255], &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);

    let report = scene.run_delivering().await;

    let blob = scene.delivered_to(0);
    assert!(in_16_kib_bucket(&blob), "{} bytes", blob.len());
    assert_eq!(outcomes_of(&report), vec![RoundOutcome::Completed]);
}

#[tokio::test]
async fn records_that_need_the_64_kib_bucket_are_sent_and_the_round_completes() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 2)]);
    scene.revoke_a_sibling();
    scene.grow_own_list(100);
    scene.advance(AFTER_EVERY_DEADLINE);

    let report = scene.run_delivering().await;

    let peer = *scene.correspondents[0].id().as_bytes();
    assert_eq!(
        scene.mesh.intro_recipients(),
        vec![(peer, 1), (peer, 2)],
        "both devices are sent to, none refused"
    );
    for device_id in [1, 2] {
        let blob = scene.mesh.intro_blob_for(peer, device_id).unwrap();
        assert!(in_64_kib_bucket(&blob), "{} bytes", blob.len());
    }
    assert_eq!(outcomes_of(&report), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}
