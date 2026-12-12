// SPDX-License-Identifier: AGPL-3.0-only
//! The size of the message of the fan-out (spec section 3.11.1): it starts a
//! session from a verified bundle and carries the sender records, so it travels
//! in the 16 KiB bucket with room for a grant of at most 585 bytes; where the
//! records need the 64 KiB bucket the message is sent, never refused, and the
//! fan-out still completes.

use super::{SEED_B, Scene, in_16_kib_bucket, in_64_kib_bucket, run};

#[tokio::test]
async fn a_grant_of_the_longest_network_id_still_travels_in_the_16_kib_bucket() {
    // 255 bytes of network id: 1 + 1 + 255 + 32 + 32 + 8 = 329 bytes, then the node field
    // (a length byte and the node of the own mailbox).
    let scene = Scene::in_network(&[b'n'; 255], &[(SEED_B, 1)]);

    let report = run(&scene).await;

    let correspondent = &scene.correspondents[0];
    let stored = scene.mesh.stored_intros();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        (stored[0].account, stored[0].device_id),
        (correspondent.bytes(), 1)
    );
    assert!(
        in_16_kib_bucket(&stored[0].blob),
        "{} bytes",
        stored[0].blob.len()
    );
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(report.completed(), 1);
}

#[tokio::test]
async fn records_that_need_the_64_kib_bucket_are_sent_and_the_run_completes() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    scene.grow_own_list(100);

    let report = run(&scene).await;

    let correspondent = &scene.correspondents[0];
    for device_id in [1, 2] {
        let stored = scene
            .mesh
            .intro_blob_for(correspondent.bytes(), device_id)
            .unwrap_or_else(|| panic!("device {device_id} was sent to"));
        assert!(in_64_kib_bucket(&stored), "{} bytes", stored.len());
    }
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(report.sent(), 2);
    assert_eq!(report.completed(), 1);
    assert_eq!(report.pending(), 0);
}
