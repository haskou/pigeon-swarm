// SPDX-License-Identifier: AGPL-3.0-only
//! Row W9: what the step sends, to whom, where and how many blobs.

use super::{
    mesh::Answer,
    scene::{Household, NODE, OTHER_NODE},
};

/// A blob of the 16 KiB bucket: a session start never goes below it (spec
/// section 3.11.1) and the frame is a little shorter than its bucket.
fn in_16_kib_bucket(blob: &[u8]) -> bool {
    (12 * 1024..=16 * 1024).contains(&blob.len())
}

/// A blob of the 64 KiB bucket.
fn in_64_kib_bucket(blob: &[u8]) -> bool {
    (16 * 1024 + 1..=64 * 1024).contains(&blob.len())
}

/// The blob a node stored for device `id`; the test fails by assertion when
/// there is none.
fn stored_blob(home: &Household, id: u8) -> Vec<u8> {
    let blob = home
        .mesh
        .stored_intros()
        .into_iter()
        .find(|intro| intro.device_id == id)
        .map(|intro| intro.blob);
    assert!(blob.is_some(), "no blob stored for device {id}");
    blob.unwrap_or_default()
}

#[tokio::test]
async fn a_run_leaves_one_blob_in_the_intro_queue_of_the_one_active_sibling() {
    let home = Household::new(2);

    let report = home.run().await.unwrap();

    let stored = home.mesh.stored_intros();
    assert_eq!(stored.len(), 1, "one blob stored");
    let intro = &stored[0];
    assert_eq!(intro.device_id, 2);
    assert_eq!(intro.key, home.device(2).key_hash(), "the key of the list");
    assert_eq!(intro.address, NODE);
    assert_eq!((report.sent(), report.pending()), (1, 0));
}

#[tokio::test]
async fn a_run_leaves_one_blob_for_each_of_two_active_siblings() {
    let home = Household::new(3);

    let report = home.run().await.unwrap();

    let mut devices: Vec<u8> = home
        .mesh
        .stored_intros()
        .iter()
        .map(|intro| intro.device_id)
        .collect();
    devices.sort_unstable();
    assert_eq!(devices, [2, 3]);
    assert_eq!((report.sent(), report.pending()), (2, 0));
}

#[tokio::test]
async fn the_blob_of_a_sibling_opens_at_the_sibling_as_the_message_of_an_own_device() {
    let home = Household::new(2);
    home.run().await.unwrap();

    let blob = stored_blob(&home, 2);

    assert!(home.opens_as_control(2, &blob));
}

#[tokio::test]
async fn the_step_never_puts_into_a_mailbox_and_opens_no_class_u_connection() {
    let home = Household::new(3);

    home.run().await.unwrap();

    assert_eq!(
        home.mesh.stored_intros().len(),
        2,
        "the blobs went by intro"
    );
    assert_eq!(home.mesh.all_put_attempts(), 0, "no Put into any mailbox");
    assert!(home.mesh.own_connections().is_empty(), "no class U node");
}

#[tokio::test]
async fn the_own_list_and_the_bundle_are_asked_of_the_first_class_n_node_only() {
    let home = Household::new(2);

    home.run_with(&[NODE, OTHER_NODE], &Household::new_grant())
        .await
        .unwrap();

    assert_eq!(home.mesh.stored_intros().len(), 1);
    assert_eq!(home.mesh.directory_addresses(), [NODE]);
}

#[tokio::test]
async fn the_blob_of_a_session_start_is_padded_to_the_16_kib_intro_bucket() {
    let home = Household::new(2);
    home.run().await.unwrap();

    let blob = stored_blob(&home, 2);

    assert!(in_16_kib_bucket(&blob), "{} bytes", blob.len());
}

#[tokio::test]
async fn an_own_list_of_thirty_devices_sends_the_blob_in_the_64_kib_intro_bucket() {
    let home = Household::new(2);
    home.list_thirty_devices();

    home.run().await.unwrap();

    let blob = stored_blob(&home, 2);
    assert!(in_64_kib_bucket(&blob), "{} bytes", blob.len());
}

#[tokio::test]
async fn a_run_makes_one_attempt_per_sibling_when_the_first_node_stores_the_blob() {
    let home = Household::new(2);

    home.run_with(&[NODE, OTHER_NODE], &Household::new_grant())
        .await
        .unwrap();

    assert_eq!(home.mesh.intro_addresses(), [NODE]);
}

#[tokio::test]
async fn a_node_that_refuses_the_ticket_makes_the_run_try_the_next_class_n_node() {
    let home = Household::new(2);
    home.mesh.answer_intros([Answer::Refused]);

    let report = home
        .run_with(&[NODE, OTHER_NODE], &Household::new_grant())
        .await
        .unwrap();

    assert_eq!(home.mesh.intro_addresses(), [NODE, OTHER_NODE]);
    let stored = home.mesh.stored_intros();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].address, OTHER_NODE);
    assert_eq!((report.sent(), report.pending()), (1, 0));
}

#[tokio::test]
async fn a_sibling_no_node_answers_for_is_pending_and_the_next_run_stores_its_blob() {
    let home = Household::new(2);
    home.mesh.answer_intros([Answer::Dropped]);

    let first = home.run().await.unwrap();
    let after_the_first = home.mesh.stored_intros().len();
    let second = home.run().await.unwrap();

    assert_eq!((first.sent(), first.pending()), (0, 1));
    assert_eq!(after_the_first, 0, "nothing stored in the first run");
    assert_eq!((second.sent(), second.pending()), (1, 0));
    assert_eq!(home.mesh.stored_intros().len(), 1);
}

#[tokio::test]
async fn the_sibling_keeps_the_grant_it_reads_from_its_intro_queue_at_the_new_version() {
    let home = Household::new(2);
    home.run().await.unwrap();
    let blob = stored_blob(&home, 2);

    home.reads_and_keeps(2, &blob);

    assert_eq!(home.kept_version(2), Some(2));
}

#[tokio::test]
async fn each_of_two_siblings_keeps_the_grant_of_its_own_blob() {
    let home = Household::new(3);
    home.run().await.unwrap();
    let (first, second) = (stored_blob(&home, 2), stored_blob(&home, 3));

    home.reads_and_keeps(2, &first);
    home.reads_and_keeps(3, &second);

    assert_eq!(
        (home.kept_version(2), home.kept_version(3)),
        (Some(2), Some(2))
    );
}

#[tokio::test]
async fn a_second_blob_of_the_same_grant_is_ignored_and_the_sibling_holds_one_record() {
    let home = Household::new(2);
    let grant = Household::grant_at(2);
    home.run_with(&[NODE], &grant).await.unwrap();
    home.run_with(&[NODE], &grant).await.unwrap();
    let blobs: Vec<Vec<u8>> = home
        .mesh
        .stored_intros()
        .into_iter()
        .map(|intro| intro.blob)
        .collect();
    assert_eq!(blobs.len(), 2, "a blob in each run");

    for blob in &blobs {
        home.reads_and_keeps(2, blob);
    }

    assert_eq!(home.kept_count(2), 1, "store rule 4: one record");
    assert_eq!(home.kept_version(2), Some(2));
}

/// Two runs deliver a grant to the sibling in turn and the sibling keeps what
/// each blob carries: a lower version does not replace the kept grant (store
/// rule 3) and a higher one does (store rule 5).
#[tokio::test]
async fn a_blob_of_another_version_keeps_the_grant_by_the_store_rules() {
    let cases = [
        (
            "a_blob_of_a_lower_version_does_not_replace_the_kept_grant",
            (3, 2),
            "store rule 3",
        ),
        (
            "a_blob_of_a_higher_version_replaces_the_kept_grant",
            (2, 3),
            "store rule 5",
        ),
    ];
    for (case, (first, second), rule) in cases {
        let home = Household::new(2);
        home.run_with(&[NODE], &Household::grant_at(first))
            .await
            .unwrap();
        home.run_with(&[NODE], &Household::grant_at(second))
            .await
            .unwrap();
        let blobs: Vec<Vec<u8>> = home
            .mesh
            .stored_intros()
            .into_iter()
            .map(|intro| intro.blob)
            .collect();
        assert_eq!(blobs.len(), 2, "{case}: a blob in each run");

        for blob in &blobs {
            home.reads_and_keeps(2, blob);
        }

        assert_eq!(home.kept_version(2), Some(3), "{case}: {rule}");
    }
}

#[tokio::test]
async fn the_sibling_keeps_the_grant_of_a_blob_in_the_64_kib_bucket() {
    let home = Household::new(2);
    home.list_thirty_devices();
    home.run().await.unwrap();
    let blob = stored_blob(&home, 2);
    assert!(in_64_kib_bucket(&blob), "{} bytes", blob.len());

    home.reads_and_keeps(2, &blob);

    assert_eq!(home.kept_version(2), Some(2));
}
