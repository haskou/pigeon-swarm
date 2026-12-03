// SPDX-License-Identifier: AGPL-3.0-only
//! The real wire, with the real
//! in-memory drafter: from the acceptance to the listing the new device writes
//! no file and holds none open, and the activation is the first write.
//!
//! The check starts at the acceptance, because from there to the end of the
//! test the existing device keeps its own profile open (the holder of the
//! scene), so the files held at the start stay held at every step. The span
//! from the invitation to the acceptance, and the exits before the reply, are
//! checked in `scripted::clock::no_file`, where the existing device holds no
//! profile between two steps. The activation itself is the positive control:
//! the probe must see the store it opens.

use super::*;
use crate::linking_new_device::open_files::{OpenFiles, entries_under};

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_writes_no_file_before_activation() {
    let mut scene = Scene::confirmed().await;
    let data = tempfile::tempdir().unwrap();
    let files = OpenFiles::now().await;

    // An error return leaves the linking as it was and opens nothing.
    assert!(matches!(
        scene.linking.wait_step(&Libp2pConnector).await,
        Err(LinkingError::NewDeviceOutOfOrder)
    ));
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    files
        .assert_none_opened("an error return before the reply")
        .await;

    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(scene, &drafter).await;
    assert!(scene.linking.holds_secrets());
    files
        .assert_none_opened("the reply is sent: keys made, mailboxes registered")
        .await;
    assert_eq!(entries_under(data.path()), Vec::<std::path::PathBuf>::new());

    let device_key = drafter.device_key();
    the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    files
        .assert_none_opened("the existing device listed the new key")
        .await;

    let step = scene.linking.wait_step(&Libp2pConnector).await;
    let WaitEnd::Linked(linked) = ended(step.unwrap()) else {
        panic!("the verified listing lists the device");
    };
    assert!(
        !scene.linking.holds_secrets(),
        "the linking handed them over"
    );
    files.assert_none_opened("linked, not yet activated").await;
    assert_eq!(
        entries_under(data.path()),
        Vec::<std::path::PathBuf>::new(),
        "nothing is written before the activation"
    );

    let database = data.path().join("new-device.db");
    let profile = tokio::task::block_in_place(|| drafter.inner.activate(&linked, &database))
        .expect("activation");

    let written = entries_under(data.path());
    assert!(
        written.contains(&database),
        "the activation writes the store: {written:?}"
    );
    if files.reads_descriptors() {
        let data_root = std::fs::canonicalize(data.path()).unwrap();
        let opened = files.opened_since().await;
        assert!(
            opened.iter().any(|path| path.starts_with(&data_root)),
            "the probe sees the store the activation opened: {opened:?}"
        );
    }
    drop(profile);
}
