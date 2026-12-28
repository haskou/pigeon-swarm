// SPDX-License-Identifier: AGPL-3.0-only
//! An unsent text that is deleted or replaced while its send runs: before the first commit the
//! send is refused and nothing of it left; after it there is nothing to delete.

use super::{super::outbox_paths::set_before_directory, *};
use crate::hook_slot::{Armed, Hook};

/// Where the send is when the text goes, or what goes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// A seal on a session that stands.
    OnASession,
    /// The first message, from a bundle.
    FromABundle,
    /// The keep for every device: no node answers the first step.
    KeptAfterStepOne,
    /// The keep for one device: its bundle is not served.
    KeptForOneDevice,
    /// The seal for the second device, after the first one failed at a cap.
    AfterAFullDevice,
    /// As the first message, with a new text in place of the old one.
    Replaced,
}

/// Has another handle delete the unsent text `row`, or replace it, when `way` says so.
fn gone_beside(way: Way, run: &Kept<'_>, bob: &Party, row: HistoryRowId) -> Armed<Hook> {
    let other = OtherHandle::of(run.alice, bob);
    let (account, network) = (bob.account_id(), run.network.clone());
    // The second connection of the keep for one device is the one that asks for the bundle.
    let mut runs_before = usize::from(way == Way::KeptForOneDevice);
    let mut left = Some(row.to_core());
    let goes = move || {
        if runs_before > 0 {
            runs_before -= 1;
        } else if let Some(row) = left.take() {
            if way == Way::Replaced {
                let edited = other
                    .profile
                    .store_unsent(&account, &network, b"edited", Some(&row));
                edited.unwrap();
            } else {
                other.profile.delete_unsent(&row).unwrap();
            }
        }
    };
    match way {
        Way::KeptAfterStepOne | Way::KeptForOneDevice => set_before_directory(goes),
        Way::OnASession | Way::FromABundle | Way::AfterAFullDevice | Way::Replaced => {
            test_hook::set(goes)
        }
    }
}

async fn is_never_sent(way: Way, run: &mut Kept<'_>, bob: &Party) {
    let row = stored(run, b"to bob");
    let before = left_by(run);
    let hook = gone_beside(way, run, bob, row);

    let refused = send_unsent(run, row).await;

    drop(hook);
    assert_eq!(
        refused.unwrap_err(),
        UnsentRefused::NotThere.into(),
        "{way:?}"
    );
    assert_eq!(left_by(run), before, "{way:?}: nothing of it is stored");
    let texts = run.alice.profile.unsent_texts(&bob.account_id()).unwrap();
    let still: Vec<Vec<u8>> = texts
        .texts
        .into_iter()
        .map(|text| text.into_text().to_vec())
        .collect();
    if way == Way::Replaced {
        assert_eq!(still, [b"edited".to_vec()]);
    } else {
        assert!(still.is_empty(), "{way:?}");
    }
}

#[tokio::test]
async fn an_unsent_text_deleted_beside_its_send_is_never_sent() {
    for way in [
        Way::OnASession,
        Way::FromABundle,
        Way::KeptAfterStepOne,
        Way::KeptForOneDevice,
        Way::Replaced,
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut run = Kept::stored(&alice, &bob, node, clock).await;
        match way {
            Way::OnASession => drop(run.send(b"before").await.unwrap()),
            Way::KeptAfterStepOne => run.down(),
            Way::KeptForOneDevice => run.directory_budget.store(1, Ordering::SeqCst),
            Way::FromABundle | Way::AfterAFullDevice | Way::Replaced => {}
        }
        Box::pin(is_never_sent(way, &mut run, &bob)).await;
    }

    let clock = start();
    let (alice, bob, _second, node, second_directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    plant_copies(&alice.profile, &bob.remote(), 100, 16);
    run.swap_directory(second_directory);
    Box::pin(is_never_sent(Way::AfterAFullDevice, &mut run, &bob)).await;
}

#[tokio::test]
async fn after_the_first_commit_there_is_no_unsent_text_to_delete_and_every_device_gets_the_text() {
    let clock = start();
    let (alice, bob, second, node, second_directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let row = stored(&run, b"to bob");
    let other = OtherHandle::of(&alice, &bob);
    let directory = std::sync::Arc::clone(&run.directory);
    let mut next = Some(second_directory);
    let commits = std::rc::Rc::new(std::cell::Cell::new(0));
    let hook = test_hook::set({
        let commits = commits.clone();
        move || {
            commits.set(commits.get() + 1);
            if let Some(next) = next.take() {
                *directory.lock().unwrap() = next;
            } else {
                let late = other.profile.delete_unsent(&row.to_core());
                assert_eq!(late, Err(UnsentRefused::NotThere.into()));
            }
        }
    });

    let sent = send_unsent(&mut run, row).await.unwrap();

    drop(hook);
    assert_eq!(commits.get(), 2);
    assert!(sent.taken_for_every_device(), "{sent:?}");
    assert_eq!(sent.copies().len(), 2);
    assert_sent_once(&alice, &bob, row, "to bob");
    for (intro, device) in run.mesh.stored_intros().iter().zip([&bob, &second]) {
        let read = open(device, &intro.blob).unwrap();
        assert_eq!(read.as_slice(), b"to bob");
    }
}
