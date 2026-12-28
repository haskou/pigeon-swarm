// SPDX-License-Identifier: AGPL-3.0-only
//! An answer that does not go out leaves its device to the fan-out (ADR 0021 section 2.7.1): the
//! device is written down as still to be told, once for each version of the own mailbox in an
//! open, however many messages it sends.

use super::*;

/// The fan-out record of an account of one device that is still to be told: the format byte, the
/// account and no device told.
pub(super) fn nobody_told(account: &AccountId) -> Vec<u8> {
    [&[1][..], account.as_bytes(), &[0, 0]].concat()
}

impl Scene {
    /// As [`Scene::new`], at a node that refuses every answer.
    async fn refusing() -> Self {
        let scene = Self::new().await;
        scene.sent.lock().unwrap().refuses_intros = true;
        scene
    }

    /// The stored fan-out record of Alice's account.
    fn record_of_alice(&self) -> Option<Vec<u8>> {
        let account = self.alice.id();
        self.bob.profile.stored_fanout(account.as_bytes()).unwrap()
    }

    /// The fan-out told every device of Alice.
    fn alice_is_told(&self) {
        let record = self
            .bob
            .profile
            .pending_fanouts()
            .unwrap()
            .records
            .remove(0);
        self.bob.profile.finish_fanout(&record).unwrap();
        assert_eq!(self.record_of_alice(), None);
    }

    /// Alice writes again, and Bob reads it.
    async fn another_message(&mut self) -> Run {
        let blob = self
            .alice
            .first_message_to(&mut self.bob, b"hello again")
            .await;
        self.node.put(BlobSource::IntroQueue, blob);
        self.poll(|| {}).await
    }

    /// Bob's mailbox gets its next version, and the node takes it.
    fn rotate_the_mailbox_of_bob(&self) {
        let profile = &self.bob.profile;
        let network = SdkNetworkId::from_proto(public());
        let mailbox = profile.load(&network).unwrap().unwrap();
        profile.rotate(&mailbox, &TestClock).unwrap();
        crate::profile::test_mailboxes::register_at_the_test_node(profile, &public());
    }
}

#[tokio::test]
async fn a_flood_of_intro_messages_arms_one_device_once_per_version() {
    let mut scene = Scene::refusing().await;
    let armed = Some(nobody_told(&scene.alice.id()));

    let first = scene.poll(|| {}).await;

    assert_eq!(first.intros, 1, "the answer was tried");
    assert_eq!(scene.record_of_alice(), armed);
    scene.alice_is_told();
    for _ in 0..5 {
        let run = scene.another_message().await;
        assert!(run.token_asked > 0, "the message was read");
        assert_eq!(run.intros, 1, "no further answer");
        assert_eq!(scene.record_of_alice(), None, "told once is enough");
    }

    scene.rotate_the_mailbox_of_bob();
    let run = scene.another_message().await;

    assert_eq!(run.intros, 2, "a new version is a new answer");
    assert_eq!(scene.record_of_alice(), armed);
}

#[tokio::test]
async fn an_answer_that_a_node_stored_arms_nothing() {
    let mut scene = Scene::new().await;

    let run = scene.poll(|| {}).await;

    assert_eq!(run.intros, 1);
    assert_eq!(scene.record_of_alice(), None);
}

#[tokio::test]
async fn an_answer_that_no_session_can_seal_arms_the_device() {
    let mut scene = Scene::new().await;
    let (alice, handle) = (scene.alice.remote(), scene.bob.other_handle());

    let run = scene
        .poll(move || assert!(delete_session_row(&handle, &alice), "the row was there"))
        .await;

    assert_eq!((run.intros, run.bundles_fetched), (0, 0));
    let armed = Some(nobody_told(&scene.alice.id()));
    assert_eq!(scene.record_of_alice(), armed);
}

/// Marked changed and never verified: the answer is tried, the device is not written down and the
/// turn is not spent, so its next message arms it once the mark is gone.
#[tokio::test]
async fn a_device_that_was_not_written_down_is_armed_by_its_next_message() {
    let mut scene = Scene::refusing().await;
    let account = scene.alice.id();
    let other = scene.bob.other_handle();
    let key = crate::test_support::seed::pq_key_of(mothers::provisioning_c());

    let first = scene
        .poll(move || other.set_trust_state_for_tests(&account, false, Some(&key), None))
        .await;

    assert_eq!(first.intros, 1);
    assert_eq!(scene.record_of_alice(), None);
    let profile = &scene.bob.profile;
    profile.set_trust_state_for_tests(&account, true, None, None);

    let second = scene.another_message().await;

    assert_eq!(second.intros, 2);
    assert_eq!(scene.record_of_alice(), Some(nobody_told(&account)));
}

#[tokio::test]
async fn a_device_of_the_contact_revoked_meanwhile_arms_nothing() {
    let mut scene = Scene::refusing().await;
    let other = scene.bob.other_handle();
    let (id, doc) = (scene.alice.id(), scene.alice.identity_doc.clone());
    let revoking = revoking_list(&scene.alice);

    let run = scene
        .poll(move || {
            other.accept_contact_crypto(&id, &doc, &revoking).unwrap();
        })
        .await;

    assert_eq!((run.token_asked, run.intros), (1, 0));
    assert_eq!(scene.record_of_alice(), None);
}

#[tokio::test]
async fn an_own_device_that_was_removed_meanwhile_arms_nothing() {
    let mut scene = Scene::refusing().await;
    let other = scene.bob.other_handle();
    let (id, seed) = (scene.bob.id(), scene.bob.seed.clone());
    let removing = removing_list(&scene.bob);

    let run = scene
        .poll(move || {
            let account = other.account(&seed).unwrap();
            other
                .observe_received_own_list(&id, account.keys().unwrap(), &removing)
                .unwrap();
        })
        .await;

    assert_eq!((run.token_asked, run.intros), (1, 0));
    assert_eq!(scene.record_of_alice(), None);
}
