// SPDX-License-Identifier: AGPL-3.0-only
//! The check of room for a publication at the recovery site of the bundle step
//! (`publication.rs`, `ToPublish::fresh`): a batch that would take the held one-time
//! prekeys over the cap is refused with the cap error, before any id is drawn
//! and before anything is kept or sent, and that error comes before the one
//! that says a set is already held (`Profile::check_room_for_publication`).
//! A real profile with real keys; only the transport is a double.

use pigeon_core::account::Account;
use pigeon_crypto::{identity_records::AccountKeys, prekeys::MAX_HELD_ONE_TIME_PREKEYS};
use pigeon_proto::directory::DirectoryResponse;
use pigeon_store::error::{PrekeyError, StoreError};

use super::TestClock;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{Profile, own_observation::tests::Scene, pending_publication::PublicationState},
    recovery::{
        RecoveryError,
        publication::{KeysRequest, ToPublish, publish_device_keys},
    },
    scripted::ScriptedNode,
};

const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/a-scripted-node";
/// The size of the first batch: the held set every test starts from.
const FIRST_BATCH: usize = 2;

fn request<'a>(account: &'a Account, keys: &'a AccountKeys) -> KeysRequest<'a> {
    KeysRequest {
        account,
        keys,
        node_address: ADDRESS,
        clock: &TestClock,
    }
}

/// A profile that already published a batch of [`FIRST_BATCH`] keys, and what
/// a refused second publication must leave as it is.
struct Published {
    scene: Scene,
    account: Account,
    keys: AccountKeys,
}

impl Published {
    async fn new() -> Self {
        let scene = Scene::new();
        let account = scene.profile.stored_account().unwrap();
        let keys = scene.keys();
        let mut node = DirectoryClient::new(ScriptedNode::answering(vec![
            DirectoryResponse::PublishBundle { version: 1 },
            DirectoryResponse::PublishPrekeys {
                stored: u32::try_from(FIRST_BATCH).unwrap(),
                rejected: 0,
            },
        ]));
        publish_device_keys(
            &mut node,
            &scene.profile,
            ToPublish::fresh(&scene.profile, FIRST_BATCH).unwrap(),
            &request(&account, &keys),
        )
        .await
        .unwrap();
        assert_eq!(held_ids(&scene.profile).len(), FIRST_BATCH);
        Self {
            scene,
            account,
            keys,
        }
    }

    /// A second publication of `one_time_prekeys` keys over a node that
    /// answers nothing, and the number of requests that reached it.
    async fn publish_again(
        &self,
        one_time_prekeys: usize,
    ) -> (Result<crate::identity::Published, RecoveryError>, usize) {
        let mut node = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
        let outcome = match ToPublish::fresh(&self.scene.profile, one_time_prekeys) {
            Ok(what) => {
                publish_device_keys(
                    &mut node,
                    &self.scene.profile,
                    what,
                    &request(&self.account, &self.keys),
                )
                .await
            }
            Err(refused) => Err(refused),
        };
        (outcome, node.into_node().requests.len())
    }
}

fn held_ids(profile: &Profile) -> Vec<u32> {
    let mut held = profile.held_one_time_prekey_ids().unwrap();
    held.sort_unstable();
    held
}

/// Killer: a refusal that names "already held" for a batch that is also over
/// the cap would hide the cap, and a check that ran after the signing would
/// burn ids and keep a record for a batch that can never be sent.
#[tokio::test]
async fn a_batch_over_the_held_cap_is_refused_with_the_cap_error_before_anything_is_kept() {
    let published = Published::new().await;
    let held_before = held_ids(&published.scene.profile);
    let used_before = published.scene.profile.used_prekey_ids().unwrap().len();

    let (outcome, requests) = published
        .publish_again(MAX_HELD_ONE_TIME_PREKEYS - FIRST_BATCH + 1)
        .await;

    assert!(
        matches!(
            outcome,
            Err(RecoveryError::Sdk(SdkError::Store(StoreError::Prekey(
                PrekeyError::HeldPrekeysOverCap
            ))))
        ),
        "the cap error, not `PrivatePrekeysAlreadyHeld`"
    );
    assert_eq!(requests, 0, "nothing was sent");
    assert_eq!(held_ids(&published.scene.profile), held_before);
    assert_eq!(
        published.scene.profile.used_prekey_ids().unwrap().len(),
        used_before,
        "no id was drawn"
    );
    assert!(matches!(
        published.scene.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
}

/// The positive twin: the same publication one key smaller fits under the cap
/// and is refused for the other reason, the set it would be a second one of.
#[tokio::test]
async fn a_batch_that_fits_under_the_cap_is_refused_as_a_second_set() {
    let published = Published::new().await;

    let (outcome, requests) = published
        .publish_again(MAX_HELD_ONE_TIME_PREKEYS - FIRST_BATCH)
        .await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Sdk(SdkError::Store(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        ))))
    ));
    assert_eq!(requests, 0, "nothing was sent");
}
