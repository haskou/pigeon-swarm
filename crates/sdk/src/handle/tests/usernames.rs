// SPDX-License-Identifier: AGPL-3.0-only
//! The username commands of the handle on a real device (a profile on a `SQLCipher` file, real
//! accounts, every record really signed and verified) and the directory node of `names_node.rs`,
//! which keeps what it is sent. The rules themselves are checked on the library
//! (`profile/username/tests`, `messenger/contact_add/tests.rs`); here the tests prove the way
//! through the queue: what a command returns, the typed refusals, that no key or account byte
//! comes back in an error, and that a refusal before the node costs no dial.

use pigeon_core::handle_publication::{
    HandleStep, IndexKeys, PublicationRefusal, PublicationState, sign_step,
};
use pigeon_crypto::{
    account::AccountId as CryptoAccountId,
    handle::{
        index_key::{HandleIndexKey, HandleSuffix, IndexKind},
        name::{HandleName, HandleNameError},
    },
};
use pigeon_proto::{
    directory::{HandleIndexKind, HandlePublishOutcome, RecordKind},
    handle_entry::HandleKind,
};

use super::{
    fixture::{network, roles, within},
    link_scene::{Device, LinkScene},
    net::Script,
};
use crate::{
    error::SdkError,
    handle::{HandleError, UsernameStatus},
    identifiers::AccountId,
    profile::username::{
        AccountHandle, HandleLookup, KeyOutcome, LookedUp, UsernameError, UsernameOutcome,
    },
    test_profile_net::Peer,
};

const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};

/// A scene whose handle reaches the username node.
async fn scene() -> LinkScene {
    let scene = LinkScene::ready().await;
    scene.script.serve_names();
    scene
}

fn own_id(scene: &LinkScene) -> CryptoAccountId {
    scene.existing.account.account_id().unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn name(text: &str) -> HandleName {
    HandleName::from_canonical(text.as_bytes()).unwrap()
}

fn keys_of(text: &str, account: &CryptoAccountId) -> ([u8; 32], [u8; 32]) {
    (
        *HandleIndexKey::full_handle(&name(text), &HandleSuffix::of(account)).as_bytes(),
        *HandleIndexKey::name(&name(text)).as_bytes(),
    )
}

/// The entry of `peer` under `text`, as another device published it, held by the node under both
/// keys.
fn plant_entry(script: &Script, peer: &Peer, text: &str) {
    let step = HandleStep {
        kind: HandleKind::Entry,
        name: name(text),
        keys: BOTH,
    };
    let record = sign_step(
        &peer.account,
        &step,
        network(b"public").as_proto(),
        1,
        now(),
    )
    .unwrap();
    let (full, by_name) = keys_of(text, &peer.account_id());
    script
        .names
        .plant(HandleIndexKind::FullHandle, full, record.clone());
    script.names.plant(HandleIndexKind::Name, by_name, record);
}

fn bob() -> Peer {
    Peer::new(pigeon_crypto::mothers::provisioning_b())
}

async fn publish(
    scene: &LinkScene,
    typed: &str,
    state: PublicationState,
) -> Result<UsernameOutcome, HandleError> {
    within(
        scene
            .handle
            .publish_username(&network(b"public"), &roles(), typed, state),
    )
    .await
}

async fn find(scene: &LinkScene, typed: &str, account: &CryptoAccountId) -> HandleLookup {
    within(scene.handle.find_username(
        &network(b"public"),
        &roles(),
        typed,
        HandleSuffix::of(account),
    ))
    .await
    .unwrap()
}

fn kind_of(results: &[KeyOutcome]) -> Vec<IndexKind> {
    results.iter().map(|result| result.kind).collect()
}

#[tokio::test]
async fn a_published_username_is_held_by_the_node_and_found_by_handle_and_by_name() {
    Box::pin(within(async {
        let scene = scene().await;
        let own = own_id(&scene);

        let published = publish(&scene, "Alice", PublicationState::FindableByName)
            .await
            .unwrap();

        let UsernameOutcome::Published { results } = published else {
            panic!("nothing was signed: {published:?}");
        };
        assert_eq!(kind_of(&results), [IndexKind::FullHandle, IndexKind::Name]);
        assert!(results.iter().all(KeyOutcome::is_held));
        assert_eq!(scene.script.names.total(), 2, "one record under each key");
        let HandleLookup::Accounts(found) = find(&scene, "alice", &own).await else {
            panic!("the handle is held");
        };
        let [LookedUp::Found(entry)] = found.as_slice() else {
            panic!("one entry: {found:?}");
        };
        assert_eq!(
            (entry.account_id, entry.name.as_str(), entry.version),
            (*own.as_bytes(), "alice", 1)
        );
        let listed = within(
            scene
                .handle
                .search_usernames(&network(b"public"), &roles(), "ALICE"),
        )
        .await
        .unwrap();
        assert_eq!(listed, std::slice::from_ref(entry));
    }))
    .await;
}

#[tokio::test]
async fn a_name_that_breaks_a_rule_is_refused_at_the_call_with_no_dial() {
    Box::pin(within(async {
        let scene = scene().await;
        let own = own_id(&scene);
        let (public, roles, suffix) = (network(b"public"), roles(), HandleSuffix::of(&own));

        let published = scene
            .handle
            .publish_username(&public, &roles, "ab", PublicationState::FullHandleOnly)
            .await;
        let found = scene
            .handle
            .find_username(&public, &roles, "9lives", suffix)
            .await;
        let searched = scene
            .handle
            .search_usernames(&public, &roles, "no way")
            .await;

        assert!(
            matches!(
                published,
                Err(HandleError::UsernameName(HandleNameError::TooShort))
            ),
            "{published:?}"
        );
        assert!(matches!(
            found,
            Err(HandleError::UsernameName(
                HandleNameError::MustStartWithLetter
            ))
        ));
        assert!(matches!(
            searched,
            Err(HandleError::UsernameName(HandleNameError::InvalidCharacter))
        ));
        assert_eq!(Script::count(&scene.script.directory_connects), 0);
        let said = format!("{:?}", published.unwrap_err());
        assert!(
            !said.contains("ab"),
            "no part of the name in the error: {said}"
        );
    }))
    .await;
}

/// A refusal of a node comes back typed through the queue (the table of the six answers is
/// `profile/username/tests/outcomes.rs`), and the error carries neither the account nor the name
/// nor a key.
#[tokio::test]
async fn a_refusing_node_comes_back_typed_and_the_error_carries_no_key_or_account_bytes() {
    Box::pin(within(async {
        let scene = scene().await;
        let own = own_id(&scene);
        let secrets = [
            format!("{:?}", own.as_bytes()),
            own.as_bytes()
                .iter()
                .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}")),
            "alice".to_owned(),
        ];
        scene
            .script
            .names
            .answer_publishes(&[HandlePublishOutcome::KeyFull]);

        let published = publish(&scene, "alice", PublicationState::FullHandleOnly).await;

        let Err(error @ HandleError::Username(UsernameError::NodeRefused { .. })) = published
        else {
            panic!("{published:?}");
        };
        let HandleError::Username(UsernameError::NodeRefused { held, refused }) = &error else {
            unreachable!("matched above");
        };
        assert_eq!(*held, IndexKeys::NONE);
        assert_eq!(
            *refused,
            [KeyOutcome {
                kind: IndexKind::FullHandle,
                outcome: HandlePublishOutcome::KeyFull
            }]
        );
        for said in [error.to_string(), format!("{error:?}")] {
            for secret in &secrets {
                assert!(!said.to_lowercase().contains(secret.as_str()), "{said}");
            }
        }
        assert_eq!(scene.script.names.total(), 0, "no refused record is held");
    }))
    .await;
}

#[tokio::test]
async fn a_withdrawn_handle_is_found_as_withdrawn_and_an_unknown_one_as_not_found() {
    Box::pin(within(async {
        let scene = scene().await;
        let own = own_id(&scene);
        publish(&scene, "alice", PublicationState::FullHandleOnly)
            .await
            .unwrap();
        publish(&scene, "alice", PublicationState::NotPublished)
            .await
            .unwrap();

        let withdrawn = find(&scene, "alice", &own).await;
        let nobody = find(&scene, "nobody", &own).await;

        let HandleLookup::Accounts(found) = withdrawn else {
            panic!("the key still names the account");
        };
        assert!(matches!(found.as_slice(), [LookedUp::Withdrawn(entry)] if entry.version == 2));
        assert_eq!(nobody, HandleLookup::NotFound);
        let listed = within(
            scene
                .handle
                .search_usernames(&network(b"public"), &roles(), "nobody"),
        )
        .await
        .unwrap();
        assert!(listed.is_empty(), "an empty list is a normal result");
    }))
    .await;
}

#[tokio::test]
async fn a_removed_device_publishes_nothing_and_dials_no_node() {
    Box::pin(within(async {
        let scene = LinkScene::of(Device::Removed, std::time::Duration::ZERO).await;
        scene.script.serve_names();

        let published = publish(&scene, "alice", PublicationState::FindableByName).await;

        assert!(
            matches!(published, Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))),
            "{published:?}"
        );
        assert_eq!(Script::count(&scene.script.directory_connects), 0);
    }))
    .await;
}

/// The entry of Bob found by his handle, and the records the node serves for his account.
async fn found_bob(scene: &LinkScene, serving: &Peer) -> AccountHandle {
    let bob = bob();
    plant_entry(&scene.script, &bob, "bobby");
    let served = serving.served(1);
    let account = *bob.account_id().as_bytes();
    scene
        .script
        .names
        .serve(account, RecordKind::IdentityDoc, served.identity_doc);
    scene
        .script
        .names
        .serve(account, RecordKind::DeviceList, served.device_list);
    let HandleLookup::Accounts(found) = find(scene, "bobby", &bob.account_id()).await else {
        panic!("the entry of Bob is held");
    };
    let [LookedUp::Found(entry)] = found.as_slice() else {
        panic!("one entry: {found:?}");
    };
    entry.clone()
}

#[tokio::test]
async fn a_found_entry_becomes_a_contact_with_the_safety_number_of_its_account() {
    Box::pin(within(async {
        let scene = scene().await;
        let bob = bob();
        let entry = found_bob(&scene, &bob).await;

        let added = within(scene.handle.add_contact_from_entry(&entry, &roles()))
            .await
            .unwrap();

        let id = AccountId::from_crypto(bob.account_id());
        assert_eq!(added.account_id(), id);
        let number = within(scene.handle.contact_safety_number(&id))
            .await
            .unwrap();
        assert_eq!(number.digits(), added.safety_number().digits());
        assert!(
            !within(scene.handle.contact_trust(&id))
                .await
                .unwrap()
                .verified(),
            "a new contact is unverified"
        );
    }))
    .await;
}

async fn status(scene: &LinkScene) -> Option<UsernameStatus> {
    within(scene.handle.username_status(&network(b"public")))
        .await
        .unwrap()
}

#[tokio::test]
async fn the_status_reads_the_store_and_asks_no_node() {
    Box::pin(within(async {
        let scene = scene().await;
        assert_eq!(status(&scene).await, None, "nothing published yet");

        publish(&scene, "alice", PublicationState::FullHandleOnly)
            .await
            .unwrap();
        let held = status(&scene).await.unwrap();

        assert_eq!(held.name.as_str(), "alice");
        assert_eq!(held.state, PublicationState::FullHandleOnly);
        assert!(!held.send_pending);
        let at = held.rename_available_at.unwrap();
        assert!(
            at > now() && at <= now() + 24 * 60 * 60,
            "a rename is allowed 24 hours after the entry"
        );
        publish(&scene, "alice", PublicationState::FindableByName)
            .await
            .unwrap();
        assert_eq!(
            status(&scene).await.unwrap().state,
            PublicationState::FindableByName
        );
        assert_eq!(
            status(&scene).await.unwrap().rename_available_at,
            Some(at),
            "a state change is no rename and keeps the time of the name"
        );
        let requests = scene.script.names.requests();
        status(&scene).await;
        assert_eq!(scene.script.names.requests(), requests);
    }))
    .await;
}

#[tokio::test]
async fn a_dial_that_fails_signs_nothing_and_leaves_no_status() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        scene.script.refuse_directory();

        let published = publish(&scene, "alice", PublicationState::FullHandleOnly).await;

        // The dial itself fails, before the library signs anything.
        assert!(
            matches!(
                published,
                Err(HandleError::Sdk(SdkError::Transport(
                    crate::error::TransportError::TimedOut
                )))
            ),
            "{published:?}"
        );
        assert_eq!(status(&scene).await, None);
    }))
    .await;
}

#[tokio::test]
async fn a_withdrawal_takes_the_name_back_and_one_of_nothing_sends_nothing() {
    Box::pin(within(async {
        let scene = scene().await;
        let own = own_id(&scene);
        let (public, roles) = (network(b"public"), roles());

        let nothing = within(scene.handle.withdraw_username(&public, &roles))
            .await
            .unwrap();
        assert_eq!(nothing, UsernameOutcome::Unchanged);
        assert_eq!(Script::count(&scene.script.directory_connects), 0);

        publish(&scene, "alice", PublicationState::FindableByName)
            .await
            .unwrap();
        let withdrawn = within(scene.handle.withdraw_username(&public, &roles))
            .await
            .unwrap();

        let UsernameOutcome::Published { results } = withdrawn else {
            panic!("a withdrawal was sent: {withdrawn:?}");
        };
        assert_eq!(kind_of(&results), [IndexKind::FullHandle, IndexKind::Name]);
        let held = status(&scene).await.unwrap();
        assert_eq!(
            (held.name.as_str(), held.state),
            ("alice", PublicationState::NotPublished)
        );
        let HandleLookup::Accounts(found) = find(&scene, "alice", &own).await else {
            panic!("the key still names the account");
        };
        assert!(matches!(found.as_slice(), [LookedUp::Withdrawn(_)]));
        let again = within(scene.handle.withdraw_username(&public, &roles))
            .await
            .unwrap();
        assert_eq!(
            again,
            UsernameOutcome::Unchanged,
            "nothing left to withdraw"
        );
    }))
    .await;
}

#[tokio::test]
async fn a_rename_needs_a_published_name_and_a_valid_one_and_is_limited_to_one_a_day() {
    Box::pin(within(async {
        let scene = scene().await;
        let (public, roles) = (network(b"public"), roles());

        let none = within(scene.handle.rename_username(&public, &roles, "bobby")).await;
        let invalid = within(scene.handle.rename_username(&public, &roles, "x")).await;

        assert!(matches!(none, Err(HandleError::NoUsername)), "{none:?}");
        assert!(matches!(
            invalid,
            Err(HandleError::UsernameName(HandleNameError::TooShort))
        ));
        assert_eq!(Script::count(&scene.script.directory_connects), 0);

        publish(&scene, "alice", PublicationState::FindableByName)
            .await
            .unwrap();
        let same = within(scene.handle.rename_username(&public, &roles, "Alice")).await;
        let soon = within(scene.handle.rename_username(&public, &roles, "bobby")).await;

        assert!(matches!(same, Ok(UsernameOutcome::Unchanged)), "{same:?}");
        assert!(
            matches!(
                soon,
                Err(HandleError::Username(UsernameError::Refused(
                    PublicationRefusal::RenameTooSoon { .. }
                )))
            ),
            "{soon:?}"
        );
    }))
    .await;
}

#[tokio::test]
async fn a_rename_of_a_withdrawn_name_is_refused_for_want_of_a_published_name() {
    Box::pin(within(async {
        let scene = scene().await;
        let (public, roles) = (network(b"public"), roles());
        publish(&scene, "alice", PublicationState::FullHandleOnly)
            .await
            .unwrap();
        publish(&scene, "alice", PublicationState::NotPublished)
            .await
            .unwrap();
        let sent = scene.script.names.requests();

        let renamed = within(scene.handle.rename_username(&public, &roles, "bobby")).await;

        assert!(
            matches!(renamed, Err(HandleError::NoUsername)),
            "{renamed:?}"
        );
        assert_eq!(scene.script.names.requests(), sent, "nothing was sent");
    }))
    .await;
}
