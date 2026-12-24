// SPDX-License-Identifier: AGPL-3.0-only
//! The username commands of the handle on a real device (a profile on a `SQLCipher` file, real
//! accounts, every record really signed and verified) and the directory node of `names_node.rs`,
//! which keeps what it is sent. The rules themselves are checked on the library
//! (`profile/username/tests`, `messenger/contact_add/tests.rs`); here the tests prove the way
//! through the queue: what a command returns, the typed refusals, that no key or account byte
//! comes back in an error, and that a refusal before the node costs no dial.

use std::sync::Arc;

use pigeon_core::full_handle::FullHandle;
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
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::{
    directory::{HandleIndexKind, HandlePublishOutcome, RecordKind},
    handle_entry::HandleKind,
};

use super::{
    fixture::{
        Home, PASSWORD, network, no_deletions, no_unsent, roles, runtime, start, start_with, within,
    },
    link_scene::{Device, LinkScene},
    net::{Net, Script},
};
use crate::{
    Messenger, Profile,
    closing::Closing,
    error::SdkError,
    handle::{
        Handle, HandleError, HandleLimits, UsernameStatus, interrupts::Interrupts,
        lifecycle::lifecycle, session::Session, shared::SharedConnector,
    },
    identifiers::AccountId,
    new_device_draft::ProfileEnvironment,
    profile::{
        test_mailboxes::damage_the_stored_seed,
        username::{
            AccountHandle, HandleLookup, KeyOutcome, LookedUp, UsernameConfig, UsernameError,
            UsernameOutcome,
        },
    },
    test_profile_net::Peer,
};

const DAY: u64 = 24 * 60 * 60;
const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};

/// A scene whose handle reaches the username node.
pub(super) async fn scene() -> LinkScene {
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
    let records = sign_step(
        &peer.account,
        &step,
        network(b"public").as_proto(),
        1,
        now(),
    )
    .unwrap();
    let (full, by_name) = keys_of(text, &peer.account_id());
    let keys = [
        (HandleIndexKind::FullHandle, full),
        (HandleIndexKind::Name, by_name),
    ];
    for ((index, key), record) in keys.into_iter().zip(records) {
        script.names.plant(index, key, record);
    }
}

pub(super) fn bob() -> Peer {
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
/// `profile/username/tests/outcomes.rs`). The error carries no key and no account, and its
/// `Display` and `Debug` texts show no username; the program reads the username from the field.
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
        let HandleError::Username(UsernameError::NodeRefused { held, refused, .. }) = &error else {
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
pub(super) async fn found_bob(scene: &LinkScene, serving: &Peer) -> AccountHandle {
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
        let renewal = held.renewal_due_at.unwrap();
        assert!(
            renewal > now() + 59 * DAY && renewal <= now() + 60 * DAY,
            "a renewal is due 60 days after the entry"
        );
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

/// The status gives the full username of the account while the name is published, and none once
/// it is withdrawn (the case table is in the tests of `UsernameStatus`).
#[tokio::test]
async fn the_status_gives_the_full_username_of_the_account_while_the_name_is_published() {
    Box::pin(within(async {
        let scene = scene().await;
        let suffix = HandleSuffix::of(&own_id(&scene));
        publish(&scene, "alice", PublicationState::FullHandleOnly)
            .await
            .unwrap();

        let held = status(&scene).await.unwrap();

        let full = held
            .full_username
            .expect("a published name finds the account");
        let typed = FullHandle::parse(&full.to_string()).unwrap();
        assert_eq!(typed.name().as_str(), "alice");
        assert_eq!(
            typed.suffix(),
            &suffix,
            "the text reads back to the own suffix"
        );

        publish(&scene, "alice", PublicationState::NotPublished)
            .await
            .unwrap();
        let withdrawn = status(&scene).await.unwrap();

        assert_eq!(withdrawn.name.as_str(), "alice");
        assert_eq!(
            withdrawn.full_username, None,
            "a withdrawn name finds nobody"
        );
    }))
    .await;
}

/// A status read opens no seed: with the sealed seed of the profile damaged after the messenger
/// opened it, the read still gives the name and the full username of the own account. The control
/// is that the profile cannot open the seed any more.
#[tokio::test]
async fn the_status_is_read_when_the_sealed_seed_does_not_open() {
    Box::pin(within(async {
        let (home, script) = (Home::new(), Script::new());
        script.serve_names();
        let handle = start(&home, &script).await;
        handle
            .publish_username(
                &network(b"public"),
                &roles(),
                "alice",
                PublicationState::FullHandleOnly,
            )
            .await
            .unwrap();
        handle.close().await.unwrap();
        let profile = home.reopened().await;
        let connector = SharedConnector::new(Net(Arc::clone(&script)), Closing::never());
        let messenger = Messenger::new(connector.clone(), &profile, Arc::new(SystemClock)).unwrap();
        let (_shared, shutdown, _end) = lifecycle();
        let session = Session::new(
            &messenger,
            &profile,
            connector,
            Interrupts::new(shutdown, no_deletions(&profile), no_unsent(&profile)),
            UsernameConfig::standard().unwrap(),
        );

        damage_the_stored_seed(&profile);
        let status = session
            .read_username_status(&network(b"public"))
            .unwrap()
            .expect("a name is published");

        assert!(
            profile.device_account().is_err(),
            "control: the seed does not open"
        );
        assert_eq!(status.name.as_str(), "alice");
        let full = status.full_username.expect("a published name is findable");
        assert_eq!(full.suffix(), &HandleSuffix::of(profile.account_id()));
    }))
    .await;
}

/// The username configuration that the limits of a handle carry is the one its commands run with:
/// a list of reserved names of the client refuses its own name, and a handle with the standard
/// configuration publishes that name.
#[tokio::test]
async fn the_username_configuration_of_the_limits_is_the_one_the_commands_run_with() {
    Box::pin(within(async {
        let (home, script) = (Home::new(), Script::new());
        script.serve_names();
        let limits =
            HandleLimits::default().with_usernames(UsernameConfig::new(["bobby"], 600).unwrap());
        let reserving = start_with(limits, &home, &script).await;

        let refused = reserving
            .publish_username(
                &network(b"public"),
                &roles(),
                "bobby",
                PublicationState::FullHandleOnly,
            )
            .await;
        let allowed = reserving
            .publish_username(
                &network(b"public"),
                &roles(),
                "pigeon",
                PublicationState::FullHandleOnly,
            )
            .await;

        assert!(
            matches!(
                refused,
                Err(HandleError::Username(UsernameError::Refused(
                    PublicationRefusal::ReservedName
                )))
            ),
            "{refused:?}"
        );
        assert!(
            matches!(allowed, Ok(UsernameOutcome::Published { .. })),
            "the standard reserved list does not apply: {allowed:?}"
        );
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

/// The keys may still be held, but the person wants no name published, so there is no choice that a
/// rename could keep.
#[tokio::test]
async fn a_rename_of_a_name_being_withdrawn_is_refused_for_want_of_a_published_name() {
    Box::pin(within(async {
        let scene = scene().await;
        let (public, roles) = (network(b"public"), roles());
        publish(&scene, "alice", PublicationState::FindableByName)
            .await
            .unwrap();
        scene.script.refuse_directory();
        let lost = within(scene.handle.withdraw_username(&public, &roles)).await;
        assert!(lost.is_err(), "{lost:?}");
        scene.script.serve_names();
        let sent = scene.script.names.requests();

        let renamed = within(scene.handle.rename_username(&public, &roles, "bobby")).await;

        assert!(
            matches!(renamed, Err(HandleError::NoUsername)),
            "{renamed:?}"
        );
        assert_eq!(scene.script.names.requests(), sent, "nothing was sent");
        assert!(status(&scene).await.unwrap().send_pending);
    }))
    .await;
}

/// The person takes the name back while the node cannot be reached: the withdrawal is signed and
/// kept before the dial, so the next daily call sends it and no entry.
#[tokio::test]
async fn a_withdrawal_whose_dial_fails_is_kept_and_the_next_renewal_sends_it() {
    Box::pin(within(async {
        let scene = scene().await;
        let own = own_id(&scene);
        let (public, roles) = (network(b"public"), roles());
        publish(&scene, "alice", PublicationState::FindableByName)
            .await
            .unwrap();
        scene.script.refuse_directory();

        let withdrawn = within(scene.handle.withdraw_username(&public, &roles)).await;

        assert!(
            matches!(withdrawn, Err(HandleError::Sdk(SdkError::Transport(_)))),
            "{withdrawn:?}"
        );
        let waiting = status(&scene).await.unwrap();
        assert_eq!(waiting.state, PublicationState::FindableByName);
        assert!(waiting.send_pending, "the withdrawal is kept");
        assert_eq!(waiting.renewal_due_at, None);

        scene.script.serve_names();
        let sent = within(scene.handle.renew_username_if_due(&public, &roles))
            .await
            .unwrap();

        let UsernameOutcome::Published { results } = sent else {
            panic!("the kept withdrawal was not sent: {sent:?}");
        };
        assert_eq!(kind_of(&results), [IndexKind::FullHandle, IndexKind::Name]);
        assert_eq!(
            status(&scene).await.unwrap().state,
            PublicationState::NotPublished
        );
        let HandleLookup::Accounts(found) = find(&scene, "alice", &own).await else {
            panic!("the key still names the account");
        };
        assert!(matches!(found.as_slice(), [LookedUp::Withdrawn(_)]));
    }))
    .await;
}

/// A handle over `home` whose profile reads `clock` as the wall clock, so a test moves the days.
async fn start_on(clock: &ManualClock, home: &Home, script: &Arc<Script>) -> Handle {
    let (path, wall_clock) = (home.path(), clock.wall_clock());
    Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Arc::clone(script)),
        move || {
            Profile::open_or_create_in(
                &path,
                PASSWORD,
                pigeon_crypto::mothers::provisioning_a(),
                &ProfileEnvironment::for_open().with_wall_clock(wall_clock),
            )
        },
    )
    .await
    .unwrap()
}

async fn renew(handle: &Handle) -> Result<UsernameOutcome, HandleError> {
    within(handle.renew_username_if_due(&network(b"public"), &roles())).await
}

#[tokio::test]
async fn a_username_is_renewed_at_60_days_and_not_before_and_the_status_says_when() {
    Box::pin(within(async {
        let (home, script) = (Home::new(), Script::new());
        script.serve_names();
        let started = now();
        let clock = ManualClock::at_unix_secs(started);
        let handle = start_on(&clock, &home, &script).await;
        let (public, roles) = (network(b"public"), roles());
        assert_eq!(
            renew(&handle).await.unwrap(),
            UsernameOutcome::Unchanged,
            "no name yet"
        );
        assert_eq!(Script::count(&script.directory_connects), 0);
        within(handle.publish_username(&public, &roles, "alice", PublicationState::FindableByName))
            .await
            .unwrap();
        let dialled = Script::count(&script.directory_connects);
        let shown = within(handle.username_status(&public))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shown.renewal_due_at, Some(started + 60 * DAY));

        clock.advance(std::time::Duration::from_secs(60 * DAY - 1));
        assert_eq!(renew(&handle).await.unwrap(), UsernameOutcome::Unchanged);
        assert_eq!(
            Script::count(&script.directory_connects),
            dialled,
            "not due: no dial"
        );
        assert_eq!(script.names.total(), 2);

        clock.advance(std::time::Duration::from_secs(1));
        let renewed = renew(&handle).await.unwrap();

        let UsernameOutcome::Published { results } = renewed else {
            panic!("a renewal was sent: {renewed:?}");
        };
        assert_eq!(kind_of(&results), [IndexKind::FullHandle, IndexKind::Name]);
        assert_eq!(script.names.total(), 4);
        let shown = within(handle.username_status(&public))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shown.renewal_due_at, Some(started + 120 * DAY));
    }))
    .await;
}

#[tokio::test]
async fn a_removed_device_renews_nothing_and_dials_no_node() {
    Box::pin(within(async {
        let scene = LinkScene::of(Device::Removed, std::time::Duration::ZERO).await;
        scene.script.serve_names();

        let renewed = within(
            scene
                .handle
                .renew_username_if_due(&network(b"public"), &roles()),
        )
        .await;

        assert!(
            matches!(renewed, Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))),
            "{renewed:?}"
        );
        assert_eq!(Script::count(&scene.script.directory_connects), 0);
    }))
    .await;
}

/// The answer of a node to a command that the removal stopped is unknown, so the store alone would
/// say less than the truth.
#[tokio::test]
async fn the_status_of_a_username_on_a_removed_device_says_that_it_was_removed() {
    Box::pin(within(async {
        let scene = LinkScene::of(Device::Removed, std::time::Duration::ZERO).await;

        let status = within(scene.handle.username_status(&network(b"public"))).await;

        assert!(
            matches!(status, Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))),
            "{status:?}"
        );
        assert_eq!(Script::count(&scene.script.directory_connects), 0);
    }))
    .await;
}
