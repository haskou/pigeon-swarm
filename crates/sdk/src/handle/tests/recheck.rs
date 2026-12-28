// SPDX-License-Identifier: AGPL-3.0-only
//! The re-check of the own device list beside the commands (ADR 0027 open point O1; ADR 0028
//! section 2.9, "Re-check beside every command"): a long read never starves it, and a device it
//! finds removed is refused by the operations of the handle exactly as the messenger refuses it.
//!
//! The owner thread runs on a paused tokio clock, so the ticks of the re-check come as soon as the
//! thread is idle, and the profile's monotonic clock is a manual one that the test moves.

use std::{path::PathBuf, pin::pin, sync::Arc, time::Duration};

use pigeon_core::{
    account::Account,
    outbox::{
        MessageId as CoreMessageId,
        state::{DeliveryState as CoreState, Trigger},
    },
    registration::network_ids,
};
use pigeon_crypto::{
    account::AccountId, clock::Timer as _, device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_list::RemoteDevice, mothers, registration_id::RegistrationId,
};
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::ManualMonotonicClock,
    timer::TokioTimer,
};

use super::{
    fixture::{card_of, network, roles, runtime, until, within},
    net::{Net, Script},
};
use crate::{
    ContactCard, DeliveryState, DroppedReason, NetworkId, Profile, ProfileError, RecheckSettings,
    error::SdkError,
    handle::{Handle, HandleError, HandleLimits, OutgoingText, ReceiverId},
    messenger::{MessageId, Messenger},
    new_device_draft::ProfileEnvironment,
    own_recheck::NetworkNodes,
    profile::{
        CopyRoute, Keep, QueueCopy, Recipients,
        own_observation::tests::{NOW_SECONDS, Scene, device, new_key},
    },
    test_profile_net::ADDRESS_TWO,
    test_support::{seed, signing},
};

/// The password of the profile of `Scene`: the open below fails loudly if it ever changes.
pub(super) const SCENE_PASSWORD: &[u8] = b"own observation test password";

/// The longest interval of the re-check (ADR 0027 O1: 45 minutes) and one minute more.
pub(super) const PAST_EVERY_INTERVAL: Duration = Duration::from_mins(46);

/// A profile on disk with its first records, and the list that its directory serves to the
/// re-check: the list of `removal` revokes its own key.
pub(super) struct Removal {
    _directory: tempfile::TempDir,
    pub(super) path: PathBuf,
    list: Vec<u8>,
    account: AccountId,
}

pub(super) fn removal() -> Removal {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    let list = scene.list(2, &devices);
    Removal::serving(scene, list)
}

impl Removal {
    /// Has the directory of `script` serve the list that removes this device.
    pub(super) fn serve_on(&self, script: &Script) {
        script.serve_list(self.list.clone());
    }

    /// The removing list reaches the profile through another handle of its file, as when another
    /// receiver or the re-check learned it, while the owner thread runs.
    pub(super) fn reaches_the_profile(&self) {
        let seed = mothers::provisioning_a();
        let environment = ProfileEnvironment::for_open();
        let profile = Profile::sharing_the_file(|| {
            Profile::open_or_create_in(&self.path, SCENE_PASSWORD, seed, &environment)
        })
        .unwrap();
        let account = profile.account(seed).unwrap();
        profile
            .observe_received_own_list(&self.account, account.keys().unwrap(), &self.list)
            .unwrap();
        assert!(profile.own_device_is_removed().unwrap());
    }

    /// The profile of `scene`, closed, with `list` as the list that its directory serves.
    pub(super) fn serving(scene: Scene, list: Vec<u8>) -> Self {
        let account = scene.account_id();
        let Scene {
            directory,
            path,
            profile,
            ..
        } = scene;
        drop(profile);
        Self {
            _directory: directory,
            path,
            list,
            account,
        }
    }

    /// The opener of the profile with `monotonic` as the clock the re-check is timed on.
    pub(super) fn opener(
        &self,
        monotonic: &ManualMonotonicClock,
    ) -> impl FnOnce() -> Result<Profile, ProfileError> + Send + 'static {
        let (path, monotonic) = (self.path.clone(), monotonic.clone());
        move || {
            let clock = ManualClock::at_unix_secs(NOW_SECONDS);
            let environment = ProfileEnvironment::for_open()
                .with_wall_clock(clock.wall_clock())
                .with_linking_clocks(Arc::new(SystemClock), Arc::new(monotonic));
            Profile::open_or_create_in(
                &path,
                SCENE_PASSWORD,
                pigeon_crypto::mothers::provisioning_a(),
                &environment,
            )
        }
    }

    /// A handle on a paused runtime with one receiver in `public` and the re-check started. Its
    /// first check failed, because no directory connection is served yet; from here on the
    /// directory serves the removing list.
    pub(super) async fn running(
        &self,
        script: &Arc<Script>,
        monotonic: &ManualMonotonicClock,
    ) -> (Handle, ReceiverId) {
        self.running_with(script, self.opener(monotonic)).await
    }

    /// As [`Removal::running`], with `open` as the opener of the profile.
    pub(super) async fn running_with(
        &self,
        script: &Arc<Script>,
        open: impl FnOnce() -> Result<Profile, ProfileError> + Send + 'static,
    ) -> (Handle, ReceiverId) {
        let mut paused = runtime();
        paused.start_paused(true);
        let handle = Handle::spawn_on(
            paused,
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(script)),
            open,
        )
        .await
        .unwrap();
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        handle
            .start_own_list_recheck(
                vec![NetworkNodes::new(public, vec![ADDRESS_TWO.to_owned()])],
                RecheckSettings::default(),
            )
            .await
            .unwrap();
        // The owner polls the re-check before it reads the next command: the check ran.
        handle.rotation_status().await.unwrap();
        self.serve_on(script);
        (handle, receiver)
    }

    pub(super) fn card(&self) -> ContactCard {
        card_of(&self.account)
    }
}

#[tokio::test]
async fn the_recheck_runs_beside_a_poll_that_waits_at_its_read() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, receiver) = removal.running(&script, &monotonic).await;
        let asked_before = Script::count(&script.directory_connects);
        script.hold_fetches();

        let mut poll = pin!(handle.poll(receiver));
        until(|| Script::count(&script.fetches) >= 1).await;
        // Due only now: a check before the read would learn the removal, and the poll would not
        // read at all.
        monotonic.advance(PAST_EVERY_INTERVAL);
        until(|| Script::count(&script.directory_connects) > asked_before).await;

        tokio::select! {
            biased;
            _ = &mut poll => panic!("the poll is still at its read"),
            () = std::future::ready(()) => {}
        }
        within(handle.close()).await.unwrap();
        assert!(matches!(poll.await, Err(HandleError::Closed)));
    })
    .await;
}

/// What `Messenger::send` returns on a device that was removed after its inbox opened, and that no
/// node was asked after it.
async fn the_messenger_refuses_a_removed_device() -> SdkError {
    let (scene, script) = (Scene::new(), Script::new());
    let messenger = Messenger::new(
        Net(Arc::clone(&script)),
        &scene.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let public: NetworkId = network(b"public");
    let mut inbox = messenger.publish_inbox(&public, &roles()).await.unwrap();
    scene.remove_this_device();
    let asked = connections(&script);
    let card = card_of(&scene.account_id());

    let refused = messenger
        .send(&mut inbox, &card, &public, b"hello")
        .await
        .unwrap_err();

    assert_eq!(connections(&script), asked, "the messenger asked no node");
    refused
}

pub(super) fn connections(script: &Script) -> [usize; 3] {
    [
        Script::count(&script.own_connects),
        Script::count(&script.outbound_connects),
        Script::count(&script.directory_connects),
    ]
}

#[tokio::test]
async fn a_send_on_a_device_the_recheck_removed_returns_the_error_of_the_messenger() {
    within(async {
        let direct = the_messenger_refuses_a_removed_device().await;
        assert_eq!(direct, SdkError::OwnDeviceRemoved);
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, receiver) = removal.running(&script, &monotonic).await;
        let (card, public) = (removal.card(), network(b"public"));
        let send = || {
            handle.send(
                receiver,
                &card,
                &public,
                OutgoingText::new(b"hello".to_vec()).unwrap(),
            )
        };
        assert!(
            !matches!(
                send().await,
                Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))
            ),
            "the device is not removed before the re-check ran"
        );
        monotonic.advance(PAST_EVERY_INTERVAL);

        let through_the_handle = within(async {
            loop {
                match send().await {
                    Err(HandleError::Sdk(SdkError::OwnDeviceRemoved)) => {
                        break SdkError::OwnDeviceRemoved;
                    }
                    Err(HandleError::Sdk(_)) => TokioTimer.sleep(Duration::from_millis(5)).await,
                    other => panic!(
                        "neither removed nor an error of the messenger: {:?}",
                        other.err()
                    ),
                }
            }
        })
        .await;

        assert_eq!(through_the_handle, direct);
        let asked = connections(&script);
        assert!(matches!(
            send().await,
            Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))
        ));
        assert_eq!(connections(&script), asked, "the refusal asked no node");
    })
    .await;
}

/// The shortest interval of the re-check is 15 minutes: a session that ends before it must not be a
/// session that asks no node.
#[tokio::test]
async fn a_profile_open_for_less_than_fifteen_minutes_learns_that_it_was_removed() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, receiver) = removal.running(&script, &monotonic).await;
        monotonic.advance(Duration::from_mins(14));
        // Many ticks of the idle paused clock of the owner thread.
        TokioTimer.sleep(Duration::from_millis(200)).await;

        let sent = handle
            .send(
                receiver,
                &removal.card(),
                &network(b"public"),
                OutgoingText::new(b"hello".to_vec()).unwrap(),
            )
            .await;

        assert!(
            matches!(sent, Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))),
            "{:?}",
            sent.err()
        );
    })
    .await;
}

#[tokio::test]
async fn the_recheck_starts_once_and_stops_when_asked() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, _receiver) = removal.running(&script, &monotonic).await;
        let networks = || {
            vec![NetworkNodes::new(
                network(b"public"),
                vec![ADDRESS_TWO.to_owned()],
            )]
        };

        let twice = handle
            .start_own_list_recheck(networks(), RecheckSettings::default())
            .await;
        assert!(matches!(twice, Err(HandleError::RecheckRunning)));

        handle.stop_own_list_recheck().await.unwrap();
        monotonic.advance(PAST_EVERY_INTERVAL);
        let asked = Script::count(&script.directory_connects);
        handle.rotation_status().await.unwrap();
        // A re-check that kept running would ask a node within a few ticks of the idle paused clock.
        TokioTimer.sleep(Duration::from_millis(200)).await;
        assert_eq!(
            Script::count(&script.directory_connects),
            asked,
            "a stopped re-check asks no node, though its interval has passed"
        );
        handle.stop_own_list_recheck().await.unwrap();
        handle
            .start_own_list_recheck(networks(), RecheckSettings::default())
            .await
            .unwrap();
    })
    .await;
}

/// Queues a copy for a device as of a time, and gives its id.
type PlantQueued = fn(&Profile, &RemoteDevice, u64) -> CoreMessageId;

/// A control copy, which carries no text.
fn control_copy(profile: &Profile, peer: &RemoteDevice, now: u64) -> CoreMessageId {
    let queued = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    profile
        .queue_copy_for_tests(peer, &queued, &[7; 100], now)
        .unwrap();
    queued.id
}

/// The first copy of a text.
fn text_copy(profile: &Profile, peer: &RemoteDevice, now: u64) -> CoreMessageId {
    let queued = CoreMessageId::from_bytes([8; 16]);
    profile.plant_queued_copy_for_tests(peer, queued, now);
    queued
}

/// A contact of `profile` with one device, and three messages of this profile for it: a kept text,
/// the queued copy of `plant` and a copy that a node took and nothing acknowledged. Returns the
/// account of the contact and the ids of the three.
fn waiting_messages(profile: &Profile, plant: PlantQueued) -> (AccountId, [CoreMessageId; 3]) {
    let contact = Account::for_device(
        seed::from_provisioning(mothers::provisioning_b()).unwrap(),
        DeviceId::new(1).unwrap(),
        RegistrationId::generate(),
    );
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let records = signing::first_records(&contact, &key, networks, &SystemClock).unwrap();
    let account = contact.account_id().unwrap();
    let peer = profile
        .accept_contact_crypto(&account, &records.identity_doc, &records.device_list)
        .unwrap()
        .device_list_crypto()
        .active_device(contact.device_id())
        .unwrap();
    profile.add_correspondent_crypto(&account).unwrap();
    let row = profile.sent_row_now();
    let keep = Keep {
        text: b"hello",
        row: &row,
        used: &profile.use_for_tests(b"public"),
    };
    let kept = profile.keep_pending(&account, &Recipients::Every, &keep);
    let kept = kept.unwrap().unwrap()[0].id;
    let now = profile.outbox_now().unwrap();
    let queued = plant(profile, &peer, now);
    let taken = CoreMessageId::from_bytes([9; 16]);
    profile.plant_queued_copy_for_tests(&peer, taken, now);
    profile
        .end_queued_copy(&peer, &taken, Trigger::NodeAccepted)
        .unwrap();
    let ids = [kept, queued, taken];
    let states = ids.map(|id| profile.copy_state(&id).unwrap().unwrap());
    assert!(
        matches!(
            states,
            [
                CoreState::Pending,
                CoreState::Queued(_),
                CoreState::AwaitingAck(_)
            ]
        ),
        "{states:?}"
    );
    (account, ids)
}

/// Ends each message of [`waiting_messages`] by a re-check that learns the removal of this device
/// with no inbox open, and asserts what each reads and that nothing was sent.
async fn assert_the_recheck_ends_each_message_as_what_is_known_of_it(plant: PlantQueued) {
    within(async {
        let scene = Scene::new();
        scene.baseline();
        let (contact, ids) = waiting_messages(&scene.profile, plant);
        let mut devices = scene.first_devices();
        devices.add(device(2), new_key()).unwrap();
        devices.revoke(&scene.own_key()).unwrap();
        let list = scene.list(2, &devices);
        let removal = Removal::serving(scene, list);
        let script = Script::new();
        removal.serve_on(&script);
        let mut paused = runtime();
        paused.start_paused(true);
        let handle = Handle::spawn_on(
            paused,
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            removal.opener(&ManualMonotonicClock::stopped()),
        )
        .await
        .unwrap();

        handle
            .start_own_list_recheck(
                vec![NetworkNodes::new(
                    network(b"public"),
                    vec![ADDRESS_TWO.to_owned()],
                )],
                RecheckSettings::default(),
            )
            .await
            .unwrap();

        // The read of the target asks the store alone, and is refused once the removal is known.
        let contact = crate::AccountId::from_crypto(contact);
        while !matches!(
            handle.target_of_contact(&contact, &roles()).await,
            Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))
        ) {
            TokioTimer.sleep(Duration::from_millis(5)).await;
        }
        let ids = ids.map(|id| MessageId::from_bytes(*id.as_bytes()));
        let ends = [
            (
                "kept",
                DeliveryState::Dropped(DroppedReason::OwnDeviceRemovedUnsent),
            ),
            (
                "queued",
                DeliveryState::Dropped(DroppedReason::OwnDeviceRemovedQueued),
            ),
            ("taken", DeliveryState::Sent),
        ];
        for (id, (kind, end)) in ids.into_iter().zip(ends) {
            assert_eq!(handle.outbox_state(id).await.unwrap(), Some(end), "{kind}");
        }
        let [own, outbound, _directory] = connections(&script);
        assert_eq!(
            [own, outbound],
            [0, 0],
            "no inbox was open, nothing was sent"
        );
    })
    .await;
}

#[tokio::test]
async fn the_waiting_messages_are_dropped_when_the_recheck_learns_the_removal_with_no_inbox_open() {
    assert_the_recheck_ends_each_message_as_what_is_known_of_it(control_copy).await;
}

#[tokio::test]
async fn the_waiting_texts_say_what_is_known_of_each_once_the_recheck_learned_the_removal() {
    assert_the_recheck_ends_each_message_as_what_is_known_of_it(text_copy).await;
}
