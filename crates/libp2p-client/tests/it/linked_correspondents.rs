// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of the existing device reach the linked device
//! (ADR 0025 section 2.8.2, "Payload layout"; spec sections 3.8.7 and 3.8.10),
//! against the real `pigeon-node` binary over TCP on the loopback address, with
//! the real linking of F06 (an invitation, the provisioning through the node's
//! intro queue, the reply, `DeviceList` v2, the activation of a real profile
//! with Argon2id at the test cost of ADR 0002 section 2.3, so the module runs
//! outside the `argon2-heavy` group). Three accounts made the way F01 makes
//! them: the existing device E, a correspondent C that E accepted, and D, who
//! wrote to E first but whom E never accepted.
//!
//! The linked device N is the account's second device. Its grant gate (ADR 0021
//! section 2.5) answers for C and not for D, which shows the set N received is
//! the set of E and not the set of E's contacts; and the grant it sends to C
//! is one that C opens and stores, which needs the records N keeps as its own
//! from its activation (spec section 3.8.10: the `IdentityDoc` of the
//! provisioning and the `DeviceList` that listed it).
//!
//! The same linked device is the second recipient of a send to the account's
//! card, which shows what a send does when no card node takes the ticket of one
//! device of the account (ADR 0021 section 2.7), and it sends a first message of
//! its own.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use crate::support::ids::{lower_device, lower_key, sdk_device};
use crate::support::username::roles_of;
use pigeon_sdk::AccountId;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pigeon_crypto::device::DeviceId;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, DeviceAccount, InboxOutcome, Messenger, NodeRoles, Profile, PublishRequest,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
};

use crate::linking_support::{self, ExistingDevice};
use crate::relay::{Relay, Slowness};
use crate::support::networks::{lower_network, network};
use crate::support::{
    self, control_of, displayed_seed::confirm_new_identity, message, node_process::NodeProcess,
    recording_connector::Recording, text_of, type_node,
};

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "linked correspondents test password";
const NEW_DEVICE_PASSWORD: &str = "linked correspondents new device password";
/// How long a device waits for a message in its mailbox or intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(30);
/// The window of one receive and its interval, as the desktop app asks for them.
const WINDOW: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(1);
/// The most windows of a program that reads in windows.
const WINDOWS: usize = 25;

/// One account's first device: its profile and the handle the SDK takes.
struct Party {
    profile: Profile,
    handle: DeviceAccount,
    account_id: AccountId,
    device: pigeon_sdk::DeviceId,
    _directory: tempfile::TempDir,
}

impl Party {
    /// A new account created and published at `address` the way F01 does, then
    /// reopened with its password alone, with a mailbox in `public`.
    async fn published_at(address: &str) -> Self {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let handle = profile.device_account().unwrap();
        let account_id = handle.account_id().unwrap();
        let device = profile.device_id();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        Self {
            profile,
            handle,
            account_id,
            device,
            _directory: directory,
        }
    }

    /// What this device reads from `blob` through its profile inbox.
    async fn open(&self, blob: &[u8]) -> InboxOutcome {
        self.profile
            .inbox(Arc::new(SystemClock))
            .open_or_link(&self.handle, blob)
            .await
            .unwrap()
    }
}

/// Links a new device to `existing` through the node at `address` (the helper
/// of `linking_support.rs`); the receipt must count `expected_correspondents`.
async fn link_new_device(
    existing: &Party,
    address: &str,
    folder: &Path,
    expected_correspondents: usize,
) -> PathBuf {
    linking_support::link_new_device(
        &ExistingDevice::of(
            &existing.profile,
            &existing.handle,
            &existing.account_id,
            PASSWORD,
        ),
        address,
        folder,
        NEW_DEVICE_PASSWORD,
        expected_correspondents,
    )
    .await
}

fn messenger_of(party: &Party) -> Messenger<'_, Libp2pConnector> {
    messenger(&party.profile)
}

fn messenger(profile: &Profile) -> Messenger<'_, Libp2pConnector> {
    Messenger::new(crate::support::connector(), profile, Arc::new(SystemClock)).unwrap()
}

fn card_of(party: &Party, address: &String) -> ContactCard {
    ContactCard::new(&party.account_id, std::slice::from_ref(address)).unwrap()
}

/// C and D both write to E first, so both are contacts of E; E accepts only C.
async fn accept_only(existing: &Party, friend: &Party, stranger: &Party, address: &String) {
    let roles = roles_of(address);
    let messenger = messenger_of(existing);
    let mut inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
    for sender in [friend, stranger] {
        let sending = messenger_of(sender);
        let mut outbox = sending.publish_inbox(&network(), &roles).await.unwrap();
        sending
            .send(
                &mut outbox,
                &card_of(existing, address),
                &network(),
                b"a request",
            )
            .await
            .unwrap();
        assert_eq!(text_of(&existing.profile, &mut inbox).await, b"a request");
        assert!(
            existing
                .profile
                .contact(&sender.account_id)
                .unwrap()
                .is_some()
        );
    }
    let accepted = messenger
        .accept(&mut inbox, &card_of(friend, address), &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    assert!(accepted.taken_for_every_device());
    assert!(
        !existing
            .profile
            .is_correspondent(&stranger.account_id)
            .unwrap()
    );
}

/// C writes to E first and E accepts C; C answers the accept with the grant of
/// its mailbox, so E holds a grant of C, which a provisioning carries. Both
/// answers go through the intro queue, never by `Put` (ADR 0021 section 2.16),
/// so E answers C's answer once and C answers that with nothing (bound B1).
/// Every blob is read and confirmed, so the queues are empty after it.
async fn befriend(existing: &Party, friend: &Party, address: &String) {
    let roles = roles_of(address);
    let (accepting, asking) = (messenger_of(existing), messenger_of(friend));
    let mut existing_inbox = accepting.publish_inbox(&network(), &roles).await.unwrap();
    let mut friend_inbox = asking.publish_inbox(&network(), &roles).await.unwrap();
    asking
        .send(
            &mut friend_inbox,
            &card_of(existing, address),
            &network(),
            b"a request",
        )
        .await
        .unwrap();
    assert_eq!(
        text_of(&existing.profile, &mut existing_inbox).await,
        b"a request"
    );
    accepting
        .accept(&mut existing_inbox, &card_of(friend, address), &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    control_of(&mut friend_inbox).await;
    control_of(&mut existing_inbox).await;
    control_of(&mut friend_inbox).await;
    existing_inbox.confirm_delivered().await.unwrap();
    friend_inbox.confirm_delivered().await.unwrap();
    assert_eq!(
        existing.profile.received_grants_for_test().unwrap().len(),
        1,
        "E holds the grant of C's mailbox"
    );
}

/// Whether `party` holds a write grant that the device `key` of the account of
/// `granting` gave.
fn holds_grant_of(
    party: &Party,
    granting: &AccountId,
    key: &pigeon_sdk::DeviceAuthPublicKey,
) -> bool {
    let device = lower_key(key).device_address_hash();
    let held = party.profile.received_grants_for_test().unwrap();
    held.iter().any(|(sender, grant)| {
        sender.account_part().0 == *granting.as_bytes()
            && sender.key_hash_part().0 == device
            && *grant.network_id() == lower_network()
    })
}

/// ADR 0021 section 2.5 and ADR 0025 section 2.8.2: the device linked to an
/// account answers the correspondents the existing device accepted, and nobody
/// else. E accepted C and never accepted D, who is a contact of E all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_grants_a_correspondent_the_existing_device_accepted() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    let stranger = Party::published_at(&address).await;

    accept_only(&existing, &friend, &stranger, &address).await;

    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 1).await;

    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    assert_eq!(linked.device_id(), sdk_device(DeviceId::new(2).unwrap()));
    // The grant gate of the linked device reads this set.
    assert!(linked.is_correspondent(&friend.account_id).unwrap());
    assert!(!linked.is_correspondent(&stranger.account_id).unwrap());

    // C writes to the account, so the linked device reads it, and the grant the
    // linked device sends back, with the records it kept at activation, is one
    // that C opens and stores.
    let roles = roles_of(&address);
    let linked_messenger =
        Messenger::new(crate::support::connector(), &linked, Arc::new(SystemClock)).unwrap();
    let mut linked_inbox = linked_messenger
        .publish_inbox(&network(), &roles)
        .await
        .unwrap();
    let friend_messenger = messenger_of(&friend);
    let mut friend_inbox = friend_messenger
        .publish_inbox(&network(), &roles)
        .await
        .unwrap();
    friend_messenger
        .send(
            &mut friend_inbox,
            &card_of(&existing, &address),
            &network(),
            b"to every device of the account",
        )
        .await
        .unwrap();
    assert_eq!(
        text_of(&linked, &mut linked_inbox).await,
        b"to every device of the account"
    );
    let linked_key = linked.device_public_key().unwrap();
    assert!(!holds_grant_of(&friend, &existing.account_id, &linked_key));
    let granted = linked_messenger
        .accept(&mut linked_inbox, &card_of(&friend, &address), &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    assert!(granted.taken_for_every_device());
    // E's grant of the accept, and the linked device's.
    control_of(&mut friend_inbox).await;
    control_of(&mut friend_inbox).await;
    assert!(
        holds_grant_of(&friend, &existing.account_id, &linked_key),
        "C stored the grant of the linked device"
    );
}

/// Spec section 3.8.10, "Success is activation": the activation keeps the
/// `IdentityDoc` of the provisioning and the `DeviceList` that listed the
/// device, as the existing device signed and published them, so the linked
/// device holds the records of its account the way a first device does and never
/// signs that version again.
#[tokio::test(flavor = "multi_thread")]
async fn the_activated_device_keeps_the_activation_list_as_its_own_records() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let existing = Party::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 0).await;

    // A fresh open: the records are in the profile, not in memory.
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();

    let kept = linked
        .published_records(&existing.account_id)
        .unwrap()
        .expect("a linked device keeps its own records");
    let signed_by_existing = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .expect("the existing device kept the records it signed");
    assert_eq!(kept.device_list().version(), 2);
    assert_eq!(
        kept.kept_list().bytes(),
        signed_by_existing.kept_list().bytes(),
        "the list that listed the device, byte for byte"
    );
    assert_eq!(
        kept.identity_doc_bytes(),
        signed_by_existing.identity_doc_bytes()
    );
    assert!(kept.is_settled());
    assert_eq!(
        kept.device_list()
            .active_device(linked.device_id())
            .map(|holder| holder.key()),
        Some(linked.device_public_key().unwrap())
    );
}

/// ADR 0021 section 2.7: a send to an account walks the card nodes for each
/// device of the account. The text for a device that no card node gives a ticket
/// for waits in the outbox, with no cause, and the other devices are sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_for_a_device_no_card_node_serves_waits_and_the_others_are_sent() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let existing = Party::published_at(&address).await;
    let sender = Party::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 0).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let (first, second) = (existing.device, linked.device_id());
    assert_eq!(
        (first, second),
        (
            sdk_device(DeviceId::new(1).unwrap()),
            sdk_device(DeviceId::new(2).unwrap())
        )
    );
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let card = ContactCard::new(&existing.account_id, std::slice::from_ref(&address)).unwrap();
    let recording = Recording::new();
    let sending =
        Messenger::new(recording.clone(), &sender.profile, Arc::new(SystemClock)).unwrap();
    let mut outbox = sending.publish_inbox(&network(), &roles).await.unwrap();
    // The node takes no ticket for the first device of the account.
    recording.refuse_intro_for(lower_device(first));

    let report = sending
        .send(&mut outbox, &card, &network(), b"to both devices")
        .await
        .unwrap();

    assert_eq!(
        report.devices(),
        &[(first, Delivery::Queued), (second, Delivery::Intro)]
    );
    assert!(!report.taken_for_every_device());
    // The other device got the message in its intro queue.
    let receiving =
        Messenger::new(crate::support::connector(), &linked, Arc::new(SystemClock)).unwrap();
    let mut inbox = receiving.publish_inbox(&network(), &roles).await.unwrap();
    assert_eq!(
        message(
            &linked,
            inbox
                .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
        )
        .as_slice(),
        b"to both devices"
    );
}

/// A newly linked device sends a first message to a contact of the account, and
/// the contact reads it (spec section 3.8.10: the device keeps its own records
/// from its activation, so its first send needs nothing else): the delivery is
/// the intro queue of the contact's device, one ticket and no `Put`, and the
/// bundle of the contact was fetched for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_with_its_own_records_sends_a_first_message_the_contact_reads() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 0).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let card = ContactCard::new(&friend.account_id, std::slice::from_ref(&address)).unwrap();
    let recording = Recording::new();
    let sending = Messenger::new(recording.clone(), &linked, Arc::new(SystemClock)).unwrap();
    let mut outbox = sending.publish_inbox(&network(), &roles).await.unwrap();
    recording.clear();

    let sent = sending
        .send(
            &mut outbox,
            &card,
            &network(),
            b"from a linked device with its own records",
        )
        .await
        .unwrap();

    assert_eq!(sent.devices(), &[(friend.device, Delivery::Intro)]);
    assert!(sent.taken_for_every_device());
    let whats: Vec<_> = recording
        .events()
        .into_iter()
        .map(|event| event.what)
        .collect();
    assert_eq!(
        whats.iter().filter(|what| **what == "send_intro").count(),
        1,
        "one ticket, one blob: {whats:?}"
    );
    assert_eq!(
        whats.iter().filter(|what| **what == "fetch_bundle").count(),
        1,
        "the bundle of the contact's device was fetched once: {whats:?}"
    );
    assert!(!whats.contains(&"put"), "no grant is held: {whats:?}");
    let receiving = Messenger::new(
        crate::support::connector(),
        &friend.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let mut inbox = receiving.publish_inbox(&network(), &roles).await.unwrap();
    assert_eq!(
        message(
            &friend.profile,
            inbox
                .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
        )
        .as_slice(),
        b"from a linked device with its own records"
    );
}

/// Spec sections 3.8.10 and 4.5.5, "New device": the linked device sends the
/// one grant-only message to the correspondent whose grant the provisioning
/// carried when it opens its inbox, the correspondent opens it, and a restart of
/// the device with the same profile sends nothing again, to a real node.
///
/// The message goes into the intro queue of the correspondent's device, never by
/// `Put` with the carried grant (ADR 0021 section 2.16: the grant names no
/// node). The intro is kept back by the recording connector, so the blob the
/// device sent is the one the correspondent opens here through the public
/// reader; what the correspondent's receiver stores of it is the next test's.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_sends_its_grant_to_a_carried_correspondent_once_across_a_restart() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    befriend(&existing, &friend, &address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 1).await;
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();

    // The first open of the linked device: one grant-only message, into the
    // intro queue of the correspondent's device, and no `Put` into the mailbox
    // the carried grant names.
    let first_run = Recording::new();
    first_run.hold_puts();
    first_run.hold_intros();
    {
        let linked = Profile::open_existing_in(
            &path,
            NEW_DEVICE_PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let messenger = Messenger::new(first_run.clone(), &linked, Arc::new(SystemClock)).unwrap();
        let _inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
    }
    let held = first_run.take_held_intros();
    assert_eq!(held.len(), 1, "one grant-only message for the one device");
    assert_eq!(
        *held[0].0.account_id().as_bytes(),
        *friend.account_id.as_bytes()
    );
    assert_eq!(sdk_device(held[0].0.device_id()), friend.device);
    assert!(
        first_run.held_puts().is_empty(),
        "a carried grant is never written with a Put"
    );
    assert!(
        !first_run.events().iter().any(|event| event.what == "put"),
        "no Put reached any node"
    );
    assert!(matches!(
        friend.open(&held[0].1).await,
        InboxOutcome::Control
    ));

    // The restart: the same profile, a new process's worth of state. Nothing
    // is fetched and nothing is sent for the correspondent again.
    let second_run = Recording::new();
    second_run.hold_puts();
    second_run.hold_intros();
    {
        let linked = Profile::open_existing_in(
            &path,
            NEW_DEVICE_PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let messenger = Messenger::new(second_run.clone(), &linked, Arc::new(SystemClock)).unwrap();
        let _inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
    }
    assert_eq!(second_run.held_puts().len(), 0);
    assert_eq!(second_run.take_held_intros().len(), 0);
    let whats: Vec<_> = second_run
        .events()
        .into_iter()
        .map(|event| event.what)
        .collect();
    for sent_again in ["put", "send_intro", "fetch_bundle"] {
        assert!(
            !whats.contains(&sent_again),
            "{sent_again} after a restart: {whats:?}"
        );
    }
}

/// Spec section 4.5.5, "New device", and ADR 0021 sections 2.5 and 2.16, against
/// the real node: C accepted the account of E and N, so when N opens its inbox
/// its one grant-only message reaches C's intro queue (never C's mailbox: the
/// carried grant names no node); C's receiver opens it on a `0x01` record,
/// fetches the account's `DeviceList` once on the class N connection, and keeps
/// the grant. A send of C to the account then writes to N
/// by `Put` with that grant and spends no ticket on N, and N reads the message.
#[tokio::test(flavor = "multi_thread")]
async fn a_correspondent_keeps_the_grant_of_the_linked_device_and_its_put_reaches_it_with_no_intro()
{
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    befriend(&existing, &friend, &address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 1).await;
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();

    // N opens its inbox: its one grant-only message reaches C's intro queue,
    // and N writes nothing by `Put`.
    let fan_out = Recording::new();
    let new_device = Messenger::new(fan_out.clone(), &linked, Arc::new(SystemClock)).unwrap();
    let mut new_device_inbox = new_device.publish_inbox(&network(), &roles).await.unwrap();
    let fanned: Vec<_> = fan_out
        .events()
        .into_iter()
        .map(|event| event.what)
        .collect();
    assert_eq!(
        fanned.iter().filter(|what| **what == "send_intro").count(),
        1,
        "one intro for C's one device: {fanned:?}"
    );
    assert!(!fanned.contains(&"put"), "no Put: {fanned:?}");

    // C's receiver opens it, fetches the list once and keeps the grant.
    let recording = Recording::new();
    let receiving =
        Messenger::new(recording.clone(), &friend.profile, Arc::new(SystemClock)).unwrap();
    let mut friend_inbox = receiving.publish_inbox(&network(), &roles).await.unwrap();
    recording.clear();
    let outcome = friend_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await
        .unwrap();
    assert!(matches!(outcome, InboxOutcome::Control));
    assert!(
        holds_grant_of(
            &friend,
            &existing.account_id,
            &linked.device_public_key().unwrap()
        ),
        "C kept the grant of the linked device"
    );
    // R3 fetches the account's list once; then, since the message came through
    // the intro queue from a device of an accepted correspondent, C answers it
    // once (row W10): sealed on the stored session after the seal's own fetch,
    // into N's intro queue, never by `Put` (ADR 0021 section 2.16).
    let asked: Vec<_> = recording
        .events()
        .into_iter()
        .map(|event| event.what)
        .filter(|what| ["fetch_record", "fetch_bundle", "put", "send_intro"].contains(what))
        .collect();
    assert_eq!(
        asked,
        ["fetch_record", "fetch_record", "send_intro"],
        "one list fetch of R3, then one answer by intro and no Put"
    );

    // C writes to the account: every device by `Put` with the grant it kept.
    let card = ContactCard::new(&existing.account_id, std::slice::from_ref(&address)).unwrap();
    recording.clear();
    let sent = receiving
        .send(
            &mut friend_inbox,
            &card,
            &network(),
            b"to the linked device",
        )
        .await
        .unwrap();
    assert_eq!(
        sent.devices(),
        &[
            (existing.device, Delivery::Put),
            (linked.device_id(), Delivery::Put)
        ]
    );
    let intros = recording
        .events()
        .into_iter()
        .filter(|event| event.what == "send_intro")
        .count();
    assert_eq!(intros, 0, "no ticket is spent");
    // N reads C's answer (a control message) and then the message.
    assert_eq!(
        text_of(&linked, &mut new_device_inbox).await,
        b"to the linked device"
    );
}

/// The scene above for a program that reads in windows of 2 seconds, on a line where each answer
/// takes `slowness`: C keeps the grant, and its answer reaches N. Nothing is asked of the outbox of
/// C, whose retries read with no window.
async fn the_grant_and_the_answer_of_a_program_that_reads_in_windows(slowness: Slowness) {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let relay = Relay::in_front_of(&address);
    type_node(relay.address());
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    befriend(&existing, &friend, &address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 1).await;
    let environment = support::test_cost_environment();
    let linked =
        Profile::open_existing_in(&path, NEW_DEVICE_PASSWORD.as_bytes(), &environment).unwrap();
    let new_device = messenger(&linked);
    let receiving = messenger_of(&friend);
    let mut friend_inbox = receiving
        .publish_inbox(&network(), &roles_of(relay.address()))
        .await
        .unwrap();
    // The node closes a connection that opens no stream, so C reads once while the line is fast.
    let nothing = friend_inbox.receive(WINDOW, INTERVAL).await;
    assert!(nothing.is_err(), "nothing waits yet");
    let mut new_device_inbox = new_device
        .publish_inbox(&network(), &roles_of(&address))
        .await
        .unwrap();
    // The inbox of C is at another address now, and C told so to each device of the account.
    control_of(&mut new_device_inbox).await;
    new_device_inbox.confirm_delivered().await.unwrap();
    relay.slow_down(slowness);

    let mut controls = 0;
    let mut answer = None;
    for window in 1..=WINDOWS {
        let came = friend_inbox.receive(WINDOW, INTERVAL).await;
        println!("window {window}: {}", came.is_ok());
        if let Ok(came) = came {
            assert!(matches!(came, InboxOutcome::Control));
            controls += 1;
            friend_inbox.confirm_delivered().await.unwrap();
        }
        // The answer comes after the keep of the grant.
        answer = new_device_inbox.poll().await.unwrap();
        if answer.is_some() {
            break;
        }
    }

    let key = linked.device_public_key().unwrap();
    let kept = holds_grant_of(&friend, &existing.account_id, &key);
    println!("{controls} controls; the grant is kept: {kept}");
    assert_eq!(controls, 1);
    assert!(kept, "C kept the grant");
    assert!(matches!(answer, Some(InboxOutcome::Control)), "an answer");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_reads_in_windows_keeps_the_grant_of_a_linked_device_on_a_fast_line() {
    the_grant_and_the_answer_of_a_program_that_reads_in_windows(Slowness::default()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_reads_in_windows_keeps_the_grant_of_a_linked_device_on_a_slow_line() {
    the_grant_and_the_answer_of_a_program_that_reads_in_windows(Slowness {
        delay: Duration::from_millis(1_500),
        bytes_per_second: None,
    })
    .await;
}
