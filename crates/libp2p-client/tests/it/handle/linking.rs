// SPDX-License-Identifier: AGPL-3.0-only
//! The existing-device linking through the owned handle against real `pigeon-node` processes (ADR
//! 0028 section 2.9, "Linking"; flow F06): the same scene once through the direct API of the
//! library and once through the five commands of the handle, the ABA and gate rules, a removed
//! device, an expired code, the log of the whole flow and a close during the gate. The new device is
//! the real `NewDeviceLinking`; the connector is the real `Libp2pConnector`. The same flows run
//! against a scripted node in `handle/tests/linking_*.rs` of `pigeon-sdk`.

#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use pigeon_core::account::Account as CoreAccount;
use pigeon_crypto::{
    clock::{Timer as _, timeout},
    device::DeviceId as LowerDeviceId,
    log_forms::{self, Watched},
    mothers,
    registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::ManualMonotonicClock,
    timer::TokioTimer,
};
use pigeon_sdk::{
    DeviceAuthPublicKey, DeviceId, GatePassword, Handle, HandleError, HandleLimits,
    LinkConfirmation, LinkedView, LinkingCodeText, LinkingError, NodeRoles, OfferStarted, Profile,
    PublishRequest, RecordKind,
    directory::DirectoryClient,
    error::SdkError,
    linking::{
        NewDeviceLinking, NodeAddresses, ProvisioningReceipt, ReplyEvent, ReplyOutcome, SendError,
        StepFour, WaitEnd, Watch,
    },
    linking_code::CheckCode,
    new_device_draft::{MemoryDrafter, ProfileEnvironment},
    port::DirectoryConnector,
};

use super::{Device, PASSWORD, WAIT, open, roles_of};
use crate::support::ids::{lower_devices, lower_key, sdk_account, sdk_device};
use crate::support::{
    self, blobs_of, displayed_seed::confirm_new_identity, log_capture::Capture,
    mailboxes::registered_mailbox, node_process::NodeProcess, signed_device_list,
};

/// The password of the existing device, as the gate asks it again.
fn password() -> GatePassword {
    GatePassword::new(password_text()).unwrap()
}

fn password_text() -> &'static str {
    std::str::from_utf8(PASSWORD).unwrap()
}

const WRONG_PASSWORD: &str = "a password that opens nothing";

/// The new device: the real linking machine of a device that has no account yet.
struct NewSide {
    linking: NewDeviceLinking<Libp2pConnector>,
    drafter: MemoryDrafter,
    address: String,
    /// What the invitation shows, read before the acceptance, after which the machine shows none.
    code: String,
    nonce: Vec<u8>,
    check_code: CheckCode,
}

impl NewSide {
    async fn publish(address: &str) -> Self {
        let drafter = MemoryDrafter::new(
            "new device password",
            ProfileEnvironment::system().test_cost(),
        )
        .unwrap();
        let linking = NewDeviceLinking::publish(
            crate::support::connector(),
            &[address.to_owned()],
            Arc::new(SystemClock),
            Arc::new(ManualMonotonicClock::stopped()),
        )
        .await
        .expect("the invitation is published");
        let code = linking.code().unwrap();
        let (text, nonce) = (code.to_text().to_string(), code.nonce().to_vec());
        let check_code = linking.check_code().unwrap();
        Self {
            linking,
            drafter,
            address: address.to_owned(),
            code: text,
            nonce,
            check_code,
        }
    }

    fn code_text(&self) -> LinkingCodeText {
        LinkingCodeText::new(self.code.clone()).unwrap()
    }

    /// The new device sees the provisioning, confirms the account number and answers.
    async fn accept_and_reply(&mut self) {
        assert_eq!(self.linking.poll().await, Ok(Watch::Accepted));
        self.linking.confirm_account_number().unwrap();
        let nodes = NodeAddresses {
            own_node: self.address.clone(),
            reply_node: self.address.clone(),
            directory_nodes: vec![self.address.clone()],
        };
        assert_eq!(
            self.linking
                .send_reply(&crate::support::connector(), &self.drafter, &nodes)
                .await
                .unwrap(),
            ReplyOutcome::Sent
        );
    }

    /// The wait ends with the verified listing; the device is activated into a profile in `folder`,
    /// whose device key is returned.
    async fn finish(&mut self, folder: &Path) -> DeviceAuthPublicKey {
        let WaitEnd::Linked(linked) = timeout(
            &TokioTimer,
            Duration::from_secs(120),
            self.linking.wait(&crate::support::connector()),
        )
        .await
        .expect("the wait ends")
        .unwrap() else {
            panic!("the verified listing lists the device");
        };
        let profile =
            tokio::task::block_in_place(|| self.drafter.activate(&linked, &folder.join("new.db")))
                .expect("activation");
        profile.device_public_key().unwrap()
    }
}

/// What a finished linking shows, from whichever way the existing device did its part.
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    receipt: ProvisioningReceipt,
    device_id: DeviceId,
    list_version: u64,
    listed_key_is_the_new_devices: bool,
    account_number_is_the_accounts: bool,
    both_screens_show_the_same_check_code: bool,
}

/// Step 2 to step four through the five commands of the handle, for the offer `started`.
async fn through_the_handle(
    existing: &Device,
    started: &OfferStarted,
    new: &mut NewSide,
    roles: &NodeRoles,
) -> Facts {
    let (handle, offer) = (&existing.handle, started.offer());
    handle
        .link_confirm(offer, LinkConfirmation::DisplayedMatch)
        .await
        .unwrap();
    let receipt = handle.link_send(offer, password()).await.unwrap();
    let account_number = handle
        .linking_status()
        .await
        .unwrap()
        .expect("the linking is pending")
        .account_number()
        .clone();
    new.accept_and_reply().await;
    assert_eq!(
        read_the_reply(existing).await,
        ReplyEvent::Held,
        "the own mailbox gave the reply to the linking state"
    );
    assert!(handle.link_confirm_account_number(offer).await.unwrap());
    let linked: LinkedView = handle
        .link_apply_reply(offer, roles)
        .await
        .unwrap()
        .expect("step four lists the new device");
    let folder = tempfile::tempdir().unwrap();
    let new_key = new.finish(folder.path()).await;
    Facts {
        receipt,
        device_id: linked.device_id(),
        list_version: linked.list_version(),
        listed_key_is_the_new_devices: *linked.device_key() == new_key,
        account_number_is_the_accounts: account_number == CheckCode::of(&existing.account.identity),
        both_screens_show_the_same_check_code: started.check_code() == &new.check_code,
    }
}

/// Reads the own mailbox until the reply of the new device is held.
async fn read_the_reply(existing: &Device) -> ReplyEvent {
    timeout(&TokioTimer, WAIT, async {
        loop {
            if let Some(event) = existing
                .handle
                .poll_linking(existing.receiver)
                .await
                .unwrap()
            {
                return event;
            }
            TokioTimer.sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the reply reached the own mailbox")
}

/// The same scene through the direct API of the library: the profile, the offer, the gate and the
/// send, the reply, step four.
async fn through_the_direct_api(address: &str) -> Facts {
    let account = super::Account::published_at(address).await;
    let profile = open(&account.path).unwrap();
    let handle = profile.device_account().unwrap();
    let account_id = handle.account_id().unwrap();
    let mailbox = registered_mailbox(&profile, address).await;
    let mut new = NewSide::publish(address).await;
    let linking = profile.linking().clone();

    let offer = linking
        .lock()
        .await
        .offer(&crate::support::connector(), &new.code)
        .await
        .expect("E1 to E7");
    let check_code = offer.check_code().clone();
    let confirmed = offer.confirm_displayed_match();
    let authorization = profile.authorize(PASSWORD).unwrap();
    let receipt = profile
        .send_linking(confirmed, authorization)
        .await
        .expect("E9");
    let account_number = linking.lock().await.pending().unwrap().account_number();
    new.accept_and_reply().await;

    let replies = blobs_of(address, &mailbox).await;
    let [reply] = replies.as_slice() else {
        panic!("one reply expected, got {}", replies.len());
    };
    profile
        .inbox(Arc::new(SystemClock))
        .open_or_link(&handle, reply)
        .await
        .unwrap();
    linking
        .lock()
        .await
        .pending()
        .expect("a linking is pending")
        .confirm_account_number();
    let records = profile.published_records(&account_id).unwrap().unwrap();
    let (identity_doc, _) = records.records_to_hand_out().unwrap();
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    );
    let linked = linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &profile,
            account: &handle,
            identity_doc: records.identity_doc(),
            identity_doc_bytes: identity_doc,
            held_device_list: records.kept_list(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
    let folder = tempfile::tempdir().unwrap();
    let new_key = new.finish(folder.path()).await;
    Facts {
        receipt,
        device_id: linked.device_id(),
        list_version: linked.list_version(),
        listed_key_is_the_new_devices: *linked.device_key() == new_key,
        account_number_is_the_accounts: account_number == CheckCode::of(&account_id),
        both_screens_show_the_same_check_code: check_code == new.check_code,
    }
}

async fn the_handle_scene(address: &str) -> Facts {
    let roles = roles_of(address);
    let existing = Device::start(address, &roles).await;
    let mut new = NewSide::publish(address).await;
    let started = existing.handle.link_offer(new.code_text()).await.unwrap();
    through_the_handle(&existing, &started, &mut new, &roles).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_scene_gives_the_same_result_through_the_direct_api_and_through_the_handle() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();

    let direct = through_the_direct_api(&address).await;
    let through = the_handle_scene(&address).await;

    assert_eq!(through, direct);
    assert_eq!(through.device_id.get(), 2, "the lowest free device id");
    assert_eq!(through.list_version, 2);
    assert!(through.listed_key_is_the_new_devices);
    assert!(through.account_number_is_the_accounts);
    assert!(through.both_screens_show_the_same_check_code);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_command_of_a_cancelled_offer_is_unknown_and_the_next_offer_still_completes() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let existing = Device::start(&address, &roles).await;
    let first_new = NewSide::publish(&address).await;
    let mut second_new = NewSide::publish(&address).await;
    let handle = &existing.handle;
    let first = handle.link_offer(first_new.code_text()).await.unwrap();
    handle.cancel_linking().await.unwrap();
    let second = handle.link_offer(second_new.code_text()).await.unwrap();

    let confirm = handle
        .link_confirm(first.offer(), LinkConfirmation::DisplayedMatch)
        .await;
    let send = handle.link_send(first.offer(), password()).await;
    let yes = handle.link_confirm_account_number(first.offer()).await;
    let apply = handle.link_apply_reply(first.offer(), &roles).await;

    assert!(matches!(confirm, Err(HandleError::UnknownOffer)));
    assert!(matches!(send, Err(HandleError::UnknownOffer)));
    assert!(matches!(yes, Err(HandleError::UnknownOffer)));
    assert!(matches!(apply, Err(HandleError::UnknownOffer)));
    let facts = through_the_handle(&existing, &second, &mut second_new, &roles).await;
    assert!(facts.listed_key_is_the_new_devices, "offer 2 completed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_ends_the_offer_and_nothing_reaches_the_node() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let existing = Device::start(&address, &roles).await;
    let mut new = NewSide::publish(&address).await;
    let handle = &existing.handle;
    let started = handle.link_offer(new.code_text()).await.unwrap();
    let offer = started.offer();
    let unconfirmed = handle
        .link_send(offer, GatePassword::new(WRONG_PASSWORD).unwrap())
        .await;
    handle
        .link_confirm(offer, LinkConfirmation::DisplayedMatch)
        .await
        .unwrap();

    let refused = handle
        .link_send(offer, GatePassword::new(WRONG_PASSWORD).unwrap())
        .await;
    let again = handle.link_send(offer, password()).await;

    assert!(
        matches!(unconfirmed, Err(HandleError::NotConfirmed)),
        "an unconfirmed offer is refused before the gate: {unconfirmed:?}"
    );
    assert!(matches!(refused, Err(HandleError::Gate(_))), "{refused:?}");
    assert!(matches!(again, Err(HandleError::UnknownOffer)), "{again:?}");
    assert_eq!(
        new.linking.poll().await,
        Ok(Watch::Waiting),
        "nothing was put in the queue of the code"
    );
}

/// A device that a sibling removed: the account has a second device whose list, version 2, revokes
/// this one, and this profile observed that list as the node serves it.
async fn removed_device(address: &str, folder: &Path) -> std::path::PathBuf {
    let (confirmed, texts) = confirm_new_identity();
    let path = folder.join("removed.db");
    let mut identity = confirmed
        .open_profile_in(&path, PASSWORD, &support::test_cost_environment())
        .unwrap();
    identity
        .publish(
            &crate::support::connector(),
            &PublishRequest {
                node_address: address.to_owned(),
                networks: vec![b"public".to_vec()],
                one_time_prekeys: 2,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    let account =
        CoreAccount::from_seed_bytes(texts.canonical.as_bytes(), RegistrationId::generate())
            .unwrap();
    let records = identity.published_records().unwrap().unwrap();
    let own_key = lower_key(
        &records
            .device_list()
            .devices()
            .active_key(sdk_device(LowerDeviceId::new(1).unwrap()))
            .unwrap(),
    );
    let mut devices = lower_devices(records.kept_list(), &account);
    devices
        .add(
            LowerDeviceId::new(2).unwrap(),
            mothers::device_auth_public_key(),
        )
        .unwrap();
    devices.revoke(&own_key).unwrap();
    drop(identity);
    let account_id = sdk_account(&account);
    let profile = open(&path).unwrap();
    let list = signed_device_list(&account, 2, &devices);
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    );
    directory
        .publish_record(
            RecordKind::DeviceList,
            list,
            support::TestSender::new().permit(),
        )
        .await
        .unwrap();
    directory
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .observe(&profile, &account_id, records.identity_doc().keys())
        .unwrap();
    path
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_sends_nothing_to_the_node() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let folder = tempfile::tempdir().unwrap();
    let path = removed_device(&address, folder.path()).await;
    let handle = Handle::spawn(
        HandleLimits::default(),
        Arc::new(SystemClock),
        crate::support::connector(),
        move || open(&path),
    )
    .await
    .unwrap();
    let mut new = NewSide::publish(&address).await;
    let started = handle.link_offer(new.code_text()).await.unwrap();
    handle
        .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
        .await
        .unwrap();

    let refused = handle.link_send(started.offer(), password()).await;

    assert!(
        matches!(refused, Err(HandleError::Send(SendError::OwnDeviceRemoved))),
        "{refused:?}"
    );
    assert_eq!(new.linking.poll().await, Ok(Watch::Waiting));
    handle.close().await.unwrap();
}

/// The code is judged by the clock of the linking state of the existing device: with that clock an
/// hour later the code is too old, and the refusal leaves the slot free.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_code_is_an_sdk_error_and_the_slot_stays_free() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let account = super::Account::published_at(&address).await;
    let clock = Arc::new(ManualClock::at(SystemTime::now()));
    let path = account.path.clone();
    let linking_clock = Arc::clone(&clock);
    let handle = Handle::spawn(
        HandleLimits::default(),
        Arc::new(SystemClock),
        crate::support::connector(),
        move || {
            Profile::open_existing_in(
                &path,
                PASSWORD,
                &support::test_cost_environment()
                    .with_linking_clocks(linking_clock, Arc::new(ManualMonotonicClock::stopped())),
            )
        },
    )
    .await
    .unwrap();
    let old = NewSide::publish(&address).await;
    clock.advance(Duration::from_secs(3600));

    let first = handle.link_offer(old.code_text()).await;
    let second = handle.link_offer(old.code_text()).await;

    for refused in [first, second] {
        assert!(
            matches!(
                refused,
                Err(HandleError::Sdk(SdkError::Linking(
                    LinkingError::BundleTooOld
                )))
            ),
            "{refused:?}"
        );
    }
    handle.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn no_line_of_the_whole_flow_prints_the_code_the_nonce_or_a_password() {
    let capture = Capture::install();
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let existing = Device::start(&address, &roles).await;
    let handle = &existing.handle;
    let refused_new = NewSide::publish(&address).await;
    let refused = handle.link_offer(refused_new.code_text()).await.unwrap();
    handle
        .link_confirm(refused.offer(), LinkConfirmation::DisplayedMatch)
        .await
        .unwrap();
    handle
        .link_send(refused.offer(), GatePassword::new(WRONG_PASSWORD).unwrap())
        .await
        .unwrap_err();
    let mut new = NewSide::publish(&address).await;
    let started = handle.link_offer(new.code_text()).await.unwrap();
    let facts = through_the_handle(&existing, &started, &mut new, &roles).await;
    assert!(facts.listed_key_is_the_new_devices);
    let watched = [
        Watched::text("the refused code", &refused_new.code),
        Watched::text("the linked code", &new.code),
        Watched::bytes("the refused nonce", &refused_new.nonce),
        Watched::bytes("the linked nonce", &new.nonce),
        Watched::text("the gate password", password_text()),
        Watched::text("the refused password", WRONG_PASSWORD),
    ];

    log_forms::assert_no_leaks(&capture.text(), &watched);
}

/// The key derivation of the gate runs on the owner thread, so a close that arrives then returns
/// after it. Where the close falls decides the answer, never a half: the send began and the
/// account is at the node whole, or nothing was put because the send did not begin (`Closed`). A
/// close that ends the request of the put is a failure of the wire, which does not say whether the
/// node took the account: the account is one blob, so it is there whole or not at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_close_during_the_gate_puts_the_account_whole_or_not_at_all() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let existing = Device::start(&address, &roles).await;
    let mut new = NewSide::publish(&address).await;
    let started = existing.handle.link_offer(new.code_text()).await.unwrap();
    existing
        .handle
        .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
        .await
        .unwrap();
    let sending = existing.handle.link_send(started.offer(), password());
    TokioTimer.sleep(Duration::from_millis(100)).await;

    let (sent, closed) = tokio::join!(sending, existing.handle.close());

    closed.unwrap();
    let arrived = new.linking.poll().await.unwrap();
    match sent {
        Ok(_) => assert_eq!(arrived, Watch::Accepted, "the account is at the node"),
        Err(HandleError::Closed) => assert_eq!(arrived, Watch::Waiting, "nothing was put"),
        Err(HandleError::Send(SendError::Linking(LinkingError::Transport(_)))) => {
            assert!(
                matches!(arrived, Watch::Waiting | Watch::Accepted),
                "the node took the one blob or it did not: {arrived:?}"
            );
        }
        Err(other) => panic!("neither sent nor closed: {other:?}"),
    }
}
