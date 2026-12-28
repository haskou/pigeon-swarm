// SPDX-License-Identifier: AGPL-3.0-only
//! Three stored rows of one contact device, and the loop over the queue of a device: each loop of
//! a resend gives the thread back between two rows, touches no row once the handle closes, and
//! does each row once when the next open runs it. The loops over the kept texts and over the
//! copies awaiting their acknowledgement are tested beside their code, on the same scene.

use std::{
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    outbox::{
        MessageId,
        inbox_read::OwnMailboxes,
        state::{DeliveryState, Trigger},
    },
    registration::network_ids,
};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_list::RemoteDevice, mothers, registration_id::RegistrationId,
    session::record::SessionRecordAddress,
};
use pigeon_platform::clock::ManualClock;

use crate::{
    closing::tests::{already_requested, counted_after_each_poll},
    contact_card::CardNodes,
    directory::DirectoryClient,
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, send::reseal::ResealPass},
    port::NodeConnector,
    profile::{Keep, Profile, Recipients, SentRow, UseOfNetwork, environment::ProfileEnvironment},
    scripted::MemoryDirectory,
    test_network::network,
    test_profile_net::{ADDRESS_ONE, ADDRESS_TWO},
    test_support::{mesh::Mesh, seed, signing},
};

const PASSWORD: &str = "stored rows test password";

/// How many rows of each kind a scene plants.
pub(in crate::messenger::send) const ROWS: usize = 3;

/// The numbers of the copies a scene plants.
const NUMBERS: [u8; ROWS] = [1, 2, 3];

type MeshInbox<'a> = Receiver<'a, <Mesh as NodeConnector>::Own, <Mesh as NodeConnector>::Outbound>;

/// A profile that accepted a contact of one device, on a clock the test moves.
pub(in crate::messenger::send) struct Rows {
    directory: tempfile::TempDir,
    clock: ManualClock,
    pub(in crate::messenger::send) profile: Profile,
    pub(in crate::messenger::send) device: RemoteDevice,
}

/// The connections of a pass over the rows of a scene: no loop here asks them anything.
pub(in crate::messenger::send) struct PassNode {
    directory: DirectoryClient<MemoryDirectory>,
    nodes: CardNodes<'static>,
    used: UseOfNetwork,
    mailboxes: OwnMailboxes,
}

impl PassNode {
    pub(in crate::messenger::send) fn new() -> Self {
        Self {
            directory: DirectoryClient::new(MemoryDirectory::default()),
            nodes: CardNodes::of(&[ADDRESS_TWO]).unwrap(),
            used: UseOfNetwork::not_asked_for_tests(b"public"),
            mailboxes: OwnMailboxes::unread(b"public"),
        }
    }

    pub(in crate::messenger::send) const fn pass(&mut self) -> ResealPass<'_, MemoryDirectory> {
        ResealPass {
            directory: &mut self.directory,
            nodes: &self.nodes,
            used: &self.used,
            mailboxes: &self.mailboxes,
        }
    }
}

fn id_of(number: u8) -> MessageId {
    MessageId::from_bytes([number; 16])
}

impl Rows {
    pub(in crate::messenger::send) fn new() -> Self {
        let clock = ManualClock::at(UNIX_EPOCH + Duration::from_hours(500_000));
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create_as_device_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            mothers::provisioning_a(),
            SdkDeviceId::from_crypto(DeviceId::new(1).unwrap()),
            &ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock()),
        )
        .unwrap();
        let public = network(b"public");
        profile
            .create(
                &SdkNetworkId::from_proto(public.clone()),
                &clock.wall_clock(),
            )
            .unwrap();
        crate::profile::test_mailboxes::register_at_the_test_node(&profile, &public);
        let contact = Account::for_device(
            seed::from_provisioning(mothers::provisioning_b()).unwrap(),
            DeviceId::new(1).unwrap(),
            RegistrationId::generate(),
        );
        let records = signing::first_records(
            &contact,
            &DeviceAuthKey::generate_for_tests().unwrap(),
            network_ids(&[b"public".to_vec()]).unwrap(),
            &clock.wall_clock(),
        )
        .unwrap();
        let account = contact.account_id().unwrap();
        let stored = profile
            .accept_contact_crypto(&account, &records.identity_doc, &records.device_list)
            .unwrap();
        profile.add_correspondent_crypto(&account).unwrap();
        Self {
            directory,
            clock,
            device: stored.active_holders().remove(0),
            profile,
        }
    }

    /// The scene after the profile was closed and opened again: the next loops run on the file.
    pub(in crate::messenger::send) fn reopened(self) -> Self {
        let Self {
            directory,
            clock,
            profile,
            device,
        } = self;
        drop(profile);
        let profile = Profile::open_existing_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock()),
        )
        .unwrap();
        Self {
            directory,
            clock,
            profile,
            device,
        }
    }

    pub(in crate::messenger::send) fn account(&self) -> &AccountId {
        self.device.account_id()
    }

    pub(in crate::messenger::send) fn address(&self) -> SessionRecordAddress {
        SessionRecordAddress::of(&self.device).unwrap()
    }

    pub(in crate::messenger::send) fn messenger(&self) -> Messenger<'_, Mesh> {
        Messenger::new(
            Mesh::default(),
            &self.profile,
            Arc::new(self.clock.wall_clock()),
        )
        .unwrap()
    }

    pub(in crate::messenger::send) async fn inbox(&self) -> MeshInbox<'_> {
        let mesh: Mesh = Mesh::default();
        let nodes = (
            mesh.connect_own(&crate::NetworkId::public(), ADDRESS_ONE)
                .await
                .unwrap(),
            mesh.connect_outbound(crate::port::NetworkEntry::public(), ADDRESS_TWO)
                .await
                .unwrap(),
        );
        let mailbox = self
            .profile
            .load(&SdkNetworkId::from_proto(network(b"public")))
            .unwrap()
            .unwrap();
        let account = Arc::new(self.profile.device_account().unwrap());
        Receiver::over_for_tests(&self.profile, account, nodes, mailbox, None)
    }

    /// Keeps the text of [`ROWS`] sends for the device.
    pub(in crate::messenger::send) fn keep_texts(&self) {
        let sent_ms = self.profile.outbox_now().unwrap() * 1_000;
        for number in NUMBERS {
            let kept = self
                .profile
                .keep_pending(
                    self.account(),
                    &Recipients::Every,
                    &Keep {
                        text: &[number],
                        row: &SentRow::at(sent_ms),
                        used: &self.profile.use_for_tests(b"public"),
                    },
                )
                .unwrap();
            assert!(kept.is_ok(), "the gate of the contact is open");
        }
    }

    /// Queues [`ROWS`] copies for the device now.
    fn queue_copies(&self) {
        let now = self.profile.outbox_now().unwrap();
        for number in NUMBERS {
            self.profile
                .plant_queued_copy_for_tests(&self.device, id_of(number), now);
        }
    }

    /// Queues [`ROWS`] copies that a node takes at once; no history row holds their text.
    pub(in crate::messenger::send) fn send_copies(&self) -> [MessageId; ROWS] {
        self.queue_copies();
        NUMBERS.map(|number| {
            self.profile
                .end_queued_copy(&self.device, &id_of(number), Trigger::NodeAccepted)
                .unwrap();
            id_of(number)
        })
    }

    pub(in crate::messenger::send) fn pass_the_age_limit(&self) {
        self.clock.advance(self.profile.outbox_settings().max_age());
        self.clock.advance(Duration::from_secs(1));
    }

    /// The ids of the kept texts of the device, in their order.
    pub(in crate::messenger::send) fn kept_ids(&self) -> Vec<MessageId> {
        let kept = self.profile.pending_copies(&self.address()).unwrap();
        kept.iter().map(|copy| *copy.id()).collect()
    }

    /// How many kept texts the device has.
    pub(in crate::messenger::send) fn kept(&self) -> usize {
        self.kept_ids().len()
    }

    /// How many of the copies a scene plants ended: dropped or failed.
    pub(in crate::messenger::send) fn ended(&self) -> usize {
        NUMBERS
            .iter()
            .filter(|number| {
                matches!(
                    self.profile.copy_state(&id_of(**number)).unwrap(),
                    Some(DeliveryState::Dropped(_) | DeliveryState::Failed(_))
                )
            })
            .count()
    }
}

/// Three queued copies past their age limit.
fn aged() -> Rows {
    let rows = Rows::new();
    rows.queue_copies();
    rows.pass_the_age_limit();
    rows
}

#[tokio::test]
async fn the_flush_of_a_queue_gives_the_thread_back_between_two_copies() {
    let rows = aged();
    let messenger = rows.messenger();
    let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());

    let counts = counted_after_each_poll(
        messenger.flush_address(&mut inbox, &mut node.pass(), &rows.device),
        || rows.ended(),
    );

    // The last poll finds the queue empty.
    assert_eq!(counts, [1, 2, 3, 3]);
}

#[tokio::test]
async fn the_flush_of_a_queue_touches_no_copy_once_a_close_was_requested() {
    let rows = aged();
    {
        let messenger = rows.messenger().ending_at(already_requested());
        let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());

        let flushed = messenger
            .flush_address(&mut inbox, &mut node.pass(), &rows.device)
            .await
            .unwrap();

        assert_eq!(flushed.still_queued, 1);
        assert_eq!(rows.ended(), 0);
    }

    let rows = rows.reopened();
    for left in [ROWS, 0] {
        let messenger = rows.messenger();
        let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());
        let before = rows.ended();
        messenger
            .flush_address(&mut inbox, &mut node.pass(), &rows.device)
            .await
            .unwrap();
        assert_eq!(rows.ended() - before, left, "each once after the reopen");
    }
}
