// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device of a linking, as the tests play it: the first device of a
//! new account, created and published the way F01 does, then opened again from
//! its file with the clocks of the test. One copy for the tests of both sides of
//! the linking. The profile stays open for as long as the device is used, so one
//! profile offers, sends, reads the reply and lists the new device, as in the
//! product.

use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_crypto::{
    clock::Clock, device::DeviceId, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::DeviceSet, local_protection::MonotonicClock,
    registration_id::RegistrationId,
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    AccountId, DeviceAccount, Profile, PublishRequest, SendError, VerifiedDeviceList,
    VerifiedIdentityDoc, VerifiedOwnList,
    directory::{DirectoryClient, ServedDeviceList},
    linking::{ConfirmedOffer, LinkingGuard, OwnLinking, ProvisioningReceipt},
    port::{DirectoryConnector as _, LinkingNode},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{
    CONFIRMATION_PASSWORD, another_account,
    displayed_seed::confirm_new_identity,
    ids::{lower_key, sdk_account, sdk_registration},
    mailboxes::register_at,
    networks::{PUBLIC_NETWORK, network},
    test_cost_environment,
};

/// The existing device: the account, its first device (a real profile) and the
/// records that device published.
pub struct Existing {
    /// The linking state of the profile.
    linking: OwnLinking,
    /// The profile and its folder. A profile is `Send` and not `Sync`; the mutex
    /// makes the device both.
    profile: tokio::sync::Mutex<Profile>,
    _folder: tempfile::TempDir,
    /// The public half of the device key the profile holds.
    public_key: DeviceAuthPublicKey,
    /// The seed the account is derived from.
    pub seed_text: String,
    pub account: Account,
    /// The same account as the handle the SDK operations take.
    pub handle: DeviceAccount,
    pub identity_doc: Vec<u8>,
    pub device_list: Vec<u8>,
    pub verified_doc: VerifiedIdentityDoc,
    pub verified_list: VerifiedDeviceList,
    kept_list: VerifiedOwnList,
}

impl Existing {
    /// The first device of a new account in the network `public`, published at
    /// the node at `address`. Its linking state reads `clock` and times the wait
    /// on `monotonic`.
    pub async fn published_at(
        address: &str,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let seed_text = seed.canonical;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("existing.db");
        let mut identity = confirmed
            .open_profile_in(&path, CONFIRMATION_PASSWORD, &test_cost_environment())
            .unwrap();
        identity
            .publish(
                &super::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![PUBLIC_NETWORK.to_vec()],
                    one_time_prekeys: 2,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_or_create_in(
            &path,
            CONFIRMATION_PASSWORD,
            seed_text.as_bytes(),
            &test_cost_environment().with_linking_clocks(clock, monotonic),
        )
        .unwrap();
        let registration_id = RegistrationId::generate();
        let account = Account::from_seed_bytes(seed_text.as_bytes(), registration_id).unwrap();
        let handle =
            DeviceAccount::from_seed_bytes(seed_text.as_bytes(), sdk_registration(registration_id))
                .unwrap();
        let records = profile
            .published_records(&sdk_account(&account))
            .unwrap()
            .unwrap();
        let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
        let (identity_doc, device_list) = (identity_doc.to_vec(), device_list.to_vec());
        Self {
            linking: profile.linking().clone(),
            public_key: lower_key(&profile.device_public_key().unwrap()),
            profile: tokio::sync::Mutex::new(profile),
            _folder: folder,
            seed_text,
            account,
            handle,
            identity_doc,
            device_list,
            verified_doc: records.identity_doc().clone(),
            verified_list: records.device_list(),
            kept_list: records.kept_list().clone(),
        }
    }

    /// The linking state of this device, for the duration of the guard.
    pub async fn lock(&self) -> LinkingGuard<'_> {
        self.linking.lock().await
    }

    /// The profile of this device, the one whose key signed the records.
    pub async fn profile(&self) -> tokio::sync::MutexGuard<'_, Profile> {
        self.profile.lock().await
    }

    /// E9: sends the provisioning of `offer`, with the password typed for it.
    /// The payload carries the grants the profile holds.
    pub async fn send<N: LinkingNode>(
        &self,
        offer: ConfirmedOffer<N>,
    ) -> Result<ProvisioningReceipt, SendError> {
        let profile = self.profile().await;
        let authorization = profile.authorize(CONFIRMATION_PASSWORD).unwrap();
        profile.send_linking(offer, authorization).await
    }

    /// A mailbox of this device in the network `public`, made now, registered at
    /// the node at `address` and recorded as registered there (the node its grant
    /// names). The profile holds its grant, so every later provisioning carries
    /// it.
    pub async fn registered_mailbox(&self, address: &str) -> OwnMailbox {
        let profile = self.profile().await;
        let mailbox = profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        register_at(&profile, &mailbox, address).await;
        profile.mark_registered_for_test(&mailbox, address).unwrap();
        mailbox
    }

    pub fn account_id(&self) -> AccountId {
        sdk_account(&self.account)
    }

    pub const fn public_key(&self) -> DeviceAuthPublicKey {
        self.public_key
    }

    /// The first list of the account as the form step four holds it.
    pub fn held_list(&self) -> VerifiedOwnList {
        self.kept_list.clone()
    }

    /// The `DeviceList` the node at `address` serves for the account, as bytes.
    pub async fn served_list_at(&self, address: &str) -> Vec<u8> {
        let served = DirectoryClient::new(
            super::connector()
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
                .await
                .unwrap(),
        )
        .fetch_device_list(*self.account_id().as_bytes())
        .await
        .unwrap();
        list_bytes(served)
    }

    /// A `DeviceList` at `version`, signed with the account's keys, which any
    /// device that holds the seed can do.
    pub fn signed_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        super::signed_device_list(&self.account, version, devices)
    }

    /// The list of device 1 (this device) and, when given, the new key at id 2:
    /// active, or revoked.
    pub fn list_with(&self, new_key: Option<(DeviceAuthPublicKey, bool)>) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(DeviceId::new(1).unwrap(), self.public_key())
            .unwrap();
        if let Some((key, revoked)) = new_key {
            devices.add(DeviceId::new(2).unwrap(), key).unwrap();
            if revoked {
                devices.revoke(&key).unwrap();
            }
        }
        devices
    }
}

/// The bytes of the `DeviceList` that `served` carries, read for an account that
/// has no device in the list: the reader has no observed set to keep.
pub fn list_bytes(served: ServedDeviceList) -> Vec<u8> {
    served.of_contact(another_account()).unwrap()
}
