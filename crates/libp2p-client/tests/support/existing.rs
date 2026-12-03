// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device of a linking, as the tests play it: the account of a
//! seed, its first device (a real profile on a file of its own, whose device key
//! signed the records) and the records that device signed. One copy for the
//! tests of both sides of the linking. A provisioning sealed from it binds with
//! the key of that profile and no other, so the profile the send runs on is
//! [`Existing::profile`], opened on that file for the one send and dropped
//! after it: the device holds no profile, and no file, between two steps.

use crate::support::ids::sdk_registration;
use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    DeviceAccount, Profile, UserAuthorization,
    directory::{DirectoryClient, ServedDeviceList},
    linking::OwnDevice,
    port::DirectoryConnector as _,
};

use super::{CONFIRMATION_PASSWORD, networks::PUBLIC_NETWORK, test_cost_environment};

/// The seed of the account the linking tests link.
pub const SEED_TEXT: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// The existing device: the account's seed, its first device (a real profile)
/// and the records its key signed.
pub struct Existing {
    /// The folder of the profile file, kept for as long as the device is used.
    folder: tempfile::TempDir,
    /// The public half of the device key the profile holds.
    public_key: DeviceAuthPublicKey,
    /// The seed the account is derived from: the test reads the served lists
    /// of the account as a holder of the seed with no profile does.
    pub seed_text: [u8; 64],
    pub account: Account,
    /// The same account as the handle the SDK operations take.
    pub handle: DeviceAccount,
    pub identity_doc: Vec<u8>,
    pub device_list: Vec<u8>,
    pub verified_doc: VerifiedIdentityDoc,
    pub verified_list: VerifiedDeviceList,
}

impl Existing {
    pub fn new() -> Self {
        Self::with_seed(SEED_TEXT)
    }

    /// The first device of the account of `seed_text`, with the records it
    /// signed.
    pub fn with_seed(seed_text: &[u8; 64]) -> Self {
        let registration_id = RegistrationId::generate();
        let account = Account::from_seed_bytes(seed_text, registration_id).unwrap();
        let handle =
            DeviceAccount::from_seed_bytes(seed_text, sdk_registration(registration_id)).unwrap();
        let folder = tempfile::tempdir().unwrap();
        let profile = open_profile(&folder, seed_text);
        let public_key = profile.device_key_for_test().public_key().unwrap();
        let networks = network_ids(&[PUBLIC_NETWORK.to_vec()]).unwrap();
        let records = super::first_records(
            &account,
            profile.device_key_for_test(),
            networks,
            &SystemClock,
        );
        let verified_doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().unwrap(),
            None,
            None,
        )
        .unwrap();
        let verified_list =
            VerifiedDeviceList::verify(&records.device_list, verified_doc.keys(), None).unwrap();
        drop(profile);
        Self {
            folder,
            public_key,
            seed_text: *seed_text,
            account,
            handle,
            identity_doc: records.identity_doc,
            device_list: records.device_list,
            verified_doc,
            verified_list,
        }
    }

    pub fn own(&self) -> OwnDevice<'_> {
        OwnDevice {
            account: &self.handle,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            verified_device_list: &self.verified_list,
        }
    }

    /// The profile of this device, the one whose key signed the records,
    /// opened on its file. Drop it before the next call: a profile holds its
    /// file.
    pub fn profile(&self) -> Profile {
        open_profile(&self.folder, &self.seed_text)
    }

    /// The password confirmation of this device's profile, for one send.
    pub fn authorization(&self) -> UserAuthorization {
        self.profile().authorize(CONFIRMATION_PASSWORD).unwrap()
    }

    pub fn public_key(&self) -> DeviceAuthPublicKey {
        self.public_key
    }

    /// The bytes of the account's `DeviceList` that `served` carries, read as
    /// a holder of the seed with no profile reads them (the exit of a
    /// recovery): this party has no observed set.
    pub fn list_bytes(&self, served: ServedDeviceList) -> Vec<u8> {
        served
            .for_recovery(&crate::support::test_seed::from_provisioning(&self.seed_text).unwrap())
            .unwrap()
    }

    /// The `DeviceList` the node at `address` serves for the account, as bytes.
    pub async fn served_list_at(&self, address: &str) -> Vec<u8> {
        let served =
            DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
                .fetch_device_list(*self.account.account_id().unwrap().as_bytes())
                .await
                .unwrap();
        self.list_bytes(served)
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

fn open_profile(folder: &tempfile::TempDir, seed_text: &[u8]) -> Profile {
    Profile::open_or_create_in(
        &folder.path().join("existing.db"),
        CONFIRMATION_PASSWORD,
        seed_text,
        &test_cost_environment(),
    )
    .unwrap()
}
