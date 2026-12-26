// SPDX-License-Identifier: AGPL-3.0-only
//! The account of the unit tests that need real records: the keys of a shared test seed and the
//! records they sign, as `RecordSigner` signs them (`XEdDSA` and ML-DSA-87). A [`TestAccount`] holds no
//! profile; the methods that keep records take the profile of the test.

use pigeon_core::registration::network_ids;
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthKey,
    identity::IdentityPrivateKey,
    identity_pq::IdentityPqKey,
    identity_records::{
        AccountKeys, RecordSigner,
        device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList},
    },
    mothers,
};

use super::{seed, signing};
use crate::{identity, profile::Profile};

/// The network the identity document of a [`TestAccount`] lists, unless the test names others
/// ([`TestAccount::in_networks`]).
pub(crate) const NETWORK: &[u8] = b"public";

/// The keys of a test account of the shared mothers of `pigeon-crypto`, and its signed identity
/// document.
pub(crate) struct TestAccount {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
    /// The signed `IdentityDoc`, made once: a second signature at one version is a fork the keep
    /// refuses.
    identity_doc: Vec<u8>,
}

impl TestAccount {
    /// The account of the seed `provisioning_a`, with its identity document at version 1.
    pub(crate) fn provisioning_a() -> Self {
        Self::of(mothers::provisioning_a())
    }

    /// The account of the seed `provisioning`, with its identity document at version 1.
    pub(crate) fn of(provisioning: &[u8; 64]) -> Self {
        Self::in_networks(provisioning, &[NETWORK])
    }

    /// As [`TestAccount::of`], with an identity document that lists `networks`.
    pub(crate) fn in_networks(provisioning: &[u8; 64], networks: &[&[u8]]) -> Self {
        let seed = seed::from_provisioning(provisioning).expect("the seed is canonical");
        let (identity, identity_pq) = (
            seed.identity().expect("the identity key"),
            seed.identity_pq().expect("the post-quantum identity key"),
        );
        let identity_doc = RecordSigner::new(&identity, &identity_pq)
            .expect("the signer")
            .identity_doc(
                1,
                network_ids(&networks.iter().map(|id| id.to_vec()).collect::<Vec<_>>())
                    .expect("the networks"),
                None,
            )
            .expect("the identity document is signed");
        Self {
            identity,
            identity_pq,
            identity_doc,
        }
    }

    pub(crate) fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).expect("the signer")
    }

    pub(crate) fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    pub(crate) fn account_id(&self) -> AccountId {
        *self.signer().keys().account_id()
    }

    pub(crate) fn identity_doc(&self) -> Vec<u8> {
        self.identity_doc.clone()
    }

    /// The signed bytes of a `DeviceList` at `version` with `devices`.
    pub(crate) fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        signing::device_list(&self.signer(), version, devices).expect("the list is signed")
    }

    /// Devices 1 and 2 of the account, each with a key of its own, as a verified list shows them.
    pub(crate) fn two_devices(&self) -> (RemoteDevice, RemoteDevice) {
        let ids = (seed::device_id(1), seed::device_id(2));
        let mut devices = DeviceSet::new();
        for id in [ids.0, ids.1] {
            let key = DeviceAuthKey::generate_for_tests().expect("a device key");
            devices
                .add(id, key.public_key().expect("the public half"))
                .expect("the device is added");
        }
        let list = VerifiedDeviceList::verify(&self.list(2, &devices), &self.keys(), None)
            .expect("the list verifies");
        (
            list.active_device(ids.0).expect("device 1 is active"),
            list.active_device(ids.1).expect("device 2 is active"),
        )
    }

    /// The signed bytes of a `DeviceList` at `version` with the checkpoint `(floor, count)` and
    /// chosen `added_at` values (spec section 3.10.4 point 7).
    pub(crate) fn checkpoint_list(
        &self,
        version: u64,
        floor: u64,
        compacted_count: u32,
        entries: &[signing::CheckpointEntry],
    ) -> Vec<u8> {
        signing::checkpoint_list(
            &self.identity,
            &self.identity_pq,
            version,
            floor,
            compacted_count,
            entries,
        )
    }

    /// The devices of the first list: the device of `profile` alone.
    pub(crate) fn first_devices(profile: &Profile) -> DeviceSet {
        seed::first_devices(
            profile.device_id().to_crypto(),
            profile.signer().public_key().expect("the device key"),
        )
    }

    /// Account creation: keeps the identity document and the first list in `profile`, which
    /// writes the baseline.
    pub(crate) fn keep_first_records(&self, profile: &Profile) {
        let list = self.list(1, &Self::first_devices(profile));
        profile
            .keep_created_records_with(
                &self.account_id(),
                &self.identity_doc,
                &list,
                &identity::for_tests(),
                |_| Ok(()),
            )
            .expect("the first records are kept");
    }
}
