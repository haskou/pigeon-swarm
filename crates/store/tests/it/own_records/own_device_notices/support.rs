// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures of the own-device notice tests: record names, the owner with its real identity keys, and the observed sets.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::seed::Seed;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::own_device_notices::{ChangeId, commit_in, load_observed_set};
use std::cell::RefCell;

/// The names the store keeps the records under; pinned here so a rename is
/// a visible format change.
pub(crate) const OBSERVED_SET_RECORD: &str = "own.observed_set.v1";
pub(crate) const NOTICES_RECORD: &str = "own.device_list_notices.v1";
pub(crate) const ANCHOR_RECORD: &str = "own.observation_anchor.v1";
/// A local time, for display only.
pub(crate) const RAISED_AT: u64 = 1_700_000_000;

/// Commits `transition` in a transaction of its own: the store has no such
/// writer (the SDK commits a transition with its rotation join), so these
/// tests open the transaction themselves.
pub(crate) fn commit(
    database: &Database,
    transition: &ObservedTransition,
    raised_at_unix_seconds: u64,
) -> Result<Option<ChangeId>, StoreError> {
    database.transaction(|transaction| commit_in(transaction, transition, raised_at_unix_seconds))
}

/// The owner's account (real identity keys from a test seed), this device's
/// own key and the anchor of its last baseline.
pub(crate) struct Owner {
    pub(crate) identity: IdentityPrivateKey,
    pub(crate) identity_pq: IdentityPqKey,
    pub(crate) own: DeviceAuthPublicKey,
    pub(crate) anchor: RefCell<Option<OwnDeviceAnchor>>,
}

impl Owner {
    pub(crate) fn new() -> Self {
        let seed = Seed::from_provisioning(
            b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
        )
        .expect("canonical test seed");
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
            own: new_key(),
            anchor: RefCell::new(None),
        }
    }

    pub(crate) fn keys(&self) -> AccountKeys {
        RecordSigner::new(&self.identity, &self.identity_pq)
            .expect("signer")
            .keys()
            .clone()
    }

    pub(crate) fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        RecordSigner::new(&self.identity, &self.identity_pq)
            .expect("signer")
            .device_list(version, devices, &[])
            .expect("signed")
    }

    pub(crate) fn verified(&self, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(&self.list(version, devices), &self.keys(), None)
            .expect("verifies")
    }

    /// The account creation baseline of `devices` (T empty).
    pub(crate) fn baseline(&self, devices: &DeviceSet) -> ObservedTransition {
        let transition =
            ObservedTransition::account_creation(&self.verified(1, devices), &self.own)
                .expect("baseline");
        self.anchor.replace(Some(transition.anchor().clone()));
        transition
    }

    /// The recovery baseline of `devices` (T = its revoked keys larger than
    /// the own key).
    pub(crate) fn recovered(&self, devices: &DeviceSet) -> ObservedTransition {
        let transition =
            ObservedTransition::recovery(&self.verified(1, devices), &self.own).expect("baseline");
        self.anchor.replace(Some(transition.anchor().clone()));
        transition
    }

    pub(crate) fn anchor(&self) -> OwnDeviceAnchor {
        self.anchor.borrow().clone().expect("a baseline was taken")
    }

    pub(crate) fn observe(
        &self,
        version: u64,
        devices: &DeviceSet,
        observed: &ObservedSet,
    ) -> ObservedTransition {
        ObservedTransition::observe_received(
            &self.list(version, devices),
            &self.keys(),
            observed,
            &self.anchor(),
        )
        .expect("observed")
    }

    pub(crate) fn account_set(&self, database: &pigeon_store::database::Database) -> ObservedSet {
        load_observed_set(database, self.keys().account_id()).expect("loads")
    }
}

pub(crate) fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public")
}

pub(crate) fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// A set built by the owner's own operations: each `(id, key, revoked)` is
/// added and, if revoked, revoked at once.
pub(crate) fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key, revoked) in entries {
        set.add(id(*number), *key).expect("free id");
        if *revoked {
            set.revoke(key).expect("listed");
        }
    }
    set
}
