// SPDX-License-Identifier: AGPL-3.0-only
//! Real signed records for the tests of `/pigeon/directory/0`: accounts from
//! the canonical test seeds, device authentication keys from the operating
//! system, and the `pigeon-crypto` builders. No doubles, no fixed signatures.
#![allow(dead_code, reason = "each test binary uses a subset")]

use libp2p::PeerId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::intro_notify_proof::IntroNotifySubscribe;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mothers;
use pigeon_crypto::network_access_proof::AccessConnection;
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch,
};
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch, ProveAccess};
use pigeon_proto::mailbox_v1::notify::NotifySubscribe;
use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4), from the
/// shared test mothers of `pigeon-crypto`; strings, not accounts
/// anybody uses.
const SEED_ALICE: &[u8; 64] = mothers::provisioning_a();
const SEED_BOB: &[u8; 64] = mothers::provisioning_b();

/// The network of a connection that names none.
pub const SERVED_NETWORK: &str = "public";

/// A test account: the shared `mothers::Account` (it derefs to it: keys, ids, signer,
/// `doc`) plus the record builders this module needs.
pub struct Account {
    account: mothers::Account,
}

impl std::ops::Deref for Account {
    type Target = mothers::Account;

    fn deref(&self) -> &mothers::Account {
        &self.account
    }
}

impl Account {
    pub fn alice() -> Self {
        Self::of(SEED_ALICE)
    }

    pub fn bob() -> Self {
        Self::of(SEED_BOB)
    }

    fn of(seed: &[u8; 64]) -> Self {
        Self {
            account: mothers::Account::of(seed),
        }
    }

    /// The identity public key as it is serialized in a linking bundle: the
    /// type byte `0x05` and 32 bytes.
    pub fn identity_public_key_bytes(&self) -> [u8; 33] {
        self.signer().keys().identity_public_key().serialize()
    }

    /// A `DeviceList` of `version` that lists `device` as active.
    pub fn list(&self, version: u64, device: &Device) -> Vec<u8> {
        let mut set = DeviceSet::new();
        set.add(device.device_id(), device.public).unwrap();
        self.device_list(version, &set)
    }

    /// A `DeviceList` of `version` that lists every device of `devices` as active.
    pub fn list_of(&self, version: u64, devices: &[&Device]) -> Vec<u8> {
        let mut set = DeviceSet::new();
        for device in devices {
            set.add(device.device_id(), device.public).unwrap();
        }
        self.device_list(version, &set)
    }

    /// A `DeviceList` of `version` that lists `active` as active and revokes the
    /// keys of `revoked`. A newer list does not revoke a key by leaving it out:
    /// the join keeps it until a list says so (ADR 0014 section 2.4).
    pub fn list_revoking(&self, version: u64, active: &[&Device], revoked: &[&Device]) -> Vec<u8> {
        let mut set = DeviceSet::new();
        // A key is revoked once it is in the set; its id is free again after.
        for device in revoked {
            set.add(device.device_id(), device.public).unwrap();
            set.revoke(&device.public).unwrap();
        }
        for device in active {
            set.add(device.device_id(), device.public).unwrap();
        }
        self.device_list(version, &set)
    }

    /// The intro read proof that `device` (a device of this account) signs for
    /// `device_id`'s queue at the node `node`, for the challenge `nonce`. The
    /// device may be another one than the queue's, to test that the key matters.
    pub fn intro_read_proof(
        &self,
        device: &Device,
        queue_device_id: u8,
        node: &PeerId,
        nonce: &ChallengeNonce,
    ) -> [u8; 64] {
        let account = *self.signer().keys().account_id();
        *IntroReadProof::sign(
            &device.key,
            &node.to_bytes(),
            &account,
            DeviceId::new(queue_device_id).unwrap(),
            nonce,
        )
        .unwrap()
        .as_bytes()
    }

    /// The subscribe bytes of `/pigeon/intro-notify/1` that `device` signs for
    /// `queue_device_id`'s queue at the node `node`, for the stream nonce `nonce`.
    pub fn intro_notify_subscribe(
        &self,
        device: &Device,
        queue_device_id: u8,
        node: &PeerId,
        nonce: &ChallengeNonce,
    ) -> Vec<u8> {
        let account = *self.signer().keys().account_id();
        NotifySubscribe::Intro(
            IntroNotifySubscribe::sign(
                &device.key,
                &node.to_bytes(),
                &account,
                DeviceId::new(queue_device_id).unwrap(),
                nonce,
            )
            .unwrap()
            .to_wire(),
        )
        .encode()
    }

    /// The proof that `device` is one of this account, for `connection` and the challenge
    /// `nonce`. The device may be one of another account, to test that the key matters.
    pub fn access_proof(
        &self,
        device: &Device,
        connection: &AccessConnection<'_>,
        nonce: &ChallengeNonce,
    ) -> ProveAccess {
        let account = *self.signer().keys().account_id();
        connection
            .sign(&device.key, &account, device.device_id(), nonce)
            .unwrap()
    }

    /// A signed `DeviceBundle` of `device` with fresh real prekeys.
    pub fn bundle(&self, device: &Device, version: u64) -> DeviceBundle {
        let clock = ManualClock::at_unix_secs(1_800_000_000);
        let (public, _) = generate_static_prekeys_with_registration_id(
            self.account.identity(),
            device.device_id(),
            RegistrationId::generate(),
            &clock,
        )
        .unwrap();
        let bytes = sign_device_bundle(&device.key, self.signer().keys(), version, &public)
            .unwrap()
            .encode()
            .unwrap();
        DeviceBundle::decode(&bytes).unwrap()
    }

    /// A batch of `count` fresh one-time prekeys signed by `device` for the
    /// node `node`.
    pub fn batch(
        &self,
        node: &PeerId,
        device: &Device,
        sequence: u64,
        count: usize,
    ) -> PrekeyBatch {
        let keys = generate_one_time_prekeys(count, &|_| false).unwrap().0;
        let bytes = sign_prekey_batch(
            &device.key,
            &node.to_bytes(),
            PrekeyBatchContent {
                account_id: self.signer().keys().account_id(),
                device_id: device.device_id(),
                sequence,
                one_time_prekeys: keys,
            },
        )
        .unwrap()
        .encode()
        .unwrap();
        PrekeyBatch::decode(&bytes).unwrap()
    }
}

/// A device of an account: its number and its authentication key.
pub struct Device {
    pub id: u8,
    key: DeviceAuthKey,
    public: DeviceAuthPublicKey,
}

impl Device {
    pub fn new(id: u8) -> Self {
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let public = key.public_key().unwrap();
        Self { id, key, public }
    }

    fn device_id(&self) -> DeviceId {
        DeviceId::new(self.id).unwrap()
    }

    /// The public half of the device authentication key.
    pub fn public_key(&self) -> DeviceAuthPublicKey {
        self.public
    }

    /// The device key's `XEdDSA` signature over `domain || fields`, for a test
    /// that builds a signed statement itself.
    pub fn sign(&self, domain: SigningDomain<DeviceAuth>, fields: &[u8]) -> [u8; 64] {
        *self.key.sign_for_tests(domain, fields).unwrap().as_bytes()
    }
}
