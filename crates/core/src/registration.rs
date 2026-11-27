// SPDX-License-Identifier: AGPL-3.0-only
//! What a new device publishes about itself (spec §3.1, §3.2; flow F01): its
//! first `IdentityDoc`, its first `DeviceList`, its device bundle and batches
//! of one-time prekeys.
//!
//! Pure construction: the records are built and signed from values the caller
//! holds, and nothing is sent. The wire order a node accepts them in (ADR 0014
//! section 2.4: the `IdentityDoc`, then the `DeviceList` that lists the device,
//! then the bundle, then the prekeys) is the caller's.

use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    identity_records::{RecordSigner, device_list::DeviceSet},
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};
use pigeon_proto::{
    directory::{DeviceBundle, PrekeyBatch},
    identity_records::NetworkId,
};

use crate::{account::Account, error::CoreError};

/// The version of the first record of every kind and the first batch sequence
/// of a node (ADR 0014 section 2.9: strictly above the floor, which starts at
/// zero).
pub const FIRST_VERSION: u64 = 1;

/// Everything a new device publishes once, signed, and the private halves
/// that go with it. No `Debug`, `Clone` or `Serialize`: the private prekeys
/// are secrets.
pub struct FirstRecords {
    /// The signed `IdentityDoc`, version [`FIRST_VERSION`].
    pub identity_doc: Vec<u8>,
    /// The signed `DeviceList`, version [`FIRST_VERSION`], listing only this
    /// device as active.
    pub device_list: Vec<u8>,
    /// The device bundle (signed prekey, Kyber prekey, registration id),
    /// signed by the device authentication key, version [`FIRST_VERSION`].
    pub device_bundle: DeviceBundle,
    /// The private halves of the bundle's prekeys, to keep until a first
    /// message is accepted.
    pub private_prekeys: PrivatePrekeys,
}

/// Parses network ids given as raw bytes (1 to 255 bytes each).
///
/// # Errors
/// [`CoreError::Record`] for an empty id or one over 255 bytes.
pub fn network_ids(raw: &[Vec<u8>]) -> Result<Vec<NetworkId>, CoreError> {
    raw.iter()
        .map(|bytes| NetworkId::new(bytes.clone()).map_err(|error| CoreError::Record(error.into())))
        .collect()
}

/// Builds and signs the first records of `account` as the device whose
/// authentication key is `device_key`, listing `networks` in the
/// `IdentityDoc`.
///
/// # Errors
/// [`CoreError`] when a key cannot be derived, a record breaks a structural
/// rule (for example too many networks) or a library refuses to sign.
pub fn first_records(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
) -> Result<FirstRecords, CoreError> {
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    let identity_doc = signer.identity_doc(FIRST_VERSION, networks, None)?;

    let mut devices = DeviceSet::new();
    devices.add(account.device_id(), device_key.public_key()?)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the first list of a new account, one device, no revocation"
    )]
    let device_list = signer.device_list(FIRST_VERSION, &devices, &[])?;

    let (public_prekeys, private_prekeys) = generate_static_prekeys_with_registration_id(
        &identity,
        account.device_id(),
        account.registration_id(),
        clock,
    )?;
    let device_bundle =
        sign_device_bundle(device_key, signer.keys(), FIRST_VERSION, &public_prekeys)?;
    Ok(FirstRecords {
        identity_doc,
        device_list,
        device_bundle,
        private_prekeys,
    })
}

/// Makes `count` one-time prekeys, adds their private halves to `private`, and
/// signs the public halves as batch number `sequence` for the node whose peer
/// id bytes are `node_peer_id`. The batch verifies at that node only (ADR 0014
/// section 2.6).
///
/// `is_used` answers `true` for every one-time prekey id the device still holds
/// or has published; no id for which it does is drawn (ADR 0014 section 2.6
/// rule 4). The caller reads it from the profile's store
/// (`pigeon_store::prekey_ids::UsedPrekeyIds`), because `core` has no storage.
///
/// # Errors
/// [`CoreError::Directory`] for more keys than one batch holds, a node peer id
/// that is empty or over 255 bytes, or a library that refuses to sign;
/// [`CoreError::Crypto`] when the keys would take `private` above its cap or
/// repeat a held id (`private` is then unchanged).
pub fn one_time_prekey_batch(
    account: &Account,
    device_key: &DeviceAuthKey,
    private: &mut PrivatePrekeys,
    node_peer_id: &[u8],
    sequence: u64,
    count: usize,
    is_used: &dyn Fn(u32) -> bool,
) -> Result<PrekeyBatch, CoreError> {
    let account_id = account.account_id()?;
    let (one_time_prekeys, secrets) = generate_one_time_prekeys(count, is_used)?;
    let batch = sign_prekey_batch(
        device_key,
        node_peer_id,
        PrekeyBatchContent {
            account_id: &account_id,
            device_id: account.device_id(),
            sequence,
            one_time_prekeys,
        },
    )?;
    private.add_one_time_prekeys(secrets)?;
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use pigeon_crypto::{
        device_bundle::VerifiedDeviceBundle,
        error::{CryptoError, DirectoryError},
        identity_records::{
            device_list::{RemoteDevice, VerifiedDeviceList},
            identity_doc::VerifiedIdentityDoc,
        },
        prekey_batch::VerifiedPrekeyBatch,
        prekeys::{MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID},
        registration_id::RegistrationId,
    };

    use super::*;

    const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const NODE_PEER_ID: &[u8] = b"a node peer id";

    struct TestClock;

    impl Clock for TestClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_hours(500_000)
        }
    }

    fn account() -> Account {
        Account::from_seed_bytes(SEED, RegistrationId::generate()).unwrap()
    }

    /// The device of `account` as a node verifies it from the published records.
    fn verified_device(records: &FirstRecords, account: &Account) -> RemoteDevice {
        let doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().unwrap(),
            None,
            None,
        )
        .unwrap();
        let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
        list.active_device(account.device_id()).unwrap()
    }

    fn networks() -> Vec<NetworkId> {
        network_ids(&[b"public".to_vec()]).unwrap()
    }

    #[test]
    fn the_first_records_verify_under_the_keys_of_the_account() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let records = first_records(&account, &device_key, networks(), &TestClock).unwrap();

        let account_id = account.account_id().unwrap();
        let doc =
            VerifiedIdentityDoc::verify(&records.identity_doc, &account_id, None, None).unwrap();
        assert_eq!(doc.network_ids(), networks().as_slice());
        let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
        assert_eq!(list.version(), FIRST_VERSION);
        let device = list.active_device(account.device_id()).unwrap();
        assert_eq!(*device.key(), device_key.public_key().unwrap());
        VerifiedDeviceBundle::verify(&records.device_bundle, doc.keys(), &device).unwrap();
    }

    #[test]
    fn the_bundle_carries_the_registration_id_of_the_device() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        assert_eq!(
            records.device_bundle.registration_id,
            account.registration_id().get()
        );
    }

    #[test]
    fn a_prekey_batch_verifies_at_its_node_and_holds_the_requested_keys() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        let batch = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            7,
            &|_| false,
        )
        .unwrap();

        let device = verified_device(&records, &account);
        let signed = VerifiedPrekeyBatch::verify_signature(&batch, NODE_PEER_ID, &device).unwrap();
        assert_eq!(
            signed.check_key_forms().unwrap().one_time_prekeys().len(),
            7
        );
    }

    #[test]
    fn a_prekey_batch_does_not_verify_at_another_node() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        let batch = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            1,
            &|_| false,
        )
        .unwrap();
        let device = verified_device(&records, &account);
        assert!(VerifiedPrekeyBatch::verify_signature(&batch, b"another node", &device).is_err());
    }

    #[test]
    fn a_prekey_batch_never_carries_an_id_the_device_marked_as_used() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        // The lower half of the id range is used. A predicate that was ignored
        // would put a full batch of 100 ids all in the upper half with odds
        // 2^-100, so one id in the lower half fails this test.
        let half = MAX_PREKEY_ID / 2;
        let batch = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            100,
            &|id| id <= half,
        )
        .unwrap();

        let device = verified_device(&records, &account);
        let verified = VerifiedPrekeyBatch::verify_signature(&batch, NODE_PEER_ID, &device)
            .unwrap()
            .check_key_forms()
            .unwrap();
        assert_eq!(verified.one_time_prekeys().len(), 100);
        assert!(verified.one_time_prekeys().iter().all(|key| key.id > half));
    }

    #[test]
    fn a_device_whose_free_ids_cannot_be_found_gets_no_batch_instead_of_a_reused_id() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        let result = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            1,
            &|_| true,
        );
        assert!(matches!(
            result,
            Err(CoreError::Directory(DirectoryError::PrekeyIdsExhausted))
        ));
    }

    #[test]
    fn more_keys_than_one_batch_holds_are_refused() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        let result = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            101,
            &|_| false,
        );
        assert!(matches!(result, Err(CoreError::Directory(_))));
    }

    #[test]
    fn a_batch_over_the_held_cap_is_refused_and_the_held_keys_are_unchanged() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = first_records(&account, &device_key, networks(), &TestClock).unwrap();
        one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            MAX_HELD_ONE_TIME_PREKEYS,
            &|_| false,
        )
        .unwrap();
        let held = records.private_prekeys.one_time_prekey_ids();

        let result = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION + 1,
            1,
            &|id| held.contains(&id),
        );

        assert!(matches!(
            result,
            Err(CoreError::Crypto(CryptoError::TooManyOneTimePrekeys))
        ));
        assert_eq!(records.private_prekeys.one_time_prekey_ids(), held);
    }

    #[test]
    fn an_empty_network_id_is_refused() {
        assert!(matches!(
            network_ids(&[Vec::new()]),
            Err(CoreError::Record(_))
        ));
    }
}
