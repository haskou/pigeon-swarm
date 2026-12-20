// SPDX-License-Identifier: AGPL-3.0-only
//! What a new device publishes about itself (spec §3.1, §3.2; flow F01): its
//! first `IdentityDoc`, its first `DeviceList`, its device bundle and batches
//! of one-time prekeys.
//!
//! Pure construction: the records are built and signed from values the caller
//! holds, and nothing is sent. The wire order a node accepts them in (ADR 0014
//! section 2.4: the `IdentityDoc`, then the `DeviceList` that lists the device,
//! then the bundle, then the prekeys) is the caller's.
//!
//! The rules of the prekey upkeep that follows are pure modules beside it:
//! [`resign`] (the numbers of a re-sign and the signed counter), [`retired`]
//! (the retired one-time keys), [`custody`] (the custody ledger),
//! [`rotation_record`] (the record of the last static rotation) and [`window`]
//! (the one test of a window of seconds).

use pigeon_crypto::{
    clock::Clock,
    creation::CreationWitness,
    device_auth::DeviceAuthKey,
    identity_records::RecordSigner,
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{PrivateOneTimePrekeys, PrivatePrekeys},
};
use pigeon_proto::{
    directory::{DeviceBundle, OneTimePrekey, PrekeyBatch},
    identity_records::NetworkId,
};

use crate::{
    account::{Account, BatchSigner},
    error::CoreError,
    recovery::{RecoveryBundle, recovery_bundle},
};

pub mod custody;
pub mod resign;
pub mod retired;
pub mod room;
pub mod rotation_record;
pub mod window;

pub use room::{HeldPrekeysOverCap, PublicationRoom};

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

/// The first records of `account` as the device whose authentication key is
/// `device_key`, listing `networks`: the way a test plays a device that has just
/// been created. The product signs the first records once, at account creation,
/// with the witness that the confirmation of the seed makes; this twin makes the
/// witness of `account` itself, serves the tests of other crates and is absent
/// from a product build.
///
/// # Errors
/// As [`first_records`].
#[cfg(any(test, feature = "test-support"))]
pub fn first_records_for_tests(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
) -> Result<FirstRecords, CoreError> {
    let creation = CreationWitness::for_tests(&account.identity()?.public_key()?);
    first_records(account, device_key, networks, clock, creation)
}

/// Builds and signs the first records of `account` as the device whose
/// authentication key is `device_key`, listing `networks` in the
/// `IdentityDoc`. `creation` is the witness of the confirmed seed: it is spent
/// by the first `DeviceList`, so one creation signs one set of first records
/// (ADR 0028 section 2.5).
///
/// # Errors
/// [`CoreError`] when a key cannot be derived, `creation` is the witness of
/// another account, a record breaks a structural rule (for example too many
/// networks) or a library refuses to sign.
pub fn first_records(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
    creation: CreationWitness,
) -> Result<FirstRecords, CoreError> {
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    let identity_doc = signer.identity_doc(FIRST_VERSION, networks, None)?;

    let device_list =
        signer.first_device_list(creation, account.device_id(), &device_key.public_key()?)?;

    let RecoveryBundle {
        device_bundle,
        private_prekeys,
    } = recovery_bundle(&account.signing_device(device_key)?, FIRST_VERSION, clock)?;
    Ok(FirstRecords {
        identity_doc,
        device_list,
        device_bundle,
        private_prekeys,
    })
}

/// Makes the one-time prekeys that `room` was checked for, adds their private halves to
/// `private`, and signs the public halves as batch number `sequence` for the node whose peer
/// id bytes are `node_peer_id`. The batch verifies at that node only (ADR 0014
/// section 2.6). See [`draw_one_time_prekeys`] for the draw of the ids.
///
/// # Errors
/// As [`draw_one_time_prekeys`] and [`sign_drawn_one_time_prekeys`].
pub fn one_time_prekey_batch(
    signer: &BatchSigner<'_>,
    private: &mut PrivatePrekeys,
    node_peer_id: &[u8],
    sequence: u64,
    room: PublicationRoom,
    is_used: &dyn Fn(u32) -> bool,
) -> Result<PrekeyBatch, CoreError> {
    let drawn = draw_one_time_prekeys(room, &[], is_used)?;
    sign_drawn_one_time_prekeys(signer, private, node_peer_id, sequence, drawn)
}

/// One-time prekeys that were drawn and claimed but not signed yet: the public
/// halves that a batch will carry and the private halves to keep. A batch is
/// bound to the node it is signed for ([`sign_drawn_batch`]), so drawing, which
/// writes to the store once per id, can run before the connection to the node is
/// opened, and only the signature after it. No `Debug`, `Clone` or `Serialize`:
/// the private halves are secrets.
pub struct DrawnPrekeys {
    /// The public halves of keys the device already holds, which the batch carries first.
    kept: Vec<OneTimePrekey>,
    fresh: Vec<OneTimePrekey>,
    secrets: PrivateOneTimePrekeys,
}

/// Draws the new keys `room` was made for, for a batch that will carry them behind the public
/// halves `again` of keys the device already holds: no key is drawn for those and no private
/// half is made for them, and no id of `again` is drawn again, whatever `is_used` answers for
/// it.
///
/// `is_used` answers `true` for every one-time prekey id the device still holds or has
/// published; no id for which it does is drawn (ADR 0014 section 2.6 rule 4). The caller reads
/// it from the profile's store (`pigeon_store::prekey_ids::UsedPrekeyIds`), because `core` has
/// no storage. The room is spent here: this is the only way to draw keys, so the cap check of
/// [`PublicationRoom`] stands before every batch.
///
/// # Errors
/// [`CoreError::Directory`] for more keys than one batch holds or no unused id to draw.
pub fn draw_one_time_prekeys(
    room: PublicationRoom,
    again: &[OneTimePrekey],
    is_used: &dyn Fn(u32) -> bool,
) -> Result<DrawnPrekeys, CoreError> {
    let count = room.spend();
    // The kept ids are checked first, so no id of `again` is drawn again and
    // the caller's predicate is never asked (nor made to claim) for one of
    // them.
    let (fresh, secrets) = generate_one_time_prekeys(count, &|id| {
        again.iter().any(|kept| kept.id == id) || is_used(id)
    })?;
    Ok(DrawnPrekeys {
        kept: again.to_vec(),
        fresh,
        secrets,
    })
}

/// Signs `drawn` as batch number `sequence` for the node whose peer id bytes are
/// `node_peer_id`, behind the public halves that [`draw_one_time_prekeys`] was given as
/// `again`, and returns the batch with the private halves of the new keys only. The batch verifies at
/// that node only (ADR 0014 section 2.6).
///
/// # Errors
/// [`CoreError::Directory`] for more keys than one batch holds (the kept and the drawn keys
/// together), a node peer id that is empty or over 255 bytes, or a library that refuses to
/// sign.
pub fn sign_drawn_batch(
    signer: &BatchSigner<'_>,
    node_peer_id: &[u8],
    sequence: u64,
    drawn: DrawnPrekeys,
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), CoreError> {
    let batch = sign_prekey_batch(
        signer.device_key,
        node_peer_id,
        PrekeyBatchContent {
            account_id: signer.account_id,
            device_id: signer.device_id,
            sequence,
            one_time_prekeys: [drawn.kept.as_slice(), &drawn.fresh].concat(),
        },
    )?;
    Ok((batch, drawn.secrets))
}

/// [`sign_drawn_batch`] for a first batch: the private halves of `drawn` are added to
/// `private` and the batch is returned.
///
/// # Errors
/// As [`sign_drawn_batch`]; [`CoreError::Crypto`] when the keys would take `private` above its
/// cap or repeat a held id (`private` is then unchanged).
pub fn sign_drawn_one_time_prekeys(
    signer: &BatchSigner<'_>,
    private: &mut PrivatePrekeys,
    node_peer_id: &[u8],
    sequence: u64,
    drawn: DrawnPrekeys,
) -> Result<PrekeyBatch, CoreError> {
    let (batch, secrets) = sign_drawn_batch(signer, node_peer_id, sequence, drawn)?;
    private.add_one_time_prekeys(secrets)?;
    Ok(batch)
}

/// The one construction of a signed batch of one-time prekeys in one step: [`draw_one_time_prekeys`]
/// and [`sign_drawn_batch`] in a row, for a caller that is already connected to the node. A
/// caller that is not draws first, connects and signs after.
///
/// # Errors
/// [`CoreError::Directory`] for more keys than one batch holds (`again` and
/// the room together), a node peer id that is empty or over 255 bytes, no
/// unused id to draw, or a library that refuses to sign.
pub fn signed_batch(
    signer: &BatchSigner<'_>,
    node_peer_id: &[u8],
    sequence: u64,
    again: &[OneTimePrekey],
    room: PublicationRoom,
    is_used: &dyn Fn(u32) -> bool,
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), CoreError> {
    let drawn = draw_one_time_prekeys(room, again, is_used)?;
    sign_drawn_batch(signer, node_peer_id, sequence, drawn)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use pigeon_crypto::{
        device_bundle::VerifiedDeviceBundle,
        error::{CryptoError, DirectoryError, RecordError},
        identity_records::{
            device_list::{FIRST_LIST_VERSION, RemoteDevice, VerifiedDeviceList},
            identity_doc::VerifiedIdentityDoc,
        },
        prekey_batch::VerifiedPrekeyBatch,
        prekeys::{MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID},
        registration_id::RegistrationId,
    };

    use super::*;

    const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const OTHER_SEED: &[u8; 64] =
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
    const NODE_PEER_ID: &[u8] = b"a node peer id";

    /// The room of a device that holds no keys yet.
    fn room(count: usize) -> PublicationRoom {
        PublicationRoom::check(0, count).unwrap()
    }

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
        let records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();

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

    /// The first list the core signs is the first version of the crypto crate's
    /// first list: one constant on each side, equal.
    #[test]
    fn the_first_list_version_is_the_core_first_version() {
        assert_eq!(FIRST_VERSION, FIRST_LIST_VERSION);
    }

    /// A witness of another account signs no first records: the first list is
    /// refused with `WrongAccount`, and the same inputs with the witness of the
    /// account itself sign.
    #[test]
    fn a_witness_of_another_account_signs_no_first_records() {
        let account = account();
        let other = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let witness_of = |owner: &Account| {
            CreationWitness::for_tests(&owner.identity().unwrap().public_key().unwrap())
        };
        let refused = first_records(
            &account,
            &device_key,
            networks(),
            &TestClock,
            witness_of(&other),
        );
        assert!(matches!(
            refused,
            Err(CoreError::Record(RecordError::WrongAccount))
        ));
        let signed = first_records(
            &account,
            &device_key,
            networks(),
            &TestClock,
            witness_of(&account),
        );
        assert!(signed.is_ok());
    }

    #[test]
    fn the_test_constructor_returns_the_records_of_the_product_one() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        let doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().unwrap(),
            None,
            None,
        )
        .unwrap();
        let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
        let device = list.active_device(account.device_id()).unwrap();
        assert_eq!(*device.key(), device_key.public_key().unwrap());
    }

    #[test]
    fn the_bundle_carries_the_registration_id_of_the_device() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        assert_eq!(
            records.device_bundle.registration_id,
            account.registration_id().get()
        );
    }

    #[test]
    fn a_prekey_batch_verifies_at_its_node_and_holds_the_requested_keys() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        let batch = one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            room(7),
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
    fn a_signed_batch_carries_the_kept_keys_first_and_makes_secrets_for_the_new_ones_only() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        let signer = account.batch_signer(&device_key).unwrap();
        let (first, _) = signed_batch(&signer, NODE_PEER_ID, FIRST_VERSION, &[], room(3), &|_| {
            false
        })
        .unwrap();
        let kept_ids: Vec<u32> = first.one_time_prekeys.iter().map(|key| key.id).collect();

        let (second, secrets) = signed_batch(
            &signer,
            NODE_PEER_ID,
            FIRST_VERSION + 1,
            &first.one_time_prekeys,
            room(2),
            &|id| kept_ids.contains(&id),
        )
        .unwrap();

        let ids: Vec<u32> = second.one_time_prekeys.iter().map(|key| key.id).collect();
        assert_eq!(ids.len(), 5);
        assert_eq!(ids[..3], kept_ids[..], "the kept keys come first, in order");
        assert_eq!(second.sequence, FIRST_VERSION + 1);
        records
            .private_prekeys
            .add_one_time_prekeys(secrets)
            .unwrap();
        let mut held = records.private_prekeys.one_time_prekey_ids();
        held.sort_unstable();
        let mut new_ids = ids[3..].to_vec();
        new_ids.sort_unstable();
        assert_eq!(
            held, new_ids,
            "a secret exists for each new key and no other"
        );
        let device = verified_device(&records, &account);
        VerifiedPrekeyBatch::verify_signature(&second, NODE_PEER_ID, &device).unwrap();
    }

    #[test]
    fn no_new_key_takes_an_id_of_the_kept_keys_even_when_the_predicate_misses_it() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let signer = account.batch_signer(&device_key).unwrap();
        let (first, _) = signed_batch(&signer, NODE_PEER_ID, FIRST_VERSION, &[], room(50), &|_| {
            false
        })
        .unwrap();
        let kept_ids: Vec<u32> = first.one_time_prekeys.iter().map(|key| key.id).collect();

        // The predicate does not know the kept ids: the draw still keeps clear
        // of them.
        let (second, _) = signed_batch(
            &signer,
            NODE_PEER_ID,
            FIRST_VERSION + 1,
            &first.one_time_prekeys,
            room(50),
            &|_| false,
        )
        .unwrap();

        let fresh: Vec<u32> = second.one_time_prekeys[50..]
            .iter()
            .map(|key| key.id)
            .collect();
        assert_eq!(fresh.len(), 50);
        assert!(fresh.iter().all(|id| !kept_ids.contains(id)));
    }

    #[test]
    fn a_predicate_that_refuses_every_id_leaves_no_id_to_draw_whatever_is_kept() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let signer = account.batch_signer(&device_key).unwrap();
        let (first, _) = signed_batch(&signer, NODE_PEER_ID, FIRST_VERSION, &[], room(1), &|_| {
            false
        })
        .unwrap();

        let result = signed_batch(
            &signer,
            NODE_PEER_ID,
            FIRST_VERSION + 1,
            &first.one_time_prekeys,
            room(1),
            &|_| true,
        );

        assert!(
            matches!(
                result,
                Err(CoreError::Directory(DirectoryError::PrekeyIdsExhausted))
            ),
            "the kept ids are not a way round the predicate"
        );
    }

    #[test]
    fn a_batch_is_signed_for_the_account_and_device_of_its_signer() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut private = first_records_for_tests(&account, &device_key, networks(), &TestClock)
            .unwrap()
            .private_prekeys;
        let account_id = account.account_id().unwrap();
        let signer = BatchSigner::new(&account_id, &device_key, account.device_id());

        let batch =
            one_time_prekey_batch(&signer, &mut private, NODE_PEER_ID, 4, room(1), &|_| false)
                .unwrap();

        assert_eq!(batch.account_id, *account_id.as_bytes());
        assert_eq!(batch.device_id, account.device_id().get());
        assert_eq!(batch.sequence, 4);
    }

    #[test]
    fn keys_drawn_before_the_node_is_known_are_signed_for_the_node_given_at_signing() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        let asked = std::cell::Cell::new(0_usize);

        let drawn = draw_one_time_prekeys(room(4), &[], &|_| {
            asked.set(asked.get() + 1);
            false
        })
        .unwrap();
        let asked_at_draw = asked.get();
        let batch = sign_drawn_one_time_prekeys(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            drawn,
        )
        .unwrap();

        assert!(asked_at_draw >= 4, "the ids were asked for at the draw");
        assert_eq!(asked.get(), asked_at_draw, "signing asks no id again");
        assert_eq!(batch.one_time_prekeys.len(), 4);
        assert_eq!(records.private_prekeys.one_time_prekey_ids().len(), 4);
        let device = verified_device(&records, &account);
        VerifiedPrekeyBatch::verify_signature(&batch, NODE_PEER_ID, &device).unwrap();
        assert!(VerifiedPrekeyBatch::verify_signature(&batch, b"another node", &device).is_err());
    }

    #[test]
    fn a_prekey_batch_does_not_verify_at_another_node() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        let batch = one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            room(1),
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
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        // The lower half of the id range is used. A predicate that was ignored
        // would put a full batch of 100 ids all in the upper half with odds
        // 2^-100, so one id in the lower half fails this test.
        let half = MAX_PREKEY_ID / 2;
        let batch = one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            room(100),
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
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        let result = one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            room(1),
            &|_| true,
        );
        assert!(matches!(
            result,
            Err(CoreError::Directory(DirectoryError::PrekeyIdsExhausted))
        ));
    }

    #[test]
    fn a_batch_over_the_held_cap_is_refused_and_the_held_keys_are_unchanged() {
        let account = account();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records =
            first_records_for_tests(&account, &device_key, networks(), &TestClock).unwrap();
        one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            room(MAX_HELD_ONE_TIME_PREKEYS),
            &|_| false,
        )
        .unwrap();
        let held = records.private_prekeys.one_time_prekey_ids();

        let result = one_time_prekey_batch(
            &account.batch_signer(&device_key).unwrap(),
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION + 1,
            room(1),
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
