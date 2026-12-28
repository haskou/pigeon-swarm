// SPDX-License-Identifier: AGPL-3.0-only
//! One test per operation of the root key handle: what the operation seals
//! opens through its matching load, a value sealed under another root key is
//! refused, and a rotation runs its closure in the transaction of the step.

use std::{
    num::NonZeroU64,
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    prekey_batch::generate_one_time_prekeys,
    prekeys::{
        PrivatePrekeys, RETIRED_STATIC_PREKEY_GRACE, generate_static_prekeys_with_registration_id,
    },
    random::uniform::UniformUse,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_key_protection::handle::mailbox::FIRST_REGISTRATION_VERSION;
use pigeon_platform::clock::FixedClock;
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::{
    database::Database,
    error::{MailboxError, StoreError},
    network_end::{NetworkEnd, WhenRevocationWaits, end_network_in},
    own_mailboxes::is_resting,
    received_grants::{GrantOutcome, SenderDeviceAddress},
};

use crate::support::{self, Profile, Tier, device, registration, seed};

const PREKEY_RECORD: &str = "prekeys.private.v1";

fn clock() -> FixedClock {
    FixedClock::at(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

fn prekeys(one_time: usize) -> PrivatePrekeys {
    let identity = seed().identity().unwrap();
    let (_, mut set) = generate_static_prekeys_with_registration_id(
        &identity,
        device(1),
        registration(7),
        &clock(),
    )
    .unwrap();
    let (_, secrets) = generate_one_time_prekeys(one_time, &|_| false).unwrap();
    set.add_one_time_prekeys(secrets).unwrap();
    set
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}

fn profile() -> Profile {
    support::create(Tier::PasswordOnly)
}

fn network() -> NetworkId {
    NetworkId::new(b"public".to_vec()).unwrap()
}

fn sender() -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}", "a".repeat(64), "b".repeat(64))).unwrap()
}

fn grant_for(mailbox_id: MailboxId, version: u64) -> ReceivedWriteGrant {
    let network = network();
    let id = network.as_bytes();
    let mut record = vec![1, u8::try_from(id.len()).unwrap()];
    record.extend_from_slice(id);
    record.extend_from_slice(mailbox_id.as_bytes());
    record.extend_from_slice(&[0x5a; 32]);
    record.extend_from_slice(&version.to_be_bytes());
    let node = b"node of the grantor";
    record.push(u8::try_from(node.len()).unwrap());
    record.extend_from_slice(node);
    WriteGrant::parse(&record).unwrap()
}

fn a_mailbox_id(profile: &Profile) -> MailboxId {
    let (mailbox_key, _) = profile.opened.key.generate_mailbox_keys(&clock()).unwrap();
    mailbox_key.public_key().unwrap().mailbox_id()
}

#[test]
fn kept_prekeys_open_through_private_prekeys_and_not_under_another_root_key() {
    let profile = profile();
    let other = profile_other();
    let set = prekeys(3);
    assert!(
        profile
            .opened
            .key
            .private_prekeys(profile.database(), registration(7), device(1))
            .unwrap()
            .is_none()
    );

    profile
        .database()
        .transaction(|transaction| profile.opened.key.keep_prekeys_in(transaction, &set))
        .unwrap();

    let loaded = profile
        .opened
        .key
        .private_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();
    assert_eq!(
        sorted(loaded.one_time_prekey_ids()),
        sorted(set.one_time_prekey_ids())
    );
    assert!(
        other
            .opened
            .key
            .private_prekeys(profile.database(), registration(7), device(1))
            .is_err()
    );
}

fn profile_other() -> Profile {
    support::create(Tier::PasswordOnly)
}

#[test]
fn sealed_prekeys_return_the_bytes_the_record_holds() {
    let profile = profile();
    let set = prekeys(2);
    profile
        .database()
        .transaction(|transaction| profile.opened.key.keep_prekeys_in(transaction, &set))
        .unwrap();

    let held = profile
        .opened
        .key
        .sealed_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();

    assert_eq!(
        *held.sealed,
        profile
            .database()
            .get(PREKEY_RECORD)
            .unwrap()
            .unwrap()
            .to_vec()
    );
    assert_eq!(
        sorted(held.prekeys.one_time_prekey_ids()),
        sorted(set.one_time_prekey_ids())
    );
    assert!(
        profile_other()
            .opened
            .key
            .sealed_prekeys(profile.database(), registration(7), device(1))
            .is_err()
    );
}

#[test]
fn replace_prekeys_swaps_the_set_it_expects_and_refuses_a_stale_seal() {
    let profile = profile();
    let key = &profile.opened.key;
    let set = prekeys(3);
    profile
        .database()
        .transaction(|transaction| key.keep_prekeys_in(transaction, &set))
        .unwrap();
    let held = key
        .sealed_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();
    let mut smaller = held.prekeys;
    let spent = smaller.one_time_prekey_ids()[0];
    assert!(smaller.remove_one_time_prekey(spent));

    key.replace_prekeys(
        profile.database(),
        registration(7),
        device(1),
        &held.sealed,
        &smaller,
    )
    .unwrap();

    let after = key
        .private_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();
    assert!(!after.one_time_prekey_ids().contains(&spent));
    assert_eq!(after.one_time_prekey_ids().len(), 2);
    assert!(
        key.replace_prekeys(
            profile.database(),
            registration(7),
            device(1),
            &held.sealed,
            &smaller,
        )
        .is_err(),
        "the seal it expected is gone"
    );
}

#[test]
fn replace_prekeys_in_swaps_inside_the_transaction_of_the_caller() {
    let profile = profile();
    let key = &profile.opened.key;
    let set = prekeys(3);
    profile
        .database()
        .transaction(|transaction| key.keep_prekeys_in(transaction, &set))
        .unwrap();
    let held = key
        .sealed_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();
    let mut smaller = held.prekeys;
    let spent = smaller.one_time_prekey_ids()[1];
    assert!(smaller.remove_one_time_prekey(spent));

    let failed = profile.database().transaction(|transaction| {
        key.replace_prekeys_in(
            transaction,
            registration(7),
            device(1),
            &held.sealed,
            &smaller,
        )?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });
    assert!(failed.is_err());
    assert_eq!(
        key.private_prekeys(profile.database(), registration(7), device(1))
            .unwrap()
            .unwrap()
            .one_time_prekey_ids()
            .len(),
        3,
        "a failing transaction leaves the set as it was"
    );

    profile
        .database()
        .transaction(|transaction| {
            key.replace_prekeys_in(
                transaction,
                registration(7),
                device(1),
                &held.sealed,
                &smaller,
            )
        })
        .unwrap();
    let after = key
        .private_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();
    assert!(!after.one_time_prekey_ids().contains(&spent));
}

#[test]
fn drop_retired_prekeys_wipes_the_pair_only_after_its_grace() {
    let profile = profile();
    let key = &profile.opened.key;
    let identity = seed().identity().unwrap();
    let mut set = prekeys(2);
    let rotated_at = UNIX_EPOCH + Duration::from_hours(475_000);
    set.rotate_static_prekeys(&identity, &FixedClock::at(rotated_at))
        .unwrap();
    let confirmed_at = rotated_at + Duration::from_secs(100);
    assert_eq!(set.stamp_retired(&FixedClock::at(confirmed_at)), Ok(true));
    profile
        .database()
        .transaction(|transaction| key.keep_prekeys_in(transaction, &set))
        .unwrap();

    let early = key
        .drop_retired_prekeys(
            profile.database(),
            registration(7),
            device(1),
            &FixedClock::at(confirmed_at),
        )
        .unwrap();
    let late = key
        .drop_retired_prekeys(
            profile.database(),
            registration(7),
            device(1),
            &FixedClock::at(confirmed_at + RETIRED_STATIC_PREKEY_GRACE + Duration::from_secs(1)),
        )
        .unwrap();

    assert!(early.is_none(), "nothing is wiped before the grace is over");
    assert!(late.is_some(), "the retired pair goes after its grace");
}

#[test]
fn a_stored_grant_loads_back_for_its_sender_and_not_under_another_root_key() {
    let profile = profile();
    let key = &profile.opened.key;
    let mailbox_id = a_mailbox_id(&profile);
    assert!(
        key.received_grant(profile.database(), &sender(), &network())
            .unwrap()
            .is_none()
    );

    let outcome = key
        .store_received_grant(
            profile.database(),
            &sender(),
            &grant_for(mailbox_id, 3),
            &|_, _| false,
        )
        .unwrap();

    assert_eq!(outcome, GrantOutcome::Stored);
    let loaded = key
        .received_grant(profile.database(), &sender(), &network())
        .unwrap()
        .unwrap();
    assert_eq!(loaded.mailbox_id(), &mailbox_id);
    assert_eq!(loaded.registration_version(), 3);
    assert!(
        profile_other()
            .opened
            .key
            .received_grant(profile.database(), &sender(), &network())
            .is_err()
    );
}

#[test]
fn store_received_grant_in_stores_inside_the_transaction_of_the_caller() {
    let profile = profile();
    let key = &profile.opened.key;
    let mailbox_id = a_mailbox_id(&profile);

    let failed = profile.database().transaction(|transaction| {
        key.store_received_grant_in(
            transaction,
            &sender(),
            &grant_for(mailbox_id, 2),
            &|_, _| false,
        )?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });
    assert!(failed.is_err());
    assert!(
        key.received_grant(profile.database(), &sender(), &network())
            .unwrap()
            .is_none(),
        "a failing transaction stores no grant"
    );

    let outcome = profile
        .database()
        .transaction(|transaction| {
            key.store_received_grant_in(
                transaction,
                &sender(),
                &grant_for(mailbox_id, 2),
                &|_, _| false,
            )
        })
        .unwrap();
    assert_eq!(outcome, GrantOutcome::Stored);
    assert_eq!(
        key.received_grant(profile.database(), &sender(), &network())
            .unwrap()
            .unwrap()
            .registration_version(),
        2
    );
}

#[test]
fn a_mailbox_created_for_a_network_loads_back_at_the_first_version() {
    let profile = profile();
    let key = &profile.opened.key;
    assert!(
        key.load_mailbox(profile.database(), &network())
            .unwrap()
            .is_none()
    );

    let created = key
        .create_mailbox(profile.database(), &network(), &clock())
        .unwrap();

    assert_eq!(created.registration_version(), FIRST_REGISTRATION_VERSION);
    assert_eq!(FIRST_REGISTRATION_VERSION, 1);
    let loaded = key
        .load_mailbox(profile.database(), &network())
        .unwrap()
        .unwrap();
    assert_eq!(loaded.mailbox_id(), created.mailbox_id());
    let again = key
        .create_mailbox(profile.database(), &network(), &clock())
        .unwrap();
    assert_eq!(
        again.mailbox_id(),
        created.mailbox_id(),
        "a second creation returns the mailbox the first one made"
    );
    assert!(
        profile_other()
            .opened
            .key
            .load_mailbox(profile.database(), &network())
            .is_err()
    );
}

#[test]
fn create_mailbox_with_keys_stores_the_keys_it_is_given_at_the_given_version() {
    let profile = profile();
    let key = &profile.opened.key;
    let (mailbox_key, write_key) = key.generate_mailbox_keys(&clock()).unwrap();
    let expected = mailbox_key.public_key().unwrap().mailbox_id();

    let id = key
        .create_mailbox_with_keys(profile.database(), &network(), &mailbox_key, &write_key, 5)
        .unwrap();

    assert_eq!(id, expected);
    let loaded = key
        .load_mailbox(profile.database(), &network())
        .unwrap()
        .unwrap();
    assert_eq!(loaded.registration_version(), 5);
    assert_eq!(loaded.mailbox_id(), expected);
    assert_eq!(
        loaded.write_key().public_key().unwrap(),
        write_key.public_key().unwrap()
    );
}

#[test]
fn a_rotation_moves_the_mailbox_one_version_and_runs_its_closure_in_the_same_transaction() {
    let profile = profile();
    let key = &profile.opened.key;
    let mailbox = key
        .create_mailbox(profile.database(), &network(), &clock())
        .unwrap();
    let mut seen = None;

    let rotated = key
        .rotate_mailbox_with(
            profile.database(),
            &mailbox,
            &clock(),
            |transaction, advance| {
                seen = Some((advance.previous_version(), advance.version()));
                transaction
                    .put_if_absent("rotation.marker", b"in the same transaction")
                    .map(drop)
            },
        )
        .unwrap();

    assert_eq!(seen, Some((1, 2)));
    assert_eq!(rotated.registration_version(), 2);
    assert_eq!(rotated.mailbox_id(), mailbox.mailbox_id());
    assert_ne!(
        rotated.write_key().public_key().unwrap(),
        mailbox.write_key().public_key().unwrap()
    );
    assert_eq!(
        profile
            .database()
            .get("rotation.marker")
            .unwrap()
            .unwrap()
            .to_vec(),
        b"in the same transaction"
    );
}

#[test]
fn a_failing_closure_leaves_the_mailbox_and_the_database_as_they_were() {
    let profile = profile();
    let key = &profile.opened.key;
    let mailbox = key
        .create_mailbox(profile.database(), &network(), &clock())
        .unwrap();

    let failed =
        key.rotate_mailbox_with(profile.database(), &mailbox, &clock(), |transaction, _| {
            transaction.put_if_absent("rotation.marker", b"never stored")?;
            Err(StoreError::StorageMissingOrPresent)
        });

    assert!(matches!(failed, Err(StoreError::StorageMissingOrPresent)));
    let after = key
        .load_mailbox(profile.database(), &network())
        .unwrap()
        .unwrap();
    assert_eq!(after.registration_version(), 1);
    assert_eq!(
        after.write_key().public_key().unwrap(),
        mailbox.write_key().public_key().unwrap()
    );
    assert!(profile.database().get("rotation.marker").unwrap().is_none());
}

#[test]
fn a_rotation_of_a_mailbox_that_moved_is_refused() {
    let profile = profile();
    let key = &profile.opened.key;
    let mailbox = key
        .create_mailbox(profile.database(), &network(), &clock())
        .unwrap();
    key.rotate_mailbox_with(profile.database(), &mailbox, &clock(), |_, _| Ok(()))
        .unwrap();

    let stale = key.rotate_mailbox_with(profile.database(), &mailbox, &clock(), |_, _| Ok(()));

    assert!(matches!(
        stale,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}

/// Ends the use of the network of these tests on the device of `profile`.
fn end_network(profile: &Profile) {
    let ended = profile.database().transaction(|transaction| {
        end_network_in(
            transaction,
            &OutboxSettings::default(),
            &network(),
            WhenRevocationWaits::Refuse,
            1_700_000_000,
        )
    });
    assert!(matches!(ended, Ok(NetworkEnd::Ended(_))));
}

#[test]
fn a_new_use_wakes_the_same_mailbox_with_a_new_write_key_and_runs_its_closure_in_the_transaction() {
    let profile = profile();
    let key = &profile.opened.key;
    let mailbox = key
        .create_mailbox(profile.database(), &network(), &clock())
        .unwrap();
    end_network(&profile);
    assert!(matches!(
        key.create_mailbox(profile.database(), &network(), &clock()),
        Err(StoreError::Mailbox(MailboxError::NetworkNotInUse))
    ));

    let woken = key.wake_mailbox_with::<StoreError>(
        profile.database(),
        &network(),
        &clock(),
        |transaction| {
            transaction
                .put_if_absent("wake.marker", b"in the same transaction")
                .map(drop)
        },
    );

    assert_eq!(woken, Ok(Some(2)));
    let loaded = key
        .load_mailbox(profile.database(), &network())
        .unwrap()
        .unwrap();
    assert_eq!(loaded.mailbox_id(), mailbox.mailbox_id());
    assert_eq!(loaded.registration_version(), 2);
    assert_ne!(
        loaded.write_key().public_key().unwrap(),
        mailbox.write_key().public_key().unwrap()
    );
    assert!(profile.database().get("wake.marker").unwrap().is_some());

    // Nothing rests any more, so the closure does not run.
    let again = key.wake_mailbox_with(profile.database(), &network(), &clock(), |_| {
        Err(StoreError::StorageMissingOrPresent)
    });
    assert_eq!(again, Ok(None));
}

#[test]
fn a_failing_closure_leaves_the_mailbox_at_rest() {
    let profile = profile();
    let key = &profile.opened.key;
    key.create_mailbox(profile.database(), &network(), &clock())
        .unwrap();
    end_network(&profile);

    let failed = key.wake_mailbox_with(profile.database(), &network(), &clock(), |_| {
        Err(StoreError::StorageMissingOrPresent)
    });

    assert_eq!(failed, Err(StoreError::StorageMissingOrPresent));
    assert!(is_resting(profile.database(), &network()).unwrap());
    assert!(
        key.load_mailbox(profile.database(), &network())
            .unwrap()
            .is_none()
    );
}

#[test]
fn generated_keys_are_new_each_time_and_a_write_key_matches_no_mailbox_key() {
    let profile = profile();
    let key = &profile.opened.key;

    let (mailbox_a, write_a) = key.generate_mailbox_keys(&clock()).unwrap();
    let (mailbox_b, write_b) = key.generate_mailbox_keys(&clock()).unwrap();
    let write_c = key.generate_write_key(&clock()).unwrap();

    assert_ne!(
        mailbox_a.public_key().unwrap(),
        mailbox_b.public_key().unwrap()
    );
    assert_ne!(write_a.public_key().unwrap(), write_b.public_key().unwrap());
    assert_ne!(write_a.public_key().unwrap(), write_c.public_key().unwrap());
}

#[test]
fn a_sealed_mailbox_opens_under_its_root_key_advances_and_opens_again() {
    let profile = profile();
    let key = &profile.opened.key;
    let (mailbox_key, write_key) = key.generate_mailbox_keys(&clock()).unwrap();
    let mailbox_id = mailbox_key.public_key().unwrap().mailbox_id();

    let sealed = key.seal_mailbox(&mailbox_key, &write_key, 4).unwrap();

    assert_eq!(sealed.version(), 4);
    assert_eq!(sealed.mailbox_id(), mailbox_id);
    let opened = key.open_sealed(&sealed, &network()).unwrap();
    assert_eq!(opened.registration_version(), 4);
    assert_eq!(opened.mailbox_id(), mailbox_id);
    assert!(sealed.is(&opened));
    assert_eq!(
        opened.write_key().public_key().unwrap(),
        write_key.public_key().unwrap()
    );

    let next_write = key.generate_write_key(&clock()).unwrap();
    let advanced = key.advance_sealed(&sealed, &next_write).unwrap();
    assert_eq!(advanced.version(), 5);
    assert_eq!(advanced.mailbox_id(), mailbox_id);
    assert!(!advanced.is(&opened), "the version moved");
    let reopened = key.open_sealed(&advanced, &network()).unwrap();
    assert_eq!(
        reopened.write_key().public_key().unwrap(),
        next_write.public_key().unwrap()
    );
}

#[test]
fn a_sealed_mailbox_does_not_open_under_another_root_key() {
    let profile = profile();
    let key = &profile.opened.key;
    let (mailbox_key, write_key) = key.generate_mailbox_keys(&clock()).unwrap();
    let sealed = key.seal_mailbox(&mailbox_key, &write_key, 1).unwrap();

    let refused = profile_other().opened.key.open_sealed(&sealed, &network());

    assert!(matches!(
        refused,
        Err(StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen))
    ));
}

#[test]
fn a_sealed_mailbox_advances_only_with_a_new_write_key_and_not_past_the_last_version() {
    let profile = profile();
    let key = &profile.opened.key;
    let (mailbox_key, write_key) = key.generate_mailbox_keys(&clock()).unwrap();
    let sealed = key.seal_mailbox(&mailbox_key, &write_key, 1).unwrap();
    let last = key
        .seal_mailbox(&mailbox_key, &write_key, u64::MAX)
        .unwrap();
    let new_key = key.generate_write_key(&clock()).unwrap();

    assert!(matches!(
        key.advance_sealed(&sealed, &write_key),
        Err(StoreError::Mailbox(MailboxError::OwnMailboxWriteKeyNotNew))
    ));
    assert!(matches!(
        key.advance_sealed(&last, &new_key),
        Err(StoreError::Mailbox(
            MailboxError::OwnMailboxVersionExhausted
        ))
    ));
}

#[test]
fn a_draw_stays_below_its_bound_and_varies() {
    let profile = profile();
    let key = &profile.opened.key;
    let bound = NonZeroU64::new(1 << 40).unwrap();

    let draws: Vec<u64> = (0..8)
        .map(|_| {
            key.uniform_below(UniformUse::RotationDelay, bound, &clock())
                .unwrap()
        })
        .collect();

    assert!(draws.iter().all(|draw| *draw < bound.get()));
    assert!(draws.windows(2).any(|pair| pair[0] != pair[1]), "{draws:?}");
    assert_eq!(
        key.uniform_below(
            UniformUse::RecheckNode,
            NonZeroU64::new(1).unwrap(),
            &clock()
        )
        .unwrap(),
        0
    );
}

#[test]
fn a_device_state_created_loads_back_and_opens_only_under_its_root_key() {
    let profile = profile();
    let key = &profile.opened.key;

    let created = key.load_or_create_device_state(profile.database()).unwrap();
    let again = key.load_or_create_device_state(profile.database()).unwrap();

    assert_eq!(created.registration_id(), again.registration_id());
    assert_eq!(created.public_key().unwrap(), again.public_key().unwrap());
    assert!(
        profile_other()
            .opened
            .key
            .load_or_create_device_state(profile.database())
            .is_err()
    );
}

#[test]
fn a_new_device_state_is_stored_with_the_key_and_the_registration_id_it_is_given() {
    let profile = profile();
    let key = &profile.opened.key;
    let device_key = DeviceAuthKey::generate_for_tests().unwrap();

    let stored = key
        .store_new_device_state(profile.database(), &device_key, registration(9))
        .unwrap();

    assert_eq!(stored.registration_id(), registration(9));
    let loaded = key.load_or_create_device_state(profile.database()).unwrap();
    assert_eq!(loaded.registration_id(), registration(9));
    assert_eq!(
        loaded.public_key().unwrap(),
        device_key.public_key().unwrap()
    );
}

#[test]
fn a_scratch_database_key_opens_a_database_of_its_own() {
    let profile = profile();
    let (database_key, _wrapped) = profile.opened.key.scratch_database_key_for_tests().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scratch.db");

    let database = Database::create(&path, &database_key).unwrap();
    database.put("a", b"b").unwrap();

    assert_eq!(database.get("a").unwrap().unwrap().to_vec(), b"b");
}

#[test]
fn the_prekeys_kept_for_a_test_are_read_back_under_the_same_key() {
    let profile = profile();
    let set = prekeys(2);

    profile
        .opened
        .key
        .keep_prekeys_for_tests(profile.database(), &set)
        .unwrap();

    let loaded = profile
        .opened
        .key
        .private_prekeys(profile.database(), registration(7), device(1))
        .unwrap()
        .unwrap();
    assert_eq!(
        sorted(loaded.one_time_prekey_ids()),
        sorted(set.one_time_prekey_ids())
    );
}
