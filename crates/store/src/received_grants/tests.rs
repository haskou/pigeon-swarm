// SPDX-License-Identifier: AGPL-3.0-only
//! The unit tests of the received grants: the text and the parts of a sender
//! address, the sender range of a delete, and the order of [`store`].
//!
//! The order of [`store`]: the held record is read and compared before any key
//! work (ADR 0021 section 2.5). The counter is the module's own
//! (`count_key_work`), reached only from these tests; the crypto underneath is
//! real (a real root key, real X25519, a real seal).

use std::cell::Cell;
use std::time::Duration;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::database_key::create_database_key;
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::*;

thread_local! {
    static PUBLIC_KEYS: Cell<usize> = const { Cell::new(0) };
    static SEALS: Cell<usize> = const { Cell::new(0) };
}

/// Called by `count_key_work`.
pub(super) fn count(work: KeyWork) {
    let counter = match work {
        KeyWork::PublicKey => &PUBLIC_KEYS,
        KeyWork::Seal => &SEALS,
    };
    counter.with(|count| count.set(count.get() + 1));
}

/// The derivations and seals made by `work`, counted from zero.
fn key_work_of<T>(work: impl FnOnce() -> T) -> (T, usize, usize) {
    PUBLIC_KEYS.with(|count| count.set(0));
    SEALS.with(|count| count.set(0));
    let result = work();
    (result, PUBLIC_KEYS.with(Cell::get), SEALS.with(Cell::get))
}

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A real Argon2id root key at the test cost and a database under it.
fn real_database(directory: &tempfile::TempDir) -> (RootKey, Database) {
    let password = Password::for_set("received grants unit test password").expect("password");
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stepping(Duration::from_millis(1)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: pigeon_crypto::kdf::cost::test_cost::policy(),
    };
    let root_key = create_password_only(&password, &environment)
        .expect("root key")
        .0;
    let (database_key, _) = create_database_key(&root_key).expect("database key");
    let database =
        Database::create(&directory.path().join("profile.db"), &database_key).expect("database");
    (root_key, database)
}

#[test]
fn an_address_built_from_its_parts_is_the_canonical_text_that_parse_reads() {
    let built = SenderDeviceAddress::from_parts(
        SenderAccountId([0xAB; 32]),
        SenderDeviceKeyHash([0x01; 32]),
    );

    assert_eq!(
        built.as_str(),
        format!("{}.{}", "ab".repeat(32), "01".repeat(32))
    );
    assert_eq!(SenderDeviceAddress::parse(built.as_str()).unwrap(), built);
}

#[test]
fn the_parts_of_an_address_are_the_account_and_the_key_hash_it_was_built_or_parsed_from() {
    let built = SenderDeviceAddress::from_parts(
        SenderAccountId([0xAB; 32]),
        SenderDeviceKeyHash([0x01; 32]),
    );
    let parsed =
        SenderDeviceAddress::parse(&format!("{}.{}", "ab".repeat(32), "01".repeat(32))).unwrap();

    for address in [built, parsed] {
        assert_eq!(address.account_part().0, [0xAB; 32]);
        assert_eq!(address.key_hash_part().0, [0x01; 32]);
    }
}

/// `true` when `$ty` implements `$bound`: a trait probe that compiles either way.
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        #[allow(dead_code)]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        impl<T: ?Sized> Otherwise for T {}
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(dead_code)]
        impl<T: ?Sized + $bound> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        <Probe<$ty>>::IMPLEMENTED
    }};
}

#[test]
fn the_parts_of_an_address_cannot_be_shown() {
    // They name an account and a device; only the address shows its first
    // four digits.
    assert!(!implements!(SenderAccountId: std::fmt::Debug));
    assert!(!implements!(SenderAccountId: std::fmt::Display));
    assert!(!implements!(SenderDeviceKeyHash: std::fmt::Debug));
    assert!(!implements!(SenderDeviceKeyHash: std::fmt::Display));
    assert!(!implements!(SenderDeviceAddress: std::fmt::Display));
}

fn sender() -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}", "a".repeat(64), "b".repeat(64))).expect("address")
}

#[test]
fn the_debug_text_of_an_address_shows_only_its_first_four_digits() {
    assert_eq!(format!("{:?}", sender()), "SenderDeviceAddress(aaaa..)");
}

/// A grant for the network `public`, read from a record with these fields,
/// as a grantee reads one (the layout of `pigeon_crypto::write_grant`).
fn grant(mailbox: u8, scalar: [u8; 32], version: u64) -> ReceivedWriteGrant {
    grant_in(b"public", (mailbox, scalar, version))
}

/// As [`grant`], for the network named `network`.
fn grant_in(network: &[u8], (mailbox, scalar, version): (u8, [u8; 32], u64)) -> ReceivedWriteGrant {
    let mut record = vec![
        1,
        u8::try_from(network.len()).expect("a short network name"),
    ];
    record.extend_from_slice(network);
    record.extend_from_slice(&[mailbox; 32]);
    record.extend_from_slice(&scalar);
    record.extend_from_slice(&version.to_be_bytes());
    WriteGrant::parse(&record).expect("a grant record")
}

const SCALAR: [u8; 32] = [0x5a; 32];
const OTHER_SCALAR: [u8; 32] = [0x6b; 32];

#[test]
fn a_lower_version_grant_is_ignored_before_any_key_work() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)).expect("stored");

    let (outcome, public_keys, seals) =
        key_work_of(|| store(&database, &root_key, &sender(), &grant(1, OTHER_SCALAR, 4)));

    assert_eq!(outcome, Ok(GrantOutcome::Ignored));
    assert_eq!((public_keys, seals), (0, 0));
}

#[test]
fn a_changed_mailbox_is_refused_before_any_key_work() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)).expect("stored");

    // A lower version of another mailbox is still another mailbox: the
    // mailbox rule comes before the version order.
    let (outcome, public_keys, seals) =
        key_work_of(|| store(&database, &root_key, &sender(), &grant(2, SCALAR, 4)));

    assert_eq!(
        outcome,
        Err(StoreError::Mailbox(
            MailboxError::ReceivedGrantMailboxChanged
        ))
    );
    assert_eq!((public_keys, seals), (0, 0));
}

#[test]
fn the_same_version_and_key_costs_one_public_key_and_no_seal() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)).expect("stored");

    let (again, public_keys, seals) =
        key_work_of(|| store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)));
    let (conflict, _, conflict_seals) =
        key_work_of(|| store(&database, &root_key, &sender(), &grant(1, OTHER_SCALAR, 5)));

    assert_eq!(again, Ok(GrantOutcome::Ignored));
    assert_eq!((public_keys, seals), (1, 0));
    assert_eq!(
        conflict,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantConflict))
    );
    assert_eq!(conflict_seals, 0);
}

#[test]
fn a_higher_version_replaces_with_one_seal() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    let ((), first_public_keys, first_seals) = key_work_of(|| {
        assert_eq!(
            store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)),
            Ok(GrantOutcome::Stored)
        );
    });

    let (outcome, public_keys, seals) =
        key_work_of(|| store(&database, &root_key, &sender(), &grant(1, OTHER_SCALAR, 6)));

    assert_eq!((first_public_keys, first_seals), (1, 1));
    assert_eq!(outcome, Ok(GrantOutcome::Replaced));
    assert_eq!((public_keys, seals), (1, 1));
    let held = load(
        &database,
        &root_key,
        &sender(),
        grant(1, SCALAR, 6).network_id(),
    )
    .expect("load")
    .expect("held");
    assert_eq!(held.registration_version(), 6);
}

#[test]
fn two_encodings_of_one_scalar_are_one_grant() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    // The bits that clamping sets or clears (the low three bits of the
    // first byte, the top bit of the last) change the bytes, not the key.
    let mut second_encoding = SCALAR;
    second_encoding[0] ^= 0b0000_0111;
    second_encoding[31] ^= 0b1000_0000;
    assert_ne!(second_encoding, SCALAR);
    store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)).expect("stored");

    let outcome = store(
        &database,
        &root_key,
        &sender(),
        &grant(1, second_encoding, 5),
    );

    assert_eq!(
        outcome,
        Ok(GrantOutcome::Ignored),
        "the key is named by its public half, so the second encoding is the held grant"
    );
}

/// An address that differs from [`sender`] in its last digit only.
fn neighbour() -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}c", "a".repeat(64), "b".repeat(63))).expect("address")
}

/// An address that differs from [`sender`] in its last digit only and sorts
/// below it.
fn lower_neighbour() -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}a", "a".repeat(64), "b".repeat(63))).expect("address")
}

#[test]
fn the_grants_of_a_sender_go_in_every_network_and_the_grants_of_other_senders_survive() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    let other_account =
        SenderDeviceAddress::parse(&format!("{}.{}", "c".repeat(64), "b".repeat(64)))
            .expect("address");
    let (public, private) = (grant(1, SCALAR, 5), grant_in(b"private", (2, SCALAR, 5)));
    for (sender, grant) in [
        (sender(), &public),
        (sender(), &private),
        (neighbour(), &public),
        (lower_neighbour(), &public),
        (other_account.clone(), &public),
    ] {
        store(&database, &root_key, &sender, grant).expect("stored");
    }

    let removed = database
        .transaction(|transaction| delete_sender_in(transaction, &sender()))
        .expect("deleted");

    assert_eq!(removed, 2, "the grant of each network");
    let mut left = held(&database).expect("held");
    left.sort_by(|first, second| first.0.as_str().cmp(second.0.as_str()));
    let senders: Vec<&str> = left.iter().map(|(sender, _)| sender.as_str()).collect();
    assert_eq!(
        senders,
        [
            lower_neighbour().as_str(),
            neighbour().as_str(),
            other_account.as_str()
        ],
        "the neighbours that differ in the last digit, below and above, and the other account stay"
    );
}

#[test]
fn a_delete_for_a_sender_without_grants_removes_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    store(&database, &root_key, &neighbour(), &grant(1, SCALAR, 5)).expect("stored");

    let removed = database
        .transaction(|transaction| delete_sender_in(transaction, &sender()))
        .expect("deleted");

    assert_eq!(removed, 0);
    assert_eq!(held(&database).expect("held").len(), 1);
}

#[test]
fn a_delete_rolled_back_with_its_transaction_keeps_the_grants() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (root_key, database) = real_database(&directory);
    store(&database, &root_key, &sender(), &grant(1, SCALAR, 5)).expect("stored");

    let outcome: Result<(), StoreError> = database.transaction(|transaction| {
        delete_sender_in(transaction, &sender())?;
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantChanged))
    });

    assert!(outcome.is_err());
    assert_eq!(held(&database).expect("held").len(), 1);
}
