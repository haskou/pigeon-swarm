// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants this account received: for each sender device and network,
//! the mailbox, the registration version and the sealed private write key
//! (ADR 0021 section 2.5, "Received grants are account-wide", PS-500).
//!
//! **Account-wide.** A grant belongs to the whole account, not to the device
//! that received it: every active device holds the same set (the linking
//! provisioning carries it, own-device sync keeps it current), so a record
//! here is keyed by the sender, never by the receiving device. The write key
//! is sealed under the root key like every local secret and stored only in
//! `SQLCipher`; the grant record is taken out of the payload before the payload
//! reaches the history, the UI, an SDK event or the Node binding, and parsed
//! straight into a `ReceivedWriteGrant`, which [`store`] takes. The key is a
//! `ReceivedWriteKey`, sealed as its own kind, so it never becomes an own write
//! key by way of the store (card PS-864). [`ReceivedGrant`] is a secret type (no
//! `Debug`, `Clone` or `Serialize`) and no error here carries a key, an address,
//! a network or a mailbox id.
//!
//! # Record name and layout
//!
//! All integers big endian, all hex lower case. A name or value that is not
//! exactly what this module writes is refused whole
//! ([`MailboxError::ReceivedGrantMalformed`]).
//!
//! ```text
//! grant.v1.<sender device address, 129 chars>.<network id, hex>
//!   format (1) = 2 | mailbox_id (32) | registration_version (8)
//!     | WK_public (33) | sealed received key (61)                               135 bytes
//!
//! sender device address = <account id, 64 hex> "." <SHA-256 of the device key, 64 hex>
//!                         (ADR 0011 section 2.6, decision S2)
//! ```
//!
//! ADR 0021 section 2.5 stores a grant "per (sender device address, network)",
//! so that pair is the name: one record, replaced in place. A grant of a
//! lower registration version than the stored one is ignored, a higher one
//! replaces it. The sealed key is bound to the mailbox id and `WK_public` of the
//! record by the crypto seal (PS-510), so a sealed key moved to another record,
//! or one whose public half was edited, does not open.
//!
//! The sender and the network are in the name only: a whole record copied to
//! the name of another sender or network opens as the key it is, so they are
//! **not authenticated** by the seal. This is accepted, not fail-closed:
//! moving a row needs the `SQLCipher` key, because the pages authenticate the
//! record name and the value together, so an attacker without it can only roll
//! the file back (accepted risk R7, bounded by the version floor of the node);
//! an attacker with the database key, which is unwrapped from the root key and
//! resident with it while the account is unlocked, already holds `MK` and
//! every received write key, so binding the sender or the network into the seal
//! would add no protection. This assumes that every backend authenticates the
//! record name together with the value; the web store must bind the name into
//! the AEAD (PS-194).
//!
//! **One mailbox per sender device and network.** A rotation keeps the mailbox
//! and only raises the version (ADR 0021 sections 2.1 and 2.6). A grant for
//! another mailbox id than the stored one for the same pair is not a rotation
//! and is refused ([`MailboxError::ReceivedGrantMailboxChanged`]) instead of
//! being ordered by a version that belongs to a different mailbox.
//!
//! Whether the sender may grant (a bound, send-ready session whose device the
//! held `DeviceList` lists as active; a network the sender's `IdentityDoc` lists
//! and the receiver is in) is the session layer's check before [`store`]. The
//! grantee holds no registration of the mailbox, so in this version the
//! registration is proven by the node at the first `Put` (ADR 0021 section
//! 2.5); `ReceivedWriteGrant::check_registration` is for a caller that holds
//! one.
//!
//! **Cost before the comparison.** [`store`] reads and compares the held record
//! before any key work: a grant of a lower version, or for another mailbox,
//! costs no key derivation and no seal; one at the held version costs one
//! derivation of its public half and no seal; only a grant that is stored or
//! replaces the held one is sealed. A peer that sends the same grant again and
//! again makes this device do at most one derivation per message.

mod records;

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::MailboxId;

use self::records::{GRANT_PREFIX, GrantRecord, grant_name, name_parts};
use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{hex, open_error, unhex};

/// The device address of the sender of a grant, in the canonical name form of
/// ADR 0011 section 2.6 (decision S2): the lower-case hex of the 32-byte
/// account id, a dot, and the lower-case hex of the 32-byte device-key hash.
/// Not a secret, but not logged at info level or above (it names an account).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SenderDeviceAddress(String);

impl SenderDeviceAddress {
    /// Length of the canonical name: 64 digits, a dot, 64 digits.
    pub const LEN: usize = 64 + 1 + 64;

    /// Reads an address from outside, checking its exact shape (one name).
    ///
    /// # Errors
    ///
    /// [`MailboxError::SenderAddressInvalid`] for any other length, an upper-case
    /// or non-hex digit, or a dot in another place.
    pub fn parse(text: &str) -> Result<Self, StoreError> {
        let well_formed = text.len() == Self::LEN
            && text.split_once('.').is_some_and(|(account, device)| {
                account.len() == 64
                    && device.len() == 64
                    && unhex(account).is_some()
                    && unhex(device).is_some()
            });
        if well_formed {
            Ok(Self(text.to_owned()))
        } else {
            Err(StoreError::Mailbox(MailboxError::SenderAddressInvalid))
        }
    }

    /// The address of an account id and a device-key hash, never parsed: it cannot fail.
    #[must_use]
    pub fn from_parts(account_id: &[u8; 32], device_key_hash: &[u8; 32]) -> Self {
        Self(format!("{}.{}", hex(account_id), hex(device_key_hash)))
    }

    /// The canonical name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Like a mailbox id, an address names a party, so `Debug` shows only its first
/// four digits.
impl std::fmt::Debug for SenderDeviceAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "SenderDeviceAddress({}..)",
            self.0.get(..4).unwrap_or("")
        )
    }
}

/// Which grant a [`store`] call left in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantOutcome {
    /// No grant was held for the sender and network; this one is stored.
    Stored,
    /// A grant of a lower registration version was replaced.
    Replaced,
    /// The stored grant is at a higher version, or is the very same grant;
    /// nothing was written (ADR 0021 section 2.5: a lower version is ignored).
    Ignored,
}

/// A received grant read from the store, with its key opened. A secret type:
/// the key zeroizes on drop; no `Debug`, `Clone` or `Serialize`.
pub struct ReceivedGrant {
    sender: SenderDeviceAddress,
    network: NetworkId,
    mailbox_id: MailboxId,
    registration_version: u64,
    write_key: ReceivedWriteKey,
}

// SL-ACCEPT864 A4: the secret field is the zeroizing key type itself, whatever
// the marker of a wrapper says.
const _: fn(ReceivedGrant) -> ReceivedWriteKey = |grant| grant.write_key;

impl ReceivedGrant {
    /// The device that sent the grant.
    #[must_use]
    pub const fn sender(&self) -> &SenderDeviceAddress {
        &self.sender
    }

    /// The network the mailbox is in.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The mailbox the grant writes to.
    #[must_use]
    pub const fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The registration version the key belongs to.
    #[must_use]
    pub const fn registration_version(&self) -> u64 {
        self.registration_version
    }

    /// The write key, to sign `Put` proofs with.
    #[must_use]
    pub const fn write_key(&self) -> &ReceivedWriteKey {
        &self.write_key
    }
}

/// Stores `grant`, received from `sender`, as the grant for that sender and the
/// grant's network: a first grant is stored, a higher registration version of
/// the same mailbox replaces the held one, a lower or identical one is
/// ignored. One statement for the write, a compare-and-swap on the held bytes.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMailboxChanged`] for another mailbox id than the
/// held one, [`MailboxError::ReceivedGrantConflict`] for another write key at
/// the held version, [`MailboxError::ReceivedGrantChanged`] when another handle
/// wrote the record in between (read again and decide again),
/// [`MailboxError::ReceivedGrantMalformed`] for a held record that is not
/// exactly what this module writes (it is not overwritten),
/// [`StoreError::Protection`] or [`StoreError::Crypto`] when the key cannot be
/// sealed, [`StoreError::Sqlite`]. Nothing is written on any error.
pub fn store(
    database: &Database,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
) -> Result<GrantOutcome, StoreError> {
    store_with(database, root_key, sender, grant)
}

/// As [`store`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all (PS-710: the grants of a linked
/// device and the removal of the key its linking offered commit together). The
/// read goes through the same `transaction` as the write, so it sees the writes
/// made earlier in it and cannot be on another connection. A lost
/// compare-and-swap is the same [`MailboxError::ReceivedGrantChanged`], which the
/// caller returns from its closure to roll the transaction back.
///
/// # Errors
///
/// As [`store`].
pub fn store_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
) -> Result<GrantOutcome, StoreError> {
    store_with(transaction, root_key, sender, grant)
}

fn store_with(
    writer: &impl RecordWriter,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    grant: &ReceivedWriteGrant,
) -> Result<GrantOutcome, StoreError> {
    // The held record is read and compared first: a grant that changes
    // nothing, or one this module refuses, costs no key derivation and no seal
    // (peer-driven cost, ADR 0021 section 2.5).
    let name = grant_name(sender, grant.network_id());
    let Some(stored) = writer.get(&name)? else {
        let new = sealed_record(root_key, grant)?;
        return if writer.put_if_absent(&name, &new.encode())? {
            Ok(GrantOutcome::Stored)
        } else {
            Err(StoreError::Mailbox(MailboxError::ReceivedGrantChanged))
        };
    };
    let held = GrantRecord::decode(&stored)?;
    if held.mailbox_id != *grant.mailbox_id() {
        return Err(StoreError::Mailbox(
            MailboxError::ReceivedGrantMailboxChanged,
        ));
    }
    match grant.registration_version().cmp(&held.version) {
        std::cmp::Ordering::Less => Ok(GrantOutcome::Ignored),
        std::cmp::Ordering::Equal => {
            // One version has one key; the key is named by its public half,
            // never by the scalar bytes, which have several encodings.
            if write_public_of(grant)? == held.write_public {
                Ok(GrantOutcome::Ignored)
            } else {
                Err(StoreError::Mailbox(MailboxError::ReceivedGrantConflict))
            }
        }
        std::cmp::Ordering::Greater => {
            let new = sealed_record(root_key, grant)?;
            if writer.replace_if(&name, &stored, &new.encode())? {
                Ok(GrantOutcome::Replaced)
            } else {
                Err(StoreError::Mailbox(MailboxError::ReceivedGrantChanged))
            }
        }
    }
}

/// The record of `grant`, its key sealed under `root_key`: one public-key
/// derivation and one seal.
fn sealed_record(
    root_key: &RootKey,
    grant: &ReceivedWriteGrant,
) -> Result<GrantRecord, StoreError> {
    let write_public = write_public_of(grant)?;
    count_key_work(KeyWork::Seal);
    Ok(GrantRecord {
        mailbox_id: *grant.mailbox_id(),
        version: grant.registration_version(),
        sealed: grant.write_key().wrap(root_key, grant.mailbox_id())?,
        write_public,
    })
}

/// The public half of the key of `grant`: the identity of the key (ADR 0021
/// section 2.5).
fn write_public_of(grant: &ReceivedWriteGrant) -> Result<MailboxWritePublicKey, StoreError> {
    count_key_work(KeyWork::PublicKey);
    Ok(grant.write_key().public_key()?)
}

/// The key work of a [`store`] call, counted by the order tests of this module.
#[derive(Clone, Copy)]
enum KeyWork {
    /// One derivation of the public half of a write key.
    PublicKey,
    /// One seal of a write key under the root key.
    Seal,
}

/// Counts one piece of key work for the tests of this module, which pin that a
/// grant that changes nothing costs none.
#[cfg(test)]
fn count_key_work(work: KeyWork) {
    tests::count(work);
}

/// Nothing is counted outside tests.
#[cfg(not(test))]
const fn count_key_work(_work: KeyWork) {}

/// The grant held for `sender` and `network`, with its key opened, or `None`.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a record that is not exactly what
/// this module writes, [`MailboxError::MailboxKeyDoesNotOpen`] for a sealed key
/// that does not open for its record (another root key, an edit, a key of
/// another kind or mailbox), [`StoreError::Protection`] for a format version
/// or length the writer cannot produce, [`StoreError::Sqlite`].
pub fn load(
    database: &Database,
    root_key: &RootKey,
    sender: &SenderDeviceAddress,
    network: &NetworkId,
) -> Result<Option<ReceivedGrant>, StoreError> {
    let Some(stored) = database.get(&grant_name(sender, network))? else {
        return Ok(None);
    };
    let record = GrantRecord::decode(&stored)?;
    let write_key = ReceivedWriteKey::open_sealed(
        root_key,
        &record.sealed,
        &record.mailbox_id,
        &record.write_public,
    )
    .map_err(open_error)?;
    Ok(Some(ReceivedGrant {
        sender: sender.clone(),
        network: network.clone(),
        mailbox_id: record.mailbox_id,
        registration_version: record.version,
        write_key,
    }))
}

/// The registration version held for `sender` and `network`, or `None`. Reads
/// the public header only: no key is opened, so it needs no root key (the
/// check "this device holds no grant of the current version from that
/// device", ADR 0021 section 2.5).
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`], [`StoreError::Sqlite`].
pub fn held_version(
    database: &Database,
    sender: &SenderDeviceAddress,
    network: &NetworkId,
) -> Result<Option<u64>, StoreError> {
    database
        .get(&grant_name(sender, network))?
        .map(|stored| GrantRecord::decode(&stored).map(|record| record.version))
        .transpose()
}

/// The sender and network of every grant held, in name order: what the
/// linking provisioning walks to carry the account's grants to a new device.
///
/// # Errors
///
/// [`MailboxError::ReceivedGrantMalformed`] for a record name that is not the
/// canonical name of a grant, [`StoreError::Sqlite`].
pub fn held(database: &Database) -> Result<Vec<(SenderDeviceAddress, NetworkId)>, StoreError> {
    database
        .names_with_prefix(GRANT_PREFIX)?
        .iter()
        .map(|name| name_parts(name))
        .collect()
}

/// The byte right after the `.` that ends the sender part of a record name:
/// the first name after every grant of one sender has it in place of the `.`.
const END_OF_SENDER_RANGE: char = '/';

/// Removes, inside `transaction`, every grant of `sender` in every network, and
/// returns how many were there: the grants a device gave stop with its key
/// (ADR 0011 section 2.6, merge list, point 6.5; a revoked device's write key
/// is dead at rest and must not travel on to a new device by the linking
/// provisioning). A range on the primary key over the names
/// `grant.v1.<address>.`: the trailing dot ends the address, so no other
/// sender's grant, whose address differs in some digit, is inside it.
///
/// # Errors
///
/// [`StoreError::Sqlite`].
pub fn delete_sender_in(
    transaction: &Transaction<'_>,
    sender: &SenderDeviceAddress,
) -> Result<usize, StoreError> {
    let first = format!("{GRANT_PREFIX}{}.", sender.as_str());
    let mut end = first.clone();
    end.pop();
    end.push(END_OF_SENDER_RANGE);
    transaction.delete_name_range(&first, &end)
}

/// The order of [`store`]: the held record is read and compared before any key
/// work (ADR 0021 section 2.5). The counter is the module's own
/// (`count_key_work`), reached only from these tests; the crypto underneath is
/// real (a real root key, real X25519, a real seal).
#[cfg(test)]
mod tests {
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
        let database = Database::create(&directory.path().join("profile.db"), &database_key)
            .expect("database");
        (root_key, database)
    }

    #[test]
    fn an_address_built_from_its_parts_is_the_canonical_text_that_parse_reads() {
        let built = SenderDeviceAddress::from_parts(&[0xAB; 32], &[0x01; 32]);

        assert_eq!(
            built.as_str(),
            format!("{}.{}", "ab".repeat(32), "01".repeat(32))
        );
        assert_eq!(SenderDeviceAddress::parse(built.as_str()).unwrap(), built);
    }

    fn sender() -> SenderDeviceAddress {
        SenderDeviceAddress::parse(&format!("{}.{}", "a".repeat(64), "b".repeat(64)))
            .expect("address")
    }

    /// A grant for the network `public`, read from a record with these fields,
    /// as a grantee reads one (the layout of `pigeon_crypto::write_grant`).
    fn grant(mailbox: u8, scalar: [u8; 32], version: u64) -> ReceivedWriteGrant {
        grant_in(b"public", (mailbox, scalar, version))
    }

    /// As [`grant`], for the network named `network`.
    fn grant_in(
        network: &[u8],
        (mailbox, scalar, version): (u8, [u8; 32], u64),
    ) -> ReceivedWriteGrant {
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
        SenderDeviceAddress::parse(&format!("{}.{}c", "a".repeat(64), "b".repeat(63)))
            .expect("address")
    }

    /// An address that differs from [`sender`] in its last digit only and sorts
    /// below it.
    fn lower_neighbour() -> SenderDeviceAddress {
        SenderDeviceAddress::parse(&format!("{}.{}a", "a".repeat(64), "b".repeat(63)))
            .expect("address")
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
}
