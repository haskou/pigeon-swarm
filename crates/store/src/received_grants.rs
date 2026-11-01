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
//! ([`StoreError::ReceivedGrantMalformed`]).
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
//! and is refused ([`StoreError::ReceivedGrantMailboxChanged`]) instead of
//! being ordered by a version that belongs to a different mailbox.
//!
//! Whether the sender may grant (a bound, send-ready session of an accepted
//! correspondent; a network the sender's `IdentityDoc` lists), and that the
//! grant matches the registration (`ReceivedWriteGrant::check_registration`), are the
//! session layer's checks before [`store`].

mod records;

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::MailboxId;

use self::records::{GRANT_PREFIX, GrantRecord, grant_name, name_parts};
use crate::database::{Database, RecordWriter, Transaction};
use crate::error::StoreError;
use crate::mailbox_names::{open_error, unhex};

/// The device address of the sender of a grant, in the canonical name form of
/// ADR 0011 section 2.6 (decision S2): the lower-case hex of the 32-byte
/// account id, a dot, and the lower-case hex of the 32-byte device-key hash.
/// Not a secret, but not logged at info level or above (it names an account).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SenderDeviceAddress(String);

impl SenderDeviceAddress {
    /// Length of the canonical name: 64 digits, a dot, 64 digits.
    pub const LEN: usize = 64 + 1 + 64;

    /// Reads an address from outside, checking the exact shape so one
    /// address has one name.
    ///
    /// # Errors
    ///
    /// [`StoreError::SenderAddressInvalid`] for any other length, an upper-case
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
            Err(StoreError::SenderAddressInvalid)
        }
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
/// [`StoreError::ReceivedGrantMailboxChanged`] for another mailbox id than the
/// held one, [`StoreError::ReceivedGrantConflict`] for another write key at
/// the held version, [`StoreError::ReceivedGrantChanged`] when another handle
/// wrote the record in between (read again and decide again),
/// [`StoreError::ReceivedGrantMalformed`] for a held record that is not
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
/// compare-and-swap is the same [`StoreError::ReceivedGrantChanged`], which the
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
    let name = grant_name(sender, grant.network_id());
    let write_public = grant.write_key().public_key()?;
    let new = GrantRecord {
        mailbox_id: *grant.mailbox_id(),
        version: grant.registration_version(),
        sealed: grant.write_key().wrap(root_key, grant.mailbox_id())?,
        write_public,
    };
    let Some(stored) = writer.get(&name)? else {
        return if writer.put_if_absent(&name, &new.encode())? {
            Ok(GrantOutcome::Stored)
        } else {
            Err(StoreError::ReceivedGrantChanged)
        };
    };
    let held = GrantRecord::decode(&stored)?;
    if held.mailbox_id != new.mailbox_id {
        return Err(StoreError::ReceivedGrantMailboxChanged);
    }
    match new.version.cmp(&held.version) {
        std::cmp::Ordering::Less => Ok(GrantOutcome::Ignored),
        std::cmp::Ordering::Equal if held.write_public == new.write_public => {
            Ok(GrantOutcome::Ignored)
        }
        std::cmp::Ordering::Equal => Err(StoreError::ReceivedGrantConflict),
        std::cmp::Ordering::Greater => {
            if writer.replace_if(&name, &stored, &new.encode())? {
                Ok(GrantOutcome::Replaced)
            } else {
                Err(StoreError::ReceivedGrantChanged)
            }
        }
    }
}

/// The grant held for `sender` and `network`, with its key opened, or `None`.
///
/// # Errors
///
/// [`StoreError::ReceivedGrantMalformed`] for a record that is not exactly what
/// this module writes, [`StoreError::MailboxKeyDoesNotOpen`] for a sealed key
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
/// [`StoreError::ReceivedGrantMalformed`], [`StoreError::Sqlite`].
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
/// [`StoreError::ReceivedGrantMalformed`] for a record name that is not the
/// canonical name of a grant, [`StoreError::Sqlite`].
pub fn held(database: &Database) -> Result<Vec<(SenderDeviceAddress, NetworkId)>, StoreError> {
    database
        .names_with_prefix(GRANT_PREFIX)?
        .iter()
        .map(|name| name_parts(name))
        .collect()
}
