// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the store. No variant carries a key, a file content or a
//! path (paths name the profile; the caller knows them).

use pigeon_crypto::error::{CryptoError, LocalProtectionError};
use thiserror::Error;

/// Everything the store can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    /// A generic writer (`Database::put`, `put_if_absent`, `replace_if` or the
    /// two of a `Transaction`) was given a name in the namespace of the sessions
    /// table (`session.v1.` and what follows). Nothing was written. The error
    /// carries neither the name nor the value (PS-952, ADR 0011 section 2.6).
    #[error("the record name is reserved for the sessions table")]
    ReservedRecordName,
    /// No `<db>.rootkey` file: there is no profile here.
    #[error("no profile was found")]
    NoProfile,
    /// The profile already exists; creating it again would overwrite it.
    #[error("a profile already exists here")]
    AlreadyExists,
    /// The `<db>.rootkey` file is malformed (length, or a wrap inside).
    #[error("the key file is malformed")]
    KeyFileMalformed,
    /// The `<db>.rootkey` format version is below the reader's floor (ADR 0012
    /// AG3): this build no longer reads it. Final; nothing was derived.
    #[error("the key file has a format version this build no longer reads")]
    KeyFileVersionBelowFloor,
    /// The `<db>.rootkey` format version is newer than this build knows (ADR
    /// 0012 AG4): the profile was written by a newer release. Final; nothing
    /// was derived. Distinct from [`StoreError::KeyFileVersionBelowFloor`] so
    /// the caller can tell the user to update rather than to restore.
    #[error("the key file has a format version this build does not know")]
    KeyFileVersionUnknown,
    /// The locator of the wrap's factor kind is missing, too large,
    /// truncated, of an unknown version or names another kind. ADR 0008
    /// section 2.10 classes this as key loss: the factor cannot be produced.
    /// Nothing is deleted.
    #[error("the device key locator is unavailable")]
    LocatorUnusable,
    /// A locator and a wrap name different factor kinds: a new locator and a new wrap that disagree
    /// (or a wrap with a locator its kind has none of), a kind change that keeps the kind, a
    /// replacement wrap of another kind than the stored one, or a clean-up of the T1 attempt list
    /// given a factor source of another kind than `os-keychain` (card PS-967; nothing was asked of
    /// the source). The unlock token case is [`StoreError::UnlockTokenMismatch`].
    #[error("the locator and the wrap name different factor kinds")]
    KindMismatch,
    /// The unlock token given to `remove_other_locators` does not name the stored wrapped root key:
    /// it comes from another profile, from a wrap of another kind, or from a wrap replaced since
    /// the unlock (PS-841, PS-849). Nothing was removed. Not a corrupt locator and wrap pair.
    #[error("the unlock token does not name the stored key file")]
    UnlockTokenMismatch,
    /// A locator of kind `os-keychain` (`0x10`) was given to `KeyFiles::create` or
    /// `KeyFiles::change_kind` without a recorded attempt (card PS-967, holder SL-HOLD-PS967 note
    /// 3/6): a T1 locator is written only by `KeyFiles::create_t1`, from the attempt whose name the
    /// attempt list holds. Nothing was written.
    #[error("a T1 locator is written only from a recorded attempt")]
    T1LocatorNeedsAnAttempt,
    /// The attempt list of the profile holds its cap of entries (spec section
    /// 3.3: 8): a new T1 set-up is a temporary failure until a clean-up retires
    /// an entry (card PS-967). Nothing was written.
    #[error("the T1 attempt list is full")]
    AttemptListFull,
    /// The attempt list of the profile is not its one canonical encoding, or is
    /// larger than its cap (ADR 0008 section 2.10, card PS-967). It is kept byte
    /// for byte; recording, clean-up and profile removal refuse to go on.
    #[error("the T1 attempt list is malformed")]
    AttemptListMalformed,
    /// The prepared name is already in the attempt list: an adapter returned a
    /// name twice (card PS-967). Nothing was written.
    #[error("the name is already in the T1 attempt list")]
    AttemptAlreadyListed,
    /// The attempt given to `KeyFiles::create_t1` is no longer in the attempt
    /// list, re-read under its lock (holder SL-HOLD-PS967 note 7/6 item 2): a
    /// clean-up may have removed its item. Nothing was written.
    #[error("the T1 attempt is no longer listed")]
    AttemptNotListed,
    /// The re-wrap given to `KeyFiles::change_kind_to_t1` was checked against another wrapped root
    /// key or wrapped database key than the key file holds: another profile's token, or a key file
    /// rewritten since (card PS-973, holder SL-HOLD-PS973 H8). Nothing was written.
    #[error("the T1 re-wrap was checked against another key file")]
    WrapOfAnotherKeyFile,
    /// The key store still has work for this profile: an entry of the T1 attempt list is not
    /// retired (card PS-967), or the store of its T1 item answered `Temporary` (card PS-963).
    /// The profile is not removed; nothing was written or removed. The user retries once the
    /// store is unlocked and answers, or after a reboot.
    #[error("the key store is not ready to remove this profile")]
    KeyStoreNotReady,
    /// The profile lock given to a key-file rewrite (`change_kind`, `remove_other_locators`,
    /// `replace_root_key`) was taken for another database than the one these key files belong to
    /// (PS-862, holder decision SL-PS842H). Refused before any read, write or remove: nothing was
    /// read or changed. Carries neither path.
    #[error("the profile lock is not the lock of this database")]
    LockOfAnotherDatabase,
    /// The device-state record is malformed (length, or a registration id
    /// outside its range). Nothing is regenerated over it: the device keeps
    /// its identity until the user decides (spec §3.2).
    #[error("the device state record is malformed")]
    DeviceStateMalformed,
    /// The device-state record was written by a concurrent creator and was
    /// gone again when it was read back. Nothing was created over it; the
    /// caller may retry.
    #[error("the device state record disappeared while it was created")]
    DeviceStateVanished,
    /// The device already has a state with another device authentication key
    /// or another registration id than the one offered to be stored (PS-719,
    /// PS-734). A stored state is never replaced: the device keeps its
    /// identity and nothing was written. Neither key nor id is in the error.
    #[error("the device already has another device state")]
    DeviceStateMismatch,
    /// The profile is bound to another account than the seed derives (PS-411).
    /// Neither id is in the error.
    #[error("the profile belongs to another account")]
    AccountMismatch,
    /// The account record of the profile is not 32 bytes. Nothing is
    /// rewritten over it: the profile keeps its binding until the user decides.
    #[error("the account record of the profile is malformed")]
    AccountRecordMalformed,
    /// A record of the used one-time prekey ids has a name that is not the
    /// canonical name of an id in range.
    #[error("the used prekey id records are malformed")]
    PrekeyIdsMalformed,
    /// A one-time prekey id outside `1..=0xFFFFFF` (ADR 0014 section 2.6 rule
    /// 4) was offered to be recorded.
    #[error("a prekey id is outside the valid range")]
    PrekeyIdOutOfRange,
    /// The sealed private prekeys of the profile do not open for this device: the record was sealed
    /// for another registration id or device id, or it was edited (PS-421). This is not a wrong
    /// password: the root key already opened the database key and the device key, so the password
    /// is right. Nothing is rewritten over the record.
    #[error("the sealed private prekeys do not open for this device")]
    PrivatePrekeysDoNotOpen,
    /// `keep` found a set already held and refused a second one (PS-421). A
    /// held set changes through `replace`, a compare-and-swap (PS-450).
    #[error("the profile already holds private prekeys")]
    PrivatePrekeysAlreadyHeld,
    /// The stored private prekeys are no longer the record the caller read:
    /// another handle or process replaced it in between, or it is gone. Nothing
    /// was written; read it again and decide again (PS-450).
    #[error("the stored private prekeys changed since they were read")]
    PrivatePrekeysChanged,
    /// The set offered to replace the stored one was made for another
    /// registration id or device id than the caller named. Nothing was written
    /// (PS-450).
    #[error("the private prekeys offered are not for this device")]
    PrivatePrekeysNotForThisDevice,
    /// Holding the one-time prekeys of another publication would put the
    /// device above the cap of 100 held private one-time prekeys (spec section
    /// 4.5, ADR 0014 section 2.8). What to evict is not decided; nothing is
    /// evicted and nothing is published.
    #[error("the device would hold more one-time prekeys than the cap allows")]
    HeldPrekeysOverCap,
    /// A stored contact record is not exactly what the store writes (format, lengths, trailing
    /// bytes), or a signed record handed to it is empty or over the cap (PS-446). Nothing is
    /// rewritten over a stored one.
    #[error("the contact record is malformed")]
    ContactMalformed,
    /// A contact was offered with more revoked device keys than a contact keeps (PS-464, the cap is
    /// `MAX_REVOKED_KEYS`). Dropping one would forget a revocation, so nothing is written.
    #[error("the contact would keep more revoked device keys than the cap allows")]
    ContactRevokedKeysFull,
    /// A contact was offered whose versions go below the stored ones, or whose
    /// record differs from the stored one at an equal version (PS-446).
    #[error("the contact record is not newer than the stored one")]
    ContactNotNewer,
    /// A contact was offered pinned to another identity key than the stored one (PS-446).
    #[error("the contact is pinned to another identity key")]
    ContactPinChanged,
    /// The stored contact is no longer the one the caller read: another handle or process wrote it
    /// in between. Nothing was written; read it again and decide again (PS-446).
    #[error("the stored contact changed since it was read")]
    ContactChanged,
    /// The stored notices of removed contact devices are not canonical, or one
    /// belongs to no stored contact (ADR 0011 section 2.6, point 6.6).
    #[error("the stored contact device notices are malformed")]
    ContactDeviceNoticesMalformed,
    /// A contact would hold more notices than `MAX_REVOKED_KEYS`. Nothing was written.
    #[error("the contact would hold more device notices than the cap allows")]
    ContactDeviceNoticesFull,
    /// The stored notices changed since they were read. Nothing was written.
    #[error("the stored contact device notices changed since they were read")]
    ContactDeviceNoticesChanged,
    /// The stored session record is no longer the one the session was read from: another handle or
    /// process wrote it in between (ADR 0011 section 2.6, R1; PS-484). Nothing was written; open
    /// the message or start the send again from the record as it is now.
    #[error("the stored session record changed since it was read")]
    SessionRecordChanged,
    /// A session record could not be written: the session has nothing to export, or the sessions
    /// table refused the row (PS-484). Nothing was written. Carries no record byte.
    #[error("the session record could not be written")]
    SessionRecordNotWritten,
    /// The stored record of the profile's own published `IdentityDoc` and `DeviceList` is not
    /// exactly what the store writes (format, lengths, trailing bytes), or a signed record handed
    /// to it is empty or over the cap (PS-478). Nothing is rewritten over a stored one.
    #[error("the own published records are malformed")]
    OwnRecordsMalformed,
    /// Own records were offered whose versions go below the stored ones, or
    /// whose bytes differ from the stored ones at an equal version (PS-478):
    /// a second signature of one version is a fork that every receiver reports.
    #[error("the own records are not newer than the stored ones")]
    OwnRecordsNotNewer,
    /// The stored own records are no longer the ones the caller read, or were already there when
    /// none were expected (PS-478). Nothing was written; read them again and decide again.
    #[error("the stored own records changed since they were read")]
    OwnRecordsChanged,
    /// The stored record of the device keys this device offered in a published `DeviceList` is not
    /// exactly what the store writes (format byte, count, order, a key that is not a canonical
    /// device key, trailing bytes; ADR 0025 A9, PS-710). Local corruption: nothing is rewritten
    /// over it and the next own `DeviceList` is not signed.
    #[error("the offered device keys record is malformed")]
    OfferedKeysMalformed,
    /// The set of offered device keys would hold more keys than a `DeviceList`
    /// names (PS-710). No key is dropped to make room.
    #[error("the offered device keys would exceed what a device list names")]
    OfferedKeysFull,
    /// The stored offered device keys are no longer the ones the caller read,
    /// or were already there when none were expected (PS-710). Nothing was
    /// written; read them again and decide again.
    #[error("the stored offered device keys changed since they were read")]
    OfferedKeysChanged,
    /// A stored own-mailbox record, or the name of one, is not exactly what the
    /// store writes (name, format byte, length, canonical public key; PS-500).
    /// Nothing is rewritten over it.
    #[error("the own mailbox record is malformed")]
    OwnMailboxMalformed,
    /// The network already has a mailbox of this device (ADR 0021 section 2.1:
    /// one mailbox per device and network), or the write key of the version
    /// is already stored. Nothing was written.
    #[error("the device already has this mailbox record")]
    OwnMailboxAlreadyExists,
    /// The stored own mailbox is no longer the one the caller read: another
    /// handle or process advanced it, or it is gone. Nothing was written; read
    /// it again and decide again.
    #[error("the stored own mailbox changed since it was read")]
    OwnMailboxChanged,
    /// The own mailbox was built in memory ([`crate::own_mailboxes::OwnMailbox::in_memory`])
    /// and was never stored, so there is no stored mailbox to advance or to
    /// record a node registration for (PS-734). A caller error, not a damaged
    /// record. Nothing was sealed, read or written.
    #[error("the own mailbox is not stored")]
    OwnMailboxNotStored,
    /// The write key offered for the next registration version is the one the
    /// mailbox already has. A rotation exists to retire a key (ADR 0021
    /// section 2.6), so the same key is never a new version.
    #[error("the new write key is not new")]
    OwnMailboxWriteKeyNotNew,
    /// The registration version cannot go up: it is already the highest value.
    #[error("the registration version cannot be advanced")]
    OwnMailboxVersionExhausted,
    /// A sealed mailbox key or write key does not open for the mailbox it is
    /// stored for: another root key, an edited record, a key of another kind,
    /// or a record moved to another mailbox or version. The caller opens it
    /// only after the database opened under the same root key, so this is
    /// damage, not a wrong password.
    #[error("the sealed mailbox key does not open for this mailbox")]
    MailboxKeyDoesNotOpen,
    /// A stored received-grant record, or the name of one, is not exactly what
    /// the store writes (PS-500). Nothing is rewritten over it.
    #[error("the received write grant record is malformed")]
    ReceivedGrantMalformed,
    /// A sender device address that is not the canonical name of ADR 0011
    /// section 2.6 (decision S2): 64 lower-case hex digits, a dot, 64 more.
    #[error("the sender device address is not canonical")]
    SenderAddressInvalid,
    /// A grant for another mailbox than the one held for the same sender device and network.
    /// ADR 0021 section 2.1 gives a device one mailbox per network and a rotation keeps the
    /// mailbox, so this is not a rotation; nothing was written.
    #[error("the sender already granted another mailbox in this network")]
    ReceivedGrantMailboxChanged,
    /// A grant at the held version of the same mailbox with another write key; nothing written.
    #[error("the grant conflicts with the one held at the same version")]
    ReceivedGrantConflict,
    /// The stored grant is no longer the one the caller read, or appeared in
    /// between. Nothing was written; read it again and decide again.
    #[error("the stored write grant changed since it was read")]
    ReceivedGrantChanged,
    /// A stored accepted-correspondent record is not the one format byte the store writes. It is
    /// never read as "not a correspondent" nor overwritten: no grant goes out (ADR 0021 2.5).
    #[error("the accepted correspondent record is malformed")]
    CorrespondentMalformed,
    /// A stored trust record is not canonical (spec section 3.2): never read as "unverified" nor
    /// overwritten.
    #[error("the contact trust record is malformed")]
    TrustMalformed,
    /// The trust record moved between the read and the write of a compare-and-swap; nothing was
    /// written.
    #[error("the contact trust record changed since it was read")]
    TrustChanged,
    /// A stored seen-base-key record is not the one format byte the store writes (ADR 0011 section
    /// 2.6, "Replay and delivery order"): never read as "not seen" nor written over.
    #[error("the seen base key record is malformed")]
    SeenBaseKeyMalformed,
    /// The base key of a first message was stored since the message was opened: another handle
    /// accepted it. Nothing was written; open the message again from the records as they are now.
    #[error("the base key of this first message was accepted since it was opened")]
    SeenBaseKeyStored,
    /// A node peer id of zero bytes or longer than the cap was offered for a
    /// batch sequence (PS-450). The id is not in the error.
    #[error("the node peer id has an invalid length")]
    NodePeerIdInvalid,
    /// A stored batch sequence record is not exactly what the store writes
    /// (format byte, length). Nothing is rewritten over it (PS-450).
    #[error("the batch sequence record is malformed")]
    BatchSequenceMalformed,
    /// A batch sequence at or below the highest one already sent to the node
    /// was offered (PS-450).
    #[error("the batch sequence is not above the highest sent")]
    BatchSequenceNotHigher,
    /// The stored batch sequence is no longer the one the caller read: another
    /// handle or process wrote it in between. Nothing was written; read it
    /// again and decide again (PS-450).
    #[error("the stored batch sequence changed since it was read")]
    BatchSequenceChanged,
    /// A wrap or key failed in the crypto facade.
    #[error(transparent)]
    Protection(#[from] LocalProtectionError),
    /// A device key could not be made in the crypto facade.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The database file did not open with this key (wrong key or not a
    /// `SQLCipher` database of this profile).
    #[error("the database does not open with this key")]
    WrongDatabaseKey,
    /// The library is not `SQLCipher` (empty `cipher_version`): refusing to
    /// write unencrypted data.
    #[error("the database library has no encryption")]
    NotSqlcipher,
    /// A pragma of the fixed policy did not read back as set.
    #[error("the database policy `{0}` could not be applied")]
    PolicyNotApplied(&'static str),
    /// The database file is missing (open) or already present (create).
    #[error("the database file is missing or already present")]
    DatabaseFile,
    /// The stored observed set of the own account, or the anchor stored with it (own key, listing
    /// id, baseline tombstone set), is not in its canonical form, the two disagree or one is stored
    /// without the other, or the set disagrees with the `ObservationFull` record (ADR 0027 sections
    /// 2.4 and 2.6: local corruption, reported like an own record that does not verify). Nothing is
    /// written over it.
    #[error("the stored observed device set is malformed")]
    ObservedSetMalformed,
    /// The stored own-device notices are malformed (a field, the order of the ids, a second
    /// `ObservationFull` record, or two answer states in one change). Nothing is written over them.
    #[error("the stored own-device notices are malformed")]
    OwnDeviceNoticesMalformed,
    /// The stored observed set is no longer the starting point of the observation step being
    /// committed (a concurrent commit won). Nothing was written; observe again from a fresh read.
    #[error("the observed device set changed since it was read")]
    ObservedSetChanged,
    /// The notices record changed between the read and the write of an
    /// answer. Nothing was written; read again.
    #[error("the own-device notices changed since they were read")]
    OwnDeviceNoticesChanged,
    /// The notices would pass the bound of ADR 0027 section 2.4, which the
    /// observation step cannot reach. Nothing was written.
    #[error("the own-device notices are full")]
    OwnDeviceNoticesFull,
    /// A write of the own records did not show the observation of its list (ADR 0027 section 2.2):
    /// the stored observed set is not the one the transition committed, a baseline-less write found
    /// an anchor, or a mark-only write changed the list. Nothing was written.
    #[error("the own records were written without their observation")]
    OwnRecordsUnobserved,
    /// The stored rotation mark (the keys a revocation asks the mailbox write
    /// keys to be rotated for, ADR 0027 section 2.8, ADR 0021 section 2.6) is
    /// not in its canonical form. Nothing is written over it.
    #[error("the stored rotation mark is malformed")]
    RotationMarkMalformed,
    /// The stored rotation mark changed between the read and the write.
    /// Nothing was written; read again.
    #[error("the rotation mark changed since it was read")]
    RotationMarkChanged,
    /// The rotation mark would hold more keys than a `DeviceList` names.
    #[error("the rotation mark would exceed what a device list names")]
    RotationMarkFull,
    /// An answer names a change that has no notice.
    #[error("no own-device notice has this change id")]
    NoticeChangeUnknown,
    /// An answer for a change that is already answered: an answer is given
    /// once and nothing changes.
    #[error("this own-device change is already answered")]
    NoticeChangeAnswered,
    /// Any other `SQLite` failure; carries the extended result code only.
    #[error("database error {0}")]
    Sqlite(i32),
    /// A database call failed without an `SQLite` result code (a type
    /// conversion or a misuse of the driver).
    #[error("database driver error")]
    SqliteDriver,
    /// A database path the key files cannot be named after: no file name (`..`, `/`, empty), a
    /// dangling symlink, or a file name the database name rule of
    /// `pigeon_platform::profile_lock::canonical_database_path` refuses (card PS-865, review
    /// SL-PS865, criterion 7b): not printable ASCII, one of `< > : " / \ | ? * ~`, a trailing `.`
    /// or space, a DOS device stem, or the tail of a file beside a profile (`.rootkey`,
    /// `.locator-<kk>`, `.lock`, `-wal`, `-shm`, `-journal`, `.creating`, `.t1-attempts`, `.tmp`,
    /// `.tmp-<n>`, any ASCII case).
    #[error("the database path cannot name the files of a profile")]
    InvalidPath,
    /// A file-system failure; carries the error kind only.
    #[error("file system error: {0:?}")]
    Io(std::io::ErrorKind),
}

mod conversions;
