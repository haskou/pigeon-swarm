// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: a public error enum documents each variant.
//!
//! The error of opening or creating a profile ([`ProfileError`]) and the
//! single-open lock of the profile file that raises
//! [`ProfileError::AlreadyOpen`].

use std::path::Path;

use pigeon_core::{error::CoreError, record::LayoutError};
use pigeon_crypto::error::{CryptoError, LocalProtectionError, SeedError};
use pigeon_key_protection::{
    error::KeyProtectionError,
    held_lock::{FileLock, HeldLock},
};
use pigeon_platform::{SelfTestFailed, target_gate::TargetRefused};
use pigeon_store::error::StoreError;

use super::key_protection::SetUpRefusal;
use crate::error::{CoreCause, CryptoCause, ProtectionCause, SeedCause, StoreCause, from_lower};

mod password_refusal;
pub use password_refusal::{PasswordRefusal, PasswordRefusalKind};

/// Why a profile could not be opened or created. No variant carries the
/// password, the seed or a key.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileError {
    /// The password bytes are not UTF-8 text.
    #[error("the password is not valid UTF-8 text")]
    PasswordEncoding,
    /// The password cannot be used: empty or too long, or, for a new
    /// password, shorter than the floor or holding a code point it cannot
    /// hold. For that code point,
    /// [`refused_character_position`](Self::refused_character_position) says
    /// where it is; the text never does.
    #[error(transparent)]
    Password(PasswordRefusal),
    /// The seed is not canonical.
    #[error(transparent)]
    Seed(SeedCause),
    /// The key wraps refused: a wrong password, or an edited key file.
    #[error(transparent)]
    Protection(ProtectionCause),
    /// The profile belongs to another account than the seed derives.
    /// Neither the seed nor either account id is in the error.
    #[error("the profile belongs to another account than this seed")]
    AccountMismatch,
    /// The profile holds another device id than the one asked for (ADR 0025
    /// A9): a device keeps the id it was created with.
    #[error("the profile holds another device id")]
    DeviceIdMismatch,
    /// A profile already exists at this path: a new one is not made over it.
    #[error("a profile already exists at this path")]
    AlreadyExists,
    /// The files at the path are those of a profile creation or a device activation that did
    /// not finish (spec section 3.15.7, *Clearing order*), and this open never creates:
    /// nothing was removed and no key file was read.
    #[error(
        "the files at this path are of a profile creation or device activation that did not \
         finish; nothing was removed: create or link again at this path to clear them"
    )]
    IncompleteCreation,
    /// The profile is the one a recovery from the seed made, kept after a
    /// `DeviceList` of its own may have reached a node, with no verified served
    /// list showing the device yet (ADR 0025 section 2.8.4, point 1), or the one
    /// of a recovery that ended before it kept a `DeviceList`: no node lists the
    /// device, and finishing removes the profile. Not a usable identity: no
    /// send, receive, linking or revocation. Finish or give up the recovery.
    #[error("the recovery of this profile is not finished; its device list is unconfirmed")]
    ListingUnconfirmed,
    /// A node answered `STALE` to a resent bundle or batch and no signature of
    /// this device can answer it (ADR 0014 section 2.6 rule (b)). `cause` says
    /// why; nothing was signed or written. The node at `node_address` is at
    /// fault, or this profile is a restored copy whose key went on after the
    /// backup. Public data only.
    #[error("the node at {node_address} refused the publication: {cause}")]
    PublicationNodeFault {
        /// The address of the node the publication is signed for.
        node_address: String,
        /// Why no signature of this device answers the node.
        cause: NodeFaultCause,
    },
    /// The publication record, the signed counter or the sealed private
    /// prekeys changed between the read and the write of a publication: another
    /// handle wrote them. Nothing was written; read the state again.
    #[error("the publication in progress changed while it was being written")]
    PublicationChanged,
    /// Another handle, in this process or in another one, has this profile
    /// open: a profile file has exactly one open `Profile` at a
    /// time, because that object owns the one linking state of the profile.
    /// Close the other handle (the desktop client, `pigeon receive`, a bot)
    /// and open again. The error carries no path.
    #[error("the profile is already open in another handle or process")]
    AlreadyOpen,
    /// An earlier change of the password panicked while it held the lock of the profile, so
    /// nothing is written or removed under that lock any more. Close the profile and open it
    /// again. That change may have written the new key file: try the new password first, then the
    /// old one.
    #[error("an earlier change of the password did not end; close the profile and open it again")]
    LockPoisoned,
    /// This build runs on a native target the platform does not admit
    /// (`pigeon_platform::target_gate`): no key file, lock or database was
    /// created or read. Prints the one line of [`TargetRefused`], no path.
    #[error(transparent)]
    TargetRefused(TargetRefused),
    /// The account of the seed could not be derived.
    #[error(transparent)]
    Crypto(CryptoCause),
    /// The account could not be opened on the device.
    #[error(transparent)]
    Core(CoreCause),
    /// The key file or the database could not be used.
    #[error(transparent)]
    Store(StoreCause),
    /// The T1 set-up of a new profile was refused before it wrote anything but
    /// the record of its attempt (ADR 0008 section 2.10): temporary,
    /// so the user retries, or takes the password-only choice
    /// ([`FirstRunChoice`](super::FirstRunChoice)), which creates a T2 profile.
    #[error(transparent)]
    KeyStoreSetUp(SetUpRefusal),
    /// A stored record of a fixed layout is not exactly what the SDK writes:
    /// local corruption. It is never read as "no record", and nothing is
    /// rewritten, signed or wiped over it. The error names the kind of record
    /// and never its bytes.
    #[error("{0} is malformed")]
    StoredRecordMalformed(StoredRecord),
    /// A record that the profile must hold is missing: the account binding with
    /// the sealed seed or the device id, which every profile holds from its
    /// creation, or the signed counter of a profile that published. The profile
    /// is damaged: an open repairs and writes nothing, and nothing new is
    /// signed. The error names no record, path or key.
    #[error("the profile is damaged: a record every profile holds is missing")]
    RecordMissing,
    /// The removal of a never-signed profile was asked for a profile whose state is another one:
    /// its first records were signed, or a recovery or a linking made it. An account may exist,
    /// so nothing was removed (ADR 0014 section 2.9.1).
    #[error("nothing was removed: this profile does not read as one that never signed its account")]
    NotNeverSigned,
    /// The removal of a never-signed profile was asked for a profile that is not exactly what
    /// the creation of an account writes: another record is there, one is missing, or the device
    /// is not the first one. Nothing was removed (ADR 0014 section 2.9.1). It names no record.
    #[error("nothing was removed: this profile is not exactly what a creation writes")]
    NotOnlyACreation,
    /// The cryptographic self-test of the process gave a wrong answer (ADR 0001
    /// section 2.15). No key file and no database was read or written.
    #[error(transparent)]
    SelfTestFailed(#[from] SelfTestFailed),
}

from_lower!(ProfileError {
    SeedError => Seed(SeedCause),
    LocalProtectionError => Protection(ProtectionCause),
    CryptoError => Crypto(CryptoCause),
    CoreError => Core(CoreCause),
    StoreError => Store(StoreCause),
});

/// The stored records of a profile whose bytes have a fixed layout and a strict
/// reader: each is refused as [`ProfileError::StoredRecordMalformed`] when it
/// is not exactly what the SDK writes. Public data only. New variants may be
/// added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredRecord {
    /// The device id of the profile (`1..=127`); nothing is rewritten over it.
    DeviceId,
    /// The mark that says a recovery from the seed made the profile.
    RecoveryMark,
    /// The signed bundle and batch of a publication in progress, and the node
    /// they are signed for (`publication.pending.v1`).
    PendingPublication,
    /// The highest bundle version and batch sequence this device signed
    /// (`publication.signed.v1`): nothing is signed over a damaged counter.
    SignedFloor,
    /// The time another node first refused the publication in progress
    /// (`publication.first_refusal.v1`): a damaged record never restarts or
    /// skips the 24 hours.
    FirstRefusal,
    /// The one-time prekeys that a moved or re-signed batch left behind
    /// (`publication.retired.v1`): no private key is kept or wiped by a damaged
    /// list.
    RetiredPrekeys,
    /// The version of the `DeviceList` that listed this device
    /// (`linking.listed.v1`): the publication after a restart refuses to go on
    /// without its floor.
    ListingVersion,
    /// The custody ledger of the one-time prekeys (`prekeys.custody.v1`): no
    /// key is stamped or kept by a damaged ledger.
    CustodyLedger,
    /// The signed bundle of the last static prekey rotation and its time
    /// (`prekeys.rotation.v1`): nothing is sent or rotated over a damaged
    /// record.
    RotationRecord,
}

impl StoredRecord {
    /// The error of a record of this kind that is not what the SDK writes.
    pub(crate) const fn malformed(self) -> ProfileError {
        ProfileError::StoredRecordMalformed(self)
    }

    /// The mapping of a refusal of the layout reader of `pigeon_core::record`
    /// to the error of this kind; the refusal itself is not kept (it names
    /// which structural rule fired, never a byte).
    pub(crate) fn refusing(self) -> impl Fn(LayoutError) -> ProfileError {
        move |_| self.malformed()
    }
}

impl std::fmt::Display for StoredRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::DeviceId => "the stored device id",
            Self::RecoveryMark => "the record that marks a profile made by a recovery",
            Self::PendingPublication => "the record of the publication in progress",
            Self::SignedFloor => "the record of the highest bundle and batch this device signed",
            Self::FirstRefusal => "the record of the first refusal of the publication in progress",
            Self::RetiredPrekeys => "the record of the retired one-time prekeys",
            Self::ListingVersion => "the record of the listing that listed this device",
            Self::CustodyLedger => "the custody ledger of the one-time prekeys",
            Self::RotationRecord => "the record of the last static prekey rotation",
        })
    }
}

/// Why a `STALE` answer to a resent publication could not be answered by a
/// signature of this device (the four cases of `pending_publication` `exits`).
/// Public data only: no floor number. Only [`NodeFaultCause::BeyondWindow`]
/// opens the exit of `RecoveryCandidate::give_up_stuck_publication`: the other
/// three are a node that answers badly, not a key that went on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeFaultCause {
    /// The floor the node reported is more than the window (1 024) above the
    /// highest number this device signed, and the numbers above both exist. A
    /// restored profile whose key published after the backup ends here, and so
    /// does a node that reports a floor it does not hold (the number is not
    /// signed, ADR 0014 section 2.9).
    BeyondWindow,
    /// The answer reported no floor, which only a faulty node does.
    NoCurrentReported,
    /// There is no number above the floor to sign: the largest `u64` is never
    /// signed, or the window itself does not exist for the highest number.
    NoSuccessor,
    /// The node answered `STALE` to the bytes this device had just signed again.
    StaleAfterResign,
}

impl std::fmt::Display for NodeFaultCause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::BeyondWindow => {
                "the floor it holds is further above what this device signed than a signature \
                 can answer, so this profile may be a restored copy of a key that went on, or \
                 the node is wrong"
            }
            Self::NoCurrentReported => "it answered stale and named no floor",
            Self::NoSuccessor => "there is no number above its floor that this device can sign",
            Self::StaleAfterResign => "it answered stale to the publication signed again",
        })
    }
}

/// Each error of the key protection as the profile error of the same meaning:
/// one variant to one variant, so a refusal of the key files reaches the caller
/// as it always did.
impl From<KeyProtectionError> for ProfileError {
    fn from(error: KeyProtectionError) -> Self {
        match error {
            KeyProtectionError::PasswordEncoding => Self::PasswordEncoding,
            KeyProtectionError::Password(cause) => cause.into(),
            KeyProtectionError::Seed(cause) => cause.into(),
            KeyProtectionError::Protection(cause) => cause.into(),
            KeyProtectionError::AccountMismatch => Self::AccountMismatch,
            KeyProtectionError::AlreadyExists => Self::AlreadyExists,
            KeyProtectionError::IncompleteCreation => Self::IncompleteCreation,
            KeyProtectionError::AlreadyOpen => Self::AlreadyOpen,
            KeyProtectionError::TargetRefused(refused) => Self::TargetRefused(refused),
            KeyProtectionError::Crypto(cause) => cause.into(),
            KeyProtectionError::Core(cause) => cause.into(),
            KeyProtectionError::Store(cause) => cause.into(),
            KeyProtectionError::KeyStoreSetUp(refusal) => Self::KeyStoreSetUp(refusal),
            KeyProtectionError::RecordMissing => Self::RecordMissing,
        }
    }
}

/// Takes the single-open lock of the profile file, except inside
/// [`Profile::sharing_the_file`] in a unit test.
pub(super) fn take_the_lock(database_path: &Path) -> Result<Box<dyn FileLock>, ProfileError> {
    #[cfg(test)]
    if super::sharing::is_on() {
        return Ok(Box::new(
            pigeon_key_protection::test_support::shared_lock::SharedLock,
        ));
    }
    Ok(Box::new(HeldLock::take(database_path)?))
}

#[cfg(test)]
mod key_protection_error_tests;
#[cfg(test)]
mod stored_record_tests;
