// SPDX-License-Identifier: AGPL-3.0-only
//! The error of opening or creating a profile ([`ProfileError`]) and the
//! single-open lock of the profile file that raises
//! [`ProfileError::AlreadyOpen`].

use std::path::Path;

use pigeon_core::{error::CoreError, record::LayoutError};
use pigeon_crypto::error::{CryptoError, LocalProtectionError, PasswordError, SeedError};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_platform::target_gate::TargetRefused;
use pigeon_store::error::StoreError;

use super::{held_lock::HeldLock, key_protection::SetUpRefusal};

/// Why a profile could not be opened or created. No variant carries the
/// password, the seed or a key.
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    /// The password bytes are not UTF-8 text.
    #[error("the password is not valid UTF-8 text")]
    PasswordEncoding,
    /// The password cannot be used (empty, too long, or, for a new profile, a
    /// code point that is not assigned).
    #[error(transparent)]
    Password(#[from] PasswordError),
    /// The seed is not canonical.
    #[error(transparent)]
    Seed(#[from] SeedError),
    /// The key wraps refused: a wrong password, or an edited key file.
    #[error(transparent)]
    Protection(#[from] LocalProtectionError),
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
    /// The profile is the one a recovery from the seed made and kept after a
    /// `DeviceList` of its own may have reached a node, and no verified list a
    /// node serves has shown the device listed yet (ADR 0025 section 2.8.4, the
    /// recovery paragraph, point 1). It is not a usable identity: no send,
    /// receive, linking or revocation. Finish the recovery with
    /// [`RecoveryCandidate::finish`](crate::recovery::RecoveryCandidate::finish)
    /// or give it up with
    /// [`RecoveryCandidate::give_up`](crate::recovery::RecoveryCandidate::give_up).
    #[error("the recovery of this profile is not finished; its device list is unconfirmed")]
    ListingUnconfirmed,
    /// A node answered `STALE` to a resent bundle or batch and no signature of
    /// this device can answer it (ADR 0014 section 2.6 rule (b), spec section 1,
    /// decision row "Re-sign window and publication exits"). `cause` says why;
    /// nothing was signed or written for that answer. The node at
    /// `node_address` (the address the publication was kept for) is at fault, or
    /// this profile is a restored copy whose key went on after the backup; the
    /// message of the cause says what to do. Public data only.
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
    /// This build runs on a native target the platform does not admit
    /// (`pigeon_platform::target_gate`): no key file, lock or database was
    /// created or read. Prints the one line of [`TargetRefused`], no path.
    #[error(transparent)]
    TargetRefused(TargetRefused),
    /// The account of the seed could not be derived.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The account could not be opened on the device.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// The key file or the database could not be used.
    #[error(transparent)]
    Store(#[from] StoreError),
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
    /// A record that every profile holds from its creation is missing: the
    /// account binding with the sealed seed, or the device id. The profile is
    /// damaged, never repaired by an open: nothing was written. The error names
    /// no record, path or key.
    #[error("the profile is damaged: a record every profile holds is missing")]
    RecordMissing,
}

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
/// signature of this device (the four cases of the module `exits` of
/// `pending_publication`). Public data only: no number of a floor is in it.
///
/// Only [`NodeFaultCause::BeyondWindow`] opens the exit of
/// [`RecoveryCandidate::give_up_stuck_publication`](crate::recovery::RecoveryCandidate::give_up_stuck_publication):
/// the other three are a node that answers badly, not a key that went on.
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

/// Maps the lock refusal to the typed profile error: a held lock is
/// [`ProfileError::AlreadyOpen`] and carries nothing, a refused target is
/// [`ProfileError::TargetRefused`], any other failure is an I/O error of the
/// store with only its kind.
fn lock_error(error: LockError) -> ProfileError {
    match error {
        LockError::AlreadyHeld => ProfileError::AlreadyOpen,
        LockError::TargetRefused(refused) => ProfileError::TargetRefused(refused),
        LockError::Io(source) => StoreError::from(source).into(),
    }
}

/// Takes the single-open lock of the profile file, except inside
/// [`Profile::sharing_the_file`] in a unit test.
pub(super) fn take_the_lock(database_path: &Path) -> Result<HeldLock, ProfileError> {
    #[cfg(test)]
    if super::sharing::is_on() {
        return Ok(HeldLock::Shared {});
    }
    ProfileLock::acquire(database_path)
        .map(HeldLock::Held)
        .map_err(lock_error)
}

#[cfg(test)]
mod stored_record_tests;
#[cfg(test)]
mod target_tests;
