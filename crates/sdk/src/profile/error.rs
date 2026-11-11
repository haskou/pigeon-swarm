// SPDX-License-Identifier: AGPL-3.0-only
//! The error of opening or creating a profile ([`ProfileError`]) and the
//! single-open lock of the profile file that raises
//! [`ProfileError::AlreadyOpen`] (card PS-730).

use std::path::Path;

use pigeon_core::error::CoreError;
use pigeon_crypto::error::{CryptoError, LocalProtectionError, PasswordError, SeedError};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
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
    /// The profile belongs to another account than the seed derives (PS-411).
    /// Neither the seed nor either account id is in the error.
    #[error("the profile belongs to another account than this seed")]
    AccountMismatch,
    /// The profile holds another device id than the one asked for (ADR 0025
    /// A9): a device keeps the id it was created with.
    #[error("the profile holds another device id")]
    DeviceIdMismatch,
    /// The stored device id is not one id of `1..=127`; nothing is rewritten
    /// over it.
    #[error("the stored device id is malformed")]
    DeviceIdMalformed,
    /// A profile already exists at this path: a new one is not made over it.
    #[error("a profile already exists at this path")]
    AlreadyExists,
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
    /// The record that says a recovery made this profile is not exactly what
    /// the SDK writes: local corruption, nothing is rewritten over it.
    #[error("the record that marks a profile made by a recovery is malformed")]
    RecoveryMarkMalformed,
    /// The record of a publication that was started (card PS-817) is not
    /// exactly what the SDK writes: local corruption. It is never read as "no
    /// record", and nothing is rewritten over it.
    #[error("the record of the publication in progress is malformed")]
    PendingPublicationMalformed,
    /// The record of the highest bundle version and batch sequence this device
    /// signed (`publication.signed.v1`) is not exactly what the SDK writes:
    /// local corruption. It is never read as "no record", and nothing is
    /// signed or rewritten over it.
    #[error("the record of the highest bundle and batch this device signed is malformed")]
    SignedFloorMalformed,
    /// A node answered `STALE` to a resent bundle or batch and no signature of
    /// this device can answer it (ADR 0014 section 2.6 rule (b), spec section 1,
    /// decision row "Re-sign window and publication exits"): the floor it
    /// reported is more than 1 024 above the highest number this device signed,
    /// it reported none, there is no number above it, or it answered `STALE` to
    /// the bytes signed again. Nothing was signed or written for that answer;
    /// the node at `node_address` (the address the publication was kept for) is
    /// at fault, and the publication goes on at another node.
    #[error(
        "the node at {node_address} refused the publication with a floor this device cannot answer"
    )]
    PublicationNodeFault {
        /// The address of the node the publication is signed for.
        node_address: String,
    },
    /// The publication record, the signed counter or the sealed private
    /// prekeys changed between the read and the write of a publication: another
    /// handle wrote them. Nothing was written; read the state again.
    #[error("the publication in progress changed while it was being written")]
    PublicationChanged,
    /// The record of the `DeviceList` version that listed this device (card
    /// PS-817) is not exactly what the activation writes: local corruption.
    /// The publication after a restart refuses to go on without its floor.
    #[error("the record of the listing that listed this device is malformed")]
    ListingVersionMalformed,
    /// Another handle, in this process or in another one, has this profile
    /// open (card PS-730): a profile file has exactly one open `Profile` at a
    /// time, because that object owns the one linking state of the profile.
    /// Close the other handle (the desktop client, `pigeon receive`, a bot)
    /// and open again. The error carries no path.
    #[error("the profile is already open in another handle or process")]
    AlreadyOpen,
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
    /// the record of its attempt (ADR 0008 section 2.10, card PS-959): temporary,
    /// so the user retries, or takes the password-only choice
    /// ([`FirstRunChoice`](super::FirstRunChoice)), which creates a T2 profile.
    #[error(transparent)]
    KeyStoreSetUp(SetUpRefusal),
    /// The profile keeps no sealed seed: it was made before PS-826 and no open
    /// with its seed has sealed it yet. Open it once with the seed (that open
    /// seals it), then the password alone opens it. Nothing was written.
    #[error("the profile keeps no seed yet; open it once with the seed")]
    SeedNotStored,
}

/// Maps the lock refusal to the typed profile error: a held lock is
/// [`ProfileError::AlreadyOpen`] and carries nothing, any other failure is an
/// I/O error of the store with only its kind.
fn lock_error(error: LockError) -> ProfileError {
    match error {
        LockError::AlreadyHeld => ProfileError::AlreadyOpen,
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
