// SPDX-License-Identifier: AGPL-3.0-only
//! Why a blob could not be opened by the receiving side of a profile (see the
//! module documentation of [`super`]). The class of each variant, whether the
//! blob can never open or is kept for the next read, is decided in
//! `messenger/receiver/refusal.rs`, which matches every variant.

use pigeon_core::error::CoreError;
use pigeon_crypto::session::record::SessionRecordError;
use pigeon_store::error::{ContactError, PrekeyError, SessionError, StoreError};

use crate::error::SdkError;

/// Why a blob could not be opened with the profile's held prekeys. No variant
/// carries a key, a plaintext or a blob.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
    /// The profile holds no private prekeys: nothing was published, so no
    /// first message can be accepted.
    #[error("the profile holds no private prekeys")]
    NoHeldPrekeys,
    /// The one-time prekey the first message spent was already spent (another
    /// handle or process accepted a first message with it). The plaintext is
    /// not handed out and the prekey record is unchanged. When the stale step
    /// learned a revocation, that revocation is stored and the session rows of
    /// the keys it newly revoked are deleted, unless the swap of that write was
    /// lost on every attempt; nothing else of the message is stored.
    #[error("the one-time prekey of this first message was already spent")]
    PrekeyAlreadySpent,
    /// Another handle or process kept replacing the held record or the
    /// contact; the blob was not accepted. It is safe to read it again.
    #[error("the held prekeys or the contact kept changing while the message was accepted")]
    Contended,
    /// The records the sender attached, or the contact stored for it, were
    /// refused by the contact rules: a signature, the account, a pinned key, a
    /// fork of the held `DeviceList`. No prekey was spent and no session was
    /// stored; when the stale step learned a revocation, that revocation is
    /// stored and the session rows of the keys it newly revoked are deleted.
    #[error(transparent)]
    Records(#[from] SdkError),
    /// The device list in effect, the held one joined with the attached one,
    /// names no active holder of the device id the message claims, so there is
    /// no device key to bind it to. No prekey was spent and no session was
    /// stored; when the stale step learned a revocation, that revocation is
    /// stored and the session rows of the keys it newly revoked are deleted.
    #[error("no active device of the sender holds the claimed device id")]
    NoActiveHolder,
    /// A message that names the own account claims a device id the held own
    /// list gives to no active key that the observed set allows, or the
    /// binding of the first message fails under the key it does hold (spec
    /// section 3.10.4 point 4). Nothing was stored. The receiver answers it
    /// with one learning fetch per profile open and opens the blob once more;
    /// this refusal is the final result of that second open.
    #[error("the held own list names no usable holder of the claimed device id")]
    OwnHolderNotKept,
    /// The held record could not be read or replaced. For a bound message
    /// whose commit failed, no prekey was spent and no session was stored; when
    /// the stale step learned a revocation, that revocation is stored unless
    /// this error came from storing it.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The blob did not open.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// The envelope carries the own classical identity key and a `pq_key_hash`
    /// claim that is not the own one, so it names another account (spec
    /// section 3.11.3 step 1; `AccountId` v2: one classical key belongs to
    /// many accounts). Refused before any decrypt: no prekey read or spent, no
    /// contact, session or notice stored. No notice is raised, because the
    /// claim is unsigned and a notice built on it would be a forgeable alarm.
    #[error("the envelope has the own identity key and the claim of another account")]
    OwnKeyForeignClaim,
}

/// A compare-and-swap lost to another handle is contention, to be retried from
/// the records that won (a base key stored since the open too: the retry's open
/// refuses it as a replay); every other error is returned as it is.
pub(super) fn contention(error: impl Into<ReceiveError>) -> ReceiveError {
    match error.into() {
        ReceiveError::Records(SdkError::Store(
            StoreError::Contact(ContactError::ContactChanged | ContactError::TrustChanged)
            | StoreError::Prekey(PrekeyError::PrivatePrekeysChanged)
            | StoreError::Session(
                SessionError::SessionRecordChanged | SessionError::SeenBaseKeyStored,
            ),
        ))
        | ReceiveError::Store(
            StoreError::Contact(ContactError::ContactChanged | ContactError::TrustChanged)
            | StoreError::Prekey(PrekeyError::PrivatePrekeysChanged)
            | StoreError::Session(
                SessionError::SessionRecordChanged | SessionError::SeenBaseKeyStored,
            ),
        )
        | ReceiveError::Core(CoreError::SessionRecord(SessionRecordError::CommitConflict)) => {
            ReceiveError::Contended
        }
        other => other,
    }
}
