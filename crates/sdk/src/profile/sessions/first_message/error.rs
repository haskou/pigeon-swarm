// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: each variant documents its cause.
//!
//! Why a blob could not be opened by the receiving side of a profile (see the
//! module documentation of [`super`]). The class of each variant, whether the
//! blob can never open or is kept for the next read, is decided in
//! `messenger/receiver/refusal.rs`, which matches every variant.

use pigeon_core::{
    base_key_list::BaseKeysFull, error::CoreError, message_requests::RequestRefusal,
    seen_messages::SenderTimeRefusal,
};
use pigeon_crypto::session::record::SessionRecordError;
use pigeon_store::error::{ContactError, PrekeyError, SessionError, StoreError};

use crate::error::{CoreCause, SdkError, StoreCause, from_lower};

/// Why a blob could not be opened with the profile's held prekeys. No variant
/// carries a key, a plaintext or a blob. Unless a variant says otherwise, no
/// prekey was spent and no session stored; a revocation the stale step learned
/// is stored with the deletion of its newly revoked keys' session rows, unless
/// its swap was lost on every attempt.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReceiveError {
    /// The profile holds no private prekeys (nothing was published).
    #[error("the profile holds no private prekeys")]
    NoHeldPrekeys,
    /// The one-time prekey the first message spent was already spent by another
    /// handle or process. The plaintext is not handed out and the prekey record
    /// is unchanged.
    #[error("the one-time prekey of this first message was already spent")]
    PrekeyAlreadySpent,
    /// Another handle kept replacing the held record or the contact; the blob
    /// was not accepted and is safe to read again.
    #[error("the held prekeys or the contact kept changing while the message was accepted")]
    Contended,
    /// The attached records, or the contact stored for the sender, were refused
    /// by the contact rules: a signature, the account, a pinned key, a fork.
    #[error(transparent)]
    Records(#[from] SdkError),
    /// The list in effect (held joined with attached) names no active holder of
    /// the claimed device id, so there is no device key to bind to.
    #[error("no active device of the sender holds the claimed device id")]
    NoActiveHolder,
    /// A message that names the own account claims a device id the held own
    /// list gives to no active key the observed set allows, or the binding
    /// fails under the key it does hold (spec section 3.10.4 point 4). Nothing
    /// was stored. The receiver answers with one learning fetch per open and
    /// opens the blob once more; this is the result of that second open.
    #[error("the held own list names no usable holder of the claimed device id")]
    OwnHolderNotKept,
    /// The message opened on the stored session of a device of an accepted correspondent that no
    /// list served in this open confirmed, and the inbox was made for a receiver that fetches
    /// the list of such a contact before it names the sender
    /// (`ProfileInbox::asking_for_contact_lists`). The open was rolled back whole: the ratchet,
    /// the prekeys, the seen ids, the history and the contacts are as before. The receiver
    /// fetches the list and opens the blob once more; while no node answers, the blob waits at
    /// the node, and is then opened with no sender when the hold ends (`list_due.rs`). An inbox
    /// that was not asked for it never returns it.
    #[error("the list of the sender is due before the message is opened for good")]
    ContactListDue,
    /// The held record could not be read or replaced; a revocation the stale
    /// step learned is stored unless this error came from storing it.
    #[error(transparent)]
    Store(StoreCause),
    /// The blob did not open.
    #[error(transparent)]
    Core(CoreCause),
    /// The message was opened, and the id of its text is one this device showed already (a
    /// late replica or a sealed copy): it is not shown again and the blob is done. The ratchet
    /// step is stored, except for the first message of an account that has no request yet:
    /// nothing is stored then, so a text the user deleted builds no request again. The id of a
    /// text never leaves this error.
    #[error("the message was shown already")]
    AlreadyShown,
    /// The message was opened, and the sender time of its text is above the clock of this device
    /// plus the ahead limit: the text is not shown, and nothing else is stored or acknowledged.
    /// The ratchet step is stored, except for the first message of an account that has no
    /// request yet. The sender time never leaves this error.
    #[error("the sender time of the message is ahead of this device")]
    SenderTimeAhead,
    /// The message was opened, and its id is not in the seen ids but its sender time is at or
    /// below the eviction watermark of its sender or the floor: the text may have been shown
    /// before and is not shown again, nothing else is stored or acknowledged. The ratchet step
    /// is stored, except for the first message of an account that has no request yet. The
    /// sender time never leaves this error.
    #[error("the message is at or below the eviction watermark of its sender")]
    AtOrBelowWatermark,
    /// The envelope carries the own classical identity key and a `pq_key_hash`
    /// claim that is not the own one, so it names another account (spec section
    /// 3.11.3 step 1). Refused before any decrypt: no prekey read or spent,
    /// nothing stored. No notice is raised: the claim is unsigned, so a notice
    /// on it would be a forgeable alarm.
    #[error("the envelope has the own identity key and the claim of another account")]
    OwnKeyForeignClaim,
    /// The profile holds the most message requests and none of them can be evicted (each one
    /// failed to read back). The message is refused for good, never kept for a retry, so it
    /// cannot pin the read window; nothing of it was stored.
    #[error("the profile holds the most message requests and none can be evicted")]
    RequestCapFull,
    /// The session rows of the request that sent the message would hold more bytes than a request
    /// may keep (ADR 0014 section 2.6.2). Nothing of the message was stored.
    #[error("the session rows of the message request are over their byte bound")]
    RequestSessionTooLarge,
    /// The sender account lists as many live base keys as its cap (ADR 0014 section 2.6.2): the
    /// fresh state of the message is refused for good and nothing of it was stored; the held
    /// states of the account still open.
    #[error("the sender account lists as many live base keys as its cap")]
    BaseKeysFull,
    /// The profile refuses first messages from strangers and the account the message names is one
    /// (`pigeon_core::message_requests::is_stranger`). The message was not decrypted, or its commit
    /// was rolled back because the setting was turned on meanwhile: no prekey is spent and nothing
    /// is stored.
    #[error("the profile refuses first messages from strangers")]
    StrangerRefused,
    /// The first message of an account that the user did not accept and that has no open request
    /// carries no text (a write grant alone): it would make a request with nothing to read. It is
    /// refused for good and nothing of it was stored: no contact, session, base key or request,
    /// no prekey was spent and no other request was evicted.
    #[error("a first message with no text makes no message request")]
    RequestWithoutText,
}

impl From<RequestRefusal> for ReceiveError {
    fn from(refusal: RequestRefusal) -> Self {
        match refusal {
            RequestRefusal::CapFull => Self::RequestCapFull,
            RequestRefusal::SessionTooLarge => Self::RequestSessionTooLarge,
            RequestRefusal::Stranger => Self::StrangerRefused,
        }
    }
}

impl From<BaseKeysFull> for ReceiveError {
    fn from(_: BaseKeysFull) -> Self {
        Self::BaseKeysFull
    }
}

impl From<SenderTimeRefusal> for ReceiveError {
    fn from(refusal: SenderTimeRefusal) -> Self {
        match refusal {
            SenderTimeRefusal::SenderTimeAhead => Self::SenderTimeAhead,
            SenderTimeRefusal::AtOrBelowWatermark => Self::AtOrBelowWatermark,
        }
    }
}

from_lower!(ReceiveError {
    StoreError => Store(StoreCause),
    CoreError => Core(CoreCause),
});

/// A compare-and-swap lost to another handle is contention, to be retried from
/// the records that won (a base key stored since the open too: the retry's open
/// refuses it as a replay); every other error is returned as it is.
pub(super) fn contention(error: impl Into<ReceiveError>) -> ReceiveError {
    match error.into() {
        ReceiveError::Records(SdkError::Store(StoreCause(
            StoreError::Contact(ContactError::ContactChanged | ContactError::TrustChanged)
            | StoreError::Prekey(PrekeyError::PrivatePrekeysChanged)
            | StoreError::Session(
                SessionError::SessionRecordChanged | SessionError::SeenBaseKeyStored,
            ),
        )))
        | ReceiveError::Store(StoreCause(
            StoreError::Contact(ContactError::ContactChanged | ContactError::TrustChanged)
            | StoreError::Prekey(PrekeyError::PrivatePrekeysChanged)
            | StoreError::Session(
                SessionError::SessionRecordChanged | SessionError::SeenBaseKeyStored,
            ),
        ))
        | ReceiveError::Core(CoreCause(CoreError::SessionRecord(
            SessionRecordError::CommitConflict,
        ))) => ReceiveError::Contended,
        other => other,
    }
}
