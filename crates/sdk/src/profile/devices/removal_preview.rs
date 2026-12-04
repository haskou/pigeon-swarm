// SPDX-License-Identifier: AGPL-3.0-only
//! What the exit of a stuck publication would remove, counted from the profile
//! and shown before the exit runs (ADR 0014 section 2.9 and section 8, row
//! "Exit of a publication stuck beyond the re-sign window").
//!
//! The exit gives up a key and removes its profile
//! ([`RecoveryCandidate::give_up_stuck_publication`](crate::recovery::RecoveryCandidate::give_up_stuck_publication)).
//! A recovery does not rebuild this device's data, so the user confirms what
//! goes: a [`RemovalPreview`] holds the account, the key and id, and one count
//! per family a recovery does not rebuild (contacts, accepted correspondents,
//! write grants, contacts with a session row, registered mailboxes). The
//! session count is a lower bound (a session with a non-contact is not
//! counted), never a silent zero. Only [`Profile::removal_preview`] makes one
//! (probe `removal_preview_is_not_made_by_hand`). The exit refuses a preview of
//! another profile or key, or with counts below the profile's now. It has
//! public data only and no `Serialize`.

use std::fmt;

use pigeon_crypto::account::AccountId;
use pigeon_store::{contacts, own_mailboxes, received_grants, sessions};

use crate::error::SdkError;
use crate::identifiers::AccountId as SdkAccountId;
use crate::identifiers::{DeviceAuthPublicKey, DeviceFingerprint, DeviceId};
use crate::profile::Profile;

/// How many records of each family a recovery does not rebuild the profile
/// holds. Counts only: no name, no key and no account of a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeldData {
    contacts: usize,
    correspondents: usize,
    write_grants: usize,
    sessions: usize,
    mailboxes: usize,
}

impl HeldData {
    /// Whether no family holds more than `confirmed` does.
    const fn is_within(&self, confirmed: &Self) -> bool {
        self.contacts <= confirmed.contacts
            && self.correspondents <= confirmed.correspondents
            && self.write_grants <= confirmed.write_grants
            && self.sessions <= confirmed.sessions
            && self.mailboxes <= confirmed.mailboxes
    }
}

/// What giving up a stuck profile removes, for the user to confirm. It names
/// the profile it was read from (account, device key and device id) and counts
/// the data of each family a recovery does not rebuild. No `Serialize`, `Clone`
/// or `Default`; it can be made only by
/// [`RecoveryCandidate::preview_stuck_publication`](crate::recovery::RecoveryCandidate::preview_stuck_publication).
pub struct RemovalPreview {
    account_id: AccountId,
    /// The full key, for the binding of the exit to this profile. Never shown:
    /// the accessors give the fingerprint.
    device_key: DeviceAuthPublicKey,
    device_id: DeviceId,
    held: HeldData,
}

impl RemovalPreview {
    /// The account of the profile.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(self.account_id)
    }

    /// The fingerprint of the device key the exit would revoke.
    #[must_use]
    pub fn device_fingerprint(&self) -> DeviceFingerprint {
        DeviceFingerprint::of(&self.device_key)
    }

    /// The id of the device in its account.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The contacts stored in the profile.
    #[must_use]
    pub const fn stored_contacts(&self) -> usize {
        self.held.contacts
    }

    /// The stored contacts that are accepted correspondents.
    #[must_use]
    pub const fn accepted_correspondents(&self) -> usize {
        self.held.correspondents
    }

    /// The write grants the profile holds, received or carried by a linking.
    #[must_use]
    pub const fn write_grants(&self) -> usize {
        self.held.write_grants
    }

    /// The stored contacts that hold a session row (a lower bound, see the
    /// module documentation).
    #[must_use]
    pub const fn contacts_with_a_session(&self) -> usize {
        self.held.sessions
    }

    /// The mailboxes this device registered.
    #[must_use]
    pub const fn mailboxes(&self) -> usize {
        self.held.mailboxes
    }

    /// Whether this preview was read from the profile `now` was read from: the
    /// same account, the same device key and the same device id.
    pub(crate) fn binds_to(&self, now: &Self) -> bool {
        self.account_id == now.account_id
            && self.device_key == now.device_key
            && self.device_id == now.device_id
    }

    /// Whether the profile `now` was read from holds no more data than this
    /// preview showed, family by family.
    pub(crate) const fn covers(&self, now: &Self) -> bool {
        now.held.is_within(&self.held)
    }
}

impl fmt::Display for RemovalPreview {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "Giving up this device revokes its key for good and removes this profile."
        )?;
        writeln!(
            formatter,
            "  device {} (fingerprint {})",
            self.device_id.get(),
            self.device_fingerprint()
        )?;
        writeln!(formatter, "  stored contacts: {}", self.held.contacts)?;
        writeln!(
            formatter,
            "  accepted correspondents: {}",
            self.held.correspondents
        )?;
        writeln!(formatter, "  write grants: {}", self.held.write_grants)?;
        writeln!(
            formatter,
            "  contacts with a stored session: {}",
            self.held.sessions
        )?;
        writeln!(formatter, "  mailboxes: {}", self.held.mailboxes)?;
        write!(
            formatter,
            "A key that published after the backup this profile was restored from is revoked \
             too: the revocation holds for every copy of the key. Your account and the other \
             devices stay as they are."
        )
    }
}

impl fmt::Debug for RemovalPreview {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemovalPreview")
            .field("device_id", &self.device_id.get())
            .field("device_fingerprint", &self.device_fingerprint().to_string())
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl Profile {
    /// Counts what giving this profile up would remove, for the user to confirm
    /// first. Reads the store only; nothing is written or sent. Errors:
    /// [`SdkError::Store`] for a record the store cannot read, `Sqlite`.
    pub(crate) fn removal_preview(&self) -> Result<RemovalPreview, SdkError> {
        Ok(RemovalPreview {
            account_id: *self.account_id(),
            device_key: DeviceAuthPublicKey::from_crypto(self.signer().public_key()?),
            device_id: self.device_id(),
            held: self.held_data()?,
        })
    }

    /// The count of each family, from the store.
    fn held_data(&self) -> Result<HeldData, SdkError> {
        let stored = contacts::stored_account_ids(&self.database)?;
        let session_keys = sessions::held_session_keys(&self.database)?;
        let sessions = stored
            .iter()
            .filter_map(|listed| listed.as_ref().ok())
            .filter(|account| session_keys.holds_account(account))
            .count();
        Ok(HeldData {
            contacts: stored.len(),
            correspondents: self.carried_correspondents()?.accounts.len(),
            write_grants: received_grants::held(&self.database)?.len(),
            sessions,
            mailboxes: own_mailboxes::networks(&self.database)?.len(),
        })
    }
}

#[cfg(test)]
mod tests;
