// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the profile of a contact (ADR 0011 section 2.6.4; ADR 0014 section 2.9).
//!
//! The only path from served bytes to a profile a front end can show is
//! `pigeon_core::profile_record::read_contact_profile`, with the keys of the contact record this
//! profile pins (never a key from the served profile or a served document) and the version of the
//! profile held for the contact as the floor. The held profile is replaced in one compare-and-swap
//! and only by a verified newer one; a refused record changes nothing. The pictures are checked
//! after the signatures, and a picture that fails is dropped with the record kept.
//!
//! [`Messenger::fetch_contact_profile`] asks the nodes of the contact's card and
//! [`Messenger::contact_profile`] shows what is held, verified again: the held bytes are the only
//! thing shown, so a damaged row is an error and never a profile.

use pigeon_core::profile_record::{
    ContactProfileVerdict, HeldProfileBytes, ProfileRecordError, check_received_pictures,
    read_contact_profile, verify_held_profile,
};
use pigeon_crypto::{
    account::AccountId,
    identity_records::{AccountKeys, profile::VerifiedProfile},
};
use pigeon_proto::directory::ErrorCode;
use pigeon_store::{
    contacts::SignedRecord,
    error::{ContactError, StoreError},
};

use super::Messenger;
use crate::{
    directory::FetchKind,
    error::{ProfileRecordCause, RecordCause, SdkError, TransportError},
    identifiers::{AccountId as SdkAccountId, NetworkId},
    mailbox_vault::MailboxVault as _,
    messaging_target::AsMessagingTarget,
    port::{DirectoryConnector, NodeConnector},
    public_profile::{ContactProfileFetch, PublicProfile},
};

/// The error of a served or held profile that the reader refused.
fn reading_error(error: ProfileRecordError) -> SdkError {
    match error {
        ProfileRecordError::Record(error) => SdkError::PeerRecord(RecordCause(error)),
        ProfileRecordError::Core(error) => error.into(),
        ProfileRecordError::Crypto(error) => error.into(),
        refused @ ProfileRecordError::Picture { .. } => {
            SdkError::ProfileRefused(ProfileRecordCause(refused))
        }
    }
}

/// What one node of the card said about the profile.
enum NodeSaid {
    /// A verdict: the node served the held record, or a newer one that verified.
    Verdict(ContactProfileFetch),
    /// The node holds no profile for the account.
    NotPublished,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Asks the directory nodes of `target` in `network`, in card order, for the profile of the contact it
    /// names, and holds the first newer one that verifies (see the module documentation). The held
    /// profile is shown by [`Messenger::contact_profile`]. `target` is a
    /// [`ContactCard`](crate::ContactCard) or a [`MessagingTarget`](crate::MessagingTarget).
    ///
    /// Nothing is sent but the fetch of each node asked, and the asking stops at the first node
    /// that gives a verdict. A node that fails or serves a record the reader refuses is skipped; a
    /// record that no node served in a form that verifies is an error.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::ProfileNotAContact`] when
    /// this profile holds no contact for the account of `target` (no node is asked);
    /// [`SdkError::PeerRecord`] with the first refusal of a served record (`WrongAccount`,
    /// `NotNewer`, `InvalidSignature`, a refused encoding); [`SdkError::Transport`] when no node
    /// answered; [`SdkError::Store`] when the held profile cannot be kept or was changed by
    /// another task.
    pub async fn fetch_contact_profile<T: AsMessagingTarget + ?Sized>(
        &self,
        network: &NetworkId,
        target: &T,
    ) -> Result<ContactProfileFetch, SdkError> {
        let target = target.messaging_target();
        let card = target.card();
        let _ = self.profile.refuse_when_removed()?;
        let account_id = self
            .profile
            .held_contact_account_crypto(card)?
            .ok_or(SdkError::ProfileNotAContact)?;
        let contact = self
            .profile
            .contact_crypto(&account_id)?
            .ok_or(SdkError::ProfileNotAContact)?;
        let keys = contact.identity_doc_crypto().keys();
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = target.nodes(&addresses)?;
        let mut first_refusal: Option<SdkError> = None;
        let mut first_transport: Option<SdkError> = None;
        let mut not_published = false;
        for address in nodes.intro {
            match self.ask_node(network, address, &account_id, keys).await {
                Ok(NodeSaid::Verdict(verdict)) => return Ok(verdict),
                Ok(NodeSaid::NotPublished) => not_published = true,
                Err(failed @ SdkError::Transport(_)) => {
                    first_transport.get_or_insert(failed);
                }
                Err(refused) => {
                    first_refusal.get_or_insert(refused);
                }
            }
        }
        match (first_refusal, first_transport) {
            (Some(refused), _) => Err(refused),
            (None, _) if not_published => Ok(ContactProfileFetch::NotPublished),
            (None, Some(failed)) => Err(failed),
            (None, None) => Err(SdkError::NoNodeAddress),
        }
    }

    /// What the node at `address` serves for `account_id`, judged against the held profile.
    async fn ask_node(
        &self,
        network: &NetworkId,
        address: &str,
        account_id: &AccountId,
        keys: &AccountKeys,
    ) -> Result<NodeSaid, SdkError> {
        let mut directory = self.directory_in(network.as_proto(), address).await?;
        let served = match directory
            .fetch_record(FetchKind::Profile, *account_id.as_bytes())
            .await
        {
            Ok(bytes) => bytes,
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::NotFound,
                ..
            }) => return Ok(NodeSaid::NotPublished),
            Err(error) => return Err(error.into()),
        };
        // Read after the fetch: the floor is what is held when the answer is judged.
        let held = self.profile.held_contact_profile(account_id)?;
        let verdict = read_contact_profile(
            &served,
            keys,
            held.as_ref().map(|held| HeldProfileBytes {
                version: held.version(),
                bytes: held.bytes(),
            }),
        )
        .map_err(reading_error)?;
        match verdict {
            ContactProfileVerdict::Unchanged => {
                Ok(NodeSaid::Verdict(ContactProfileFetch::Unchanged))
            }
            ContactProfileVerdict::Newer(verified) => {
                let record = SignedRecord::new(verified.version(), served)?;
                self.profile
                    .hold_contact_profile(account_id, held.as_ref(), &record)?;
                let pictures = check_received_pictures(verified.content());
                Ok(NodeSaid::Verdict(ContactProfileFetch::Updated(
                    PublicProfile::of(&verified, pictures),
                )))
            }
        }
    }

    /// The profile held for the contact `account`, verified again with the keys the contact record
    /// pins, or `None` when no profile was fetched yet. Asks no node.
    ///
    /// # Errors
    /// [`SdkError::ProfileNotAContact`] when this profile holds no contact for `account`;
    /// [`SdkError::PeerRecord`] when the held bytes no longer verify (nothing is shown);
    /// [`SdkError::Store`] when the held row is malformed.
    pub fn contact_profile(
        &self,
        account: &SdkAccountId,
    ) -> Result<Option<PublicProfile>, SdkError> {
        let Some(verified) = self.held_profile_verified(account.as_crypto())? else {
            return Ok(None);
        };
        let pictures = check_received_pictures(verified.content());
        Ok(Some(PublicProfile::of(&verified, pictures)))
    }

    /// The record held as the profile of the contact `account`, verified again with the keys the
    /// contact record pins, or `None` when no profile was fetched yet: the one path every part of
    /// a held profile is shown through. Asks no node.
    ///
    /// # Errors
    /// As [`Messenger::contact_profile`].
    pub(super) fn held_profile_verified(
        &self,
        account: &AccountId,
    ) -> Result<Option<VerifiedProfile>, SdkError> {
        let contact = self
            .profile
            .contact_crypto(account)?
            .ok_or(SdkError::ProfileNotAContact)?;
        let Some(held) = self.profile.held_contact_profile(account)? else {
            return Ok(None);
        };
        verified_again(&held, contact.identity_doc_crypto().keys()).map(Some)
    }
}

/// The profile `held` for a contact, verified again with the `keys` its contact record pins: the
/// one body every read of a held profile goes through.
///
/// # Errors
/// [`SdkError::PeerRecord`] when the held bytes no longer verify; [`SdkError::Store`] when the
/// held row states another version than its record.
pub(super) fn verified_again(
    held: &SignedRecord,
    keys: &AccountKeys,
) -> Result<VerifiedProfile, SdkError> {
    let verified = verify_held_profile(held.bytes(), keys).map_err(reading_error)?;
    if verified.version() != held.version() {
        return Err(StoreError::Contact(ContactError::ContactProfileMalformed).into());
    }
    Ok(verified)
}

#[cfg(test)]
mod tests;
