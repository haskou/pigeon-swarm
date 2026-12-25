// SPDX-License-Identifier: AGPL-3.0-only
//! The open message requests a list shows, one page of them, read from the profile file alone (ADR
//! 0021 section 2.7, ADR 0028 section 2.9).
//!
//! A request is an account whose first message was read and that the user did not accept: the
//! store orders the heads and reads the contacts of the page
//! (`pigeon_store::message_requests::page_in`). Each request of the page is shown with the time it
//! was first seen, the trust state of its account and a name only from a profile that is held for
//! it and verifies against the keys its contact record pins: the claim a stranger makes in a first
//! message is never a name. A record that does not read back leaves the request out and is counted,
//! as for the contact list; only a failure of the database is an error. No node is asked.
//!
//! The device list of a request is not needed for any of it, so none of its device keys is checked:
//! a list of the most devices costs a page no more than the read of its bytes.

use pigeon_core::message_requests::AccountBytes;
use pigeon_crypto::account::AccountId;
use pigeon_store::{contacts::ContactIdentity, message_requests::RequestName};

use super::{Messenger, contact_list::of_one_contact, contact_profile::verified_again};
use crate::{
    contacts::StoredContact,
    error::SdkError,
    port::{DirectoryConnector, NodeConnector},
    profile::ContactTrust,
};

/// One open request: its account, when it was first seen (unix seconds), the display name of its
/// held and verified profile and the trust state its trust record stores. It names a stranger of
/// the user, so it has no `Debug`, `Clone`, `Display` or `Serialize`.
pub(crate) struct ListedMessageRequest {
    /// What a delete of many calls the request.
    pub(crate) request: RequestName,
    /// The account, as the stored contact of the request names it.
    pub(crate) account_id: AccountId,
    /// The unix seconds the request was first seen at.
    pub(crate) first_seen: u64,
    /// The display name of the profile held for the account, verified again; `None` when no
    /// profile is held, the held one is malformed or does not verify, or the identity document of
    /// the contact no longer verifies. May be empty.
    pub(crate) display_name: Option<String>,
    /// The trust state the profile stores for the account.
    pub(crate) trust: ContactTrust,
}

/// The requests of one page, the order of the whole list and what could not be read. It holds the
/// strangers of the user, so it has no `Debug`, `Clone`, `Display` or `Serialize`.
pub(crate) struct MessageRequestListing {
    /// The accounts of every open request, newest first.
    pub(crate) order: Vec<AccountBytes>,
    /// The requests of the page, in that order.
    pub(crate) requests: Vec<ListedMessageRequest>,
    /// The requests of the page that have a place in the order and no entry in `requests`,
    /// because their contact or their trust record does not read back.
    pub(crate) left_out: usize,
    /// The requests among `left_out` that a delete can remove: their trust record alone is damaged.
    pub(crate) left_out_names: Vec<RequestName>,
    /// The heads of the whole list that have no place in the order, because the head or the
    /// correspondent record does not read back.
    pub(crate) unreadable: usize,
    /// The requests among `unreadable` that a delete can be asked for: a damaged head of an account
    /// with no correspondent record.
    pub(crate) unreadable_names: Vec<RequestName>,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The page of the open message requests that starts at position `start` and holds at most
    /// `size` (see the module documentation). Reads the store and writes nothing.
    ///
    /// A request that has a held profile costs the signature checks of its identity document and
    /// of that profile; one with none costs no signature check.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database and for a size out of range.
    pub(crate) fn listed_message_requests(
        &self,
        start: usize,
        size: usize,
    ) -> Result<MessageRequestListing, SdkError> {
        let page = self.profile.request_page(start, size)?;
        let (mut left_out, unreadable) = (page.left_out(), page.unreadable());
        let unreadable_names = page.damaged_heads().to_vec();
        let mut left_out_names = Vec::new();
        let mut requests = Vec::with_capacity(page.rows().len());
        for row in page.rows() {
            let account_id = *row.contact().account_id();
            let Some(trust) = of_one_contact(self.profile.contact_trust_crypto(&account_id))?
            else {
                left_out += 1;
                left_out_names.push(row.name());
                continue;
            };
            requests.push(ListedMessageRequest {
                request: row.name(),
                account_id,
                first_seen: row.head().first_seen(),
                display_name: of_one_contact(self.requested_name(row.contact()))?.flatten(),
                trust,
            });
        }
        Ok(MessageRequestListing {
            order: page.into_order(),
            requests,
            left_out,
            left_out_names,
            unreadable,
            unreadable_names,
        })
    }

    /// The display name of the profile held for the `contact` of a request, verified again with
    /// the keys of its identity document, which is verified again first; `None` when no profile is
    /// held.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when the document or the held profile no longer verifies;
    /// [`SdkError::Store`] when a held row is malformed or states another version than its record.
    fn requested_name(&self, contact: &ContactIdentity) -> Result<Option<String>, SdkError> {
        let account_id = contact.account_id();
        // The held row is read first, without a signature: a request with no profile must not cost
        // the checks of its document on every read of the list.
        let Some(held) = self.profile.held_contact_profile(account_id)? else {
            return Ok(None);
        };
        let document = StoredContact::verified_identity_doc(
            account_id,
            contact.identity_pq(),
            contact.identity_doc(),
        )?;
        let verified = verified_again(&held, document.keys())?;
        Ok(Some(verified.content().display_name.clone()))
    }
}
