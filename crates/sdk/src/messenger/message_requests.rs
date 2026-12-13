// SPDX-License-Identifier: AGPL-3.0-only
//! The open message requests a list shows, read from the profile file alone (ADR 0021 section 2.7,
//! ADR 0028 section 2.9).
//!
//! A request is an account whose first message was read and that the user did not accept: the
//! store lists the heads (`pigeon_store::message_requests::listing_in`). Each one is shown with the
//! time it was first seen, the trust state of its account and a name only from a profile that is
//! held for it and verifies against the keys its contact record pins: the claim a stranger makes
//! in a first message is never a name. A record that does not read back leaves the request out
//! and is counted, as for the contact list; only a failure of the database is an error. No node is
//! asked.

use pigeon_crypto::account::AccountId;

use super::{Messenger, contact_list::of_one_contact};
use crate::{
    error::SdkError,
    port::{DirectoryConnector, NodeConnector},
    profile::ContactTrust,
};

/// One open request: its account, when it was first seen (unix seconds), the display name of its
/// held and verified profile and the trust state its trust record stores. It names a stranger of
/// the user, so it has no `Debug`, `Clone`, `Display` or `Serialize`.
pub(crate) struct ListedMessageRequest {
    /// The account, as the stored contact of the request names it.
    pub(crate) account_id: AccountId,
    /// The unix seconds the request was first seen at.
    pub(crate) first_seen: u64,
    /// The display name of the profile held for the account, verified again; `None` when no
    /// profile is held, the held one is malformed or does not verify, or the contact record no
    /// longer verifies. May be empty.
    pub(crate) display_name: Option<String>,
    /// The trust state the profile stores for the account.
    pub(crate) trust: ContactTrust,
}

/// The open requests and how many could not be read. It holds the strangers of the user, so it has
/// no `Debug`, `Clone`, `Display` or `Serialize`.
pub(crate) struct MessageRequestListing {
    /// The requests, ascending by the bytes of their account.
    pub(crate) requests: Vec<ListedMessageRequest>,
    /// The heads and the requests left out because a record of theirs does not read back.
    pub(crate) unreadable: usize,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The open message requests (see the module documentation), with nothing sorted for display.
    /// Reads the store and writes nothing.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn listed_message_requests(&self) -> Result<MessageRequestListing, SdkError> {
        let stored = self.profile.listed_requests()?;
        let mut unreadable = stored.unreadable();
        let mut requests = Vec::with_capacity(stored.requests().len());
        for request in stored.requests() {
            let account_id = *request.account();
            let Some(trust) = of_one_contact(self.profile.contact_trust_crypto(&account_id))?
            else {
                unreadable += 1;
                continue;
            };
            let display_name = of_one_contact(self.listed_name(&account_id))?.flatten();
            requests.push(ListedMessageRequest {
                account_id,
                first_seen: request.head().first_seen(),
                display_name,
                trust,
            });
        }
        Ok(MessageRequestListing {
            requests,
            unreadable,
        })
    }
}
