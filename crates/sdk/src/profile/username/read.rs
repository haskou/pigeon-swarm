// SPDX-License-Identifier: AGPL-3.0-only
//! Reading handles (spec 3.6.4, "Lookup" and "Search by name"): a lookup by full
//! handle and a search by bare name, each checked record by record through
//! [`verify_served`] before anything is shown.
//!
//! A lookup says, per account under the key, `Found` or `Withdrawn` (the newest
//! record of that account is a withdrawal), and `NotFound` when nothing valid is
//! under the key. A search lists `Found` accounts only: a withdrawal drops the
//! older entry of its account and is never listed.

use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::handle_entry::VerifiedHandleEntry;
use pigeon_proto::directory::handle_limits::{
    HANDLE_INDEX_KEY_BYTES, HANDLES_PER_RESPONSE, MAX_ACCOUNTS_PER_NAME_KEY,
};
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::{UsernameConfig, UsernameError, UsernameNode, verify_served};
use crate::error::TransportError;
use crate::linking_code::CheckCode;
use crate::profile::{Profile, wall_clock::unix_seconds};

/// Pages a search reads at most: the name key holds at most
/// `MAX_ACCOUNTS_PER_NAME_KEY` accounts, a page holds `HANDLES_PER_RESPONSE`.
const MAX_SEARCH_PAGES: usize = MAX_ACCOUNTS_PER_NAME_KEY.div_ceil(HANDLES_PER_RESPONSE);

/// One page of the records under a name key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandlesPage {
    /// Whole records as the node stores them.
    pub records: Vec<Vec<u8>>,
    /// The account id to continue after, when a further page may exist.
    pub next_after: Option<[u8; ACCOUNT_ID_BYTES]>,
    /// The most accounts the node holds under the key that was read: its own
    /// setting, which may be below the protocol maximum.
    pub key_capacity: u32,
}

/// One account that holds a record under a key, as the client verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccountHandle {
    /// The account id.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The canonical name.
    pub name: HandleName,
    /// The `version` of the account's newest record under the key.
    pub version: u64,
    /// The `published_at` of that record.
    pub published_at: u64,
}

impl AccountHandle {
    fn of(entry: &VerifiedHandleEntry) -> Self {
        Self {
            account_id: *entry.account_id().as_bytes(),
            name: entry.name().clone(),
            version: entry.version(),
            published_at: entry.published_at(),
        }
    }

    /// The account number of the account that the directory answered for the name. It says
    /// which account holds the name there, and is no proof of who the person is.
    #[must_use]
    pub fn account_number(&self) -> CheckCode {
        CheckCode::of_hash_bytes(&self.account_id)
    }
}

/// One account whose newest record under a full-handle key is a withdrawal, as the client
/// verified it. It is a type of its own, with no conversion to [`AccountHandle`], so a
/// withdrawn handle cannot be passed where an entry to add as a contact is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WithdrawnHandle {
    /// The account id.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The canonical name the account withdrew.
    pub name: HandleName,
    /// The `version` of the withdrawal.
    pub version: u64,
    /// The `published_at` of the withdrawal.
    pub published_at: u64,
}

impl WithdrawnHandle {
    fn of(entry: &VerifiedHandleEntry) -> Self {
        Self {
            account_id: *entry.account_id().as_bytes(),
            name: entry.name().clone(),
            version: entry.version(),
            published_at: entry.published_at(),
        }
    }
}

/// What an account says under a full-handle key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookedUp {
    /// The account's newest record is an entry.
    Found(AccountHandle),
    /// The account's newest record is a withdrawal: the key still tells whose
    /// name it was.
    Withdrawn(WithdrawnHandle),
}

/// The answer to a lookup by full handle.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandleLookup {
    /// No valid record is under the key.
    NotFound,
    /// The accounts under the key, one each. More than one means several
    /// accounts use this handle and the client flags it.
    Accounts(Vec<LookedUp>),
}

impl Profile {
    /// Looks up `name#suffix` in `network`.
    ///
    /// # Errors
    /// [`UsernameError`] when the clock or the request fails. A record that does
    /// not verify is dropped, not an error.
    pub async fn lookup_handle<N: UsernameNode>(
        &self,
        network: &NetworkId,
        name: &HandleName,
        suffix: &HandleSuffix,
        config: &UsernameConfig,
        node: &mut N,
    ) -> Result<HandleLookup, UsernameError> {
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let key = *HandleIndexKey::full_handle(name, suffix).as_bytes();
        let served = node.lookup_handle(network, key).await?;
        let found = verify_served(&served, network, IndexKind::FullHandle, key, config, now);
        if found.is_empty() {
            return Ok(HandleLookup::NotFound);
        }
        Ok(HandleLookup::Accounts(
            found
                .iter()
                .map(|entry| match entry.kind() {
                    HandleKind::Entry => LookedUp::Found(AccountHandle::of(entry)),
                    HandleKind::Withdrawal => LookedUp::Withdrawn(WithdrawnHandle::of(entry)),
                })
                .collect(),
        ))
    }

    /// Searches `name` in `network`: the accounts whose newest record under the
    /// name key is an entry. An empty list is a normal result. The results are
    /// untrusted and may be incomplete (a name key can be filled).
    ///
    /// # Errors
    /// [`UsernameError`] when the clock or a request fails.
    pub async fn search_handles<N: UsernameNode>(
        &self,
        network: &NetworkId,
        name: &HandleName,
        config: &UsernameConfig,
        node: &mut N,
    ) -> Result<Vec<AccountHandle>, UsernameError> {
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let key = *HandleIndexKey::name(name).as_bytes();
        let served = read_name_key(node, network, key).await?.records;
        Ok(
            verify_served(&served, network, IndexKind::Name, key, config, now)
                .iter()
                .filter(|entry| entry.kind() == HandleKind::Entry)
                .map(AccountHandle::of)
                .collect(),
        )
    }
}

/// What a read of a name key found.
pub(super) struct NameKey {
    /// Every record, page by page, at most [`MAX_SEARCH_PAGES`] pages.
    pub(super) records: Vec<Vec<u8>>,
    /// The most accounts the node holds under the key (its last page says).
    pub(super) key_capacity: u32,
}

/// Every record of a name key, page by page, at most [`MAX_SEARCH_PAGES`] pages.
pub(super) async fn read_name_key<N: UsernameNode>(
    node: &mut N,
    network: &NetworkId,
    name_key: [u8; HANDLE_INDEX_KEY_BYTES],
) -> Result<NameKey, TransportError> {
    let mut records = Vec::new();
    let mut key_capacity = 0;
    let mut after = None;
    for _ in 0..MAX_SEARCH_PAGES {
        let page = node.search_handles(network, name_key, after).await?;
        records.extend(page.records);
        key_capacity = page.key_capacity;
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok(NameKey {
        records,
        key_capacity,
    })
}
