// SPDX-License-Identifier: AGPL-3.0-only
//! The lookup of one held contact by the account bytes a contact card claims,
//! split from `contacts` to keep that file under the size limit. It derives
//! nothing itself: the row it reads gives its account through
//! `account_of_record`, as the listing does.

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

use super::listing::account_of_record;
use super::name_of_account_bytes;
use crate::database::Database;
use crate::error::StoreError;

/// The account of the contact stored under the name of `claim` (the account
/// bytes a contact card claims), or `None` when the profile holds no contact of
/// that name. One row is read, whatever the number of contacts.
///
/// The id is the one [`stored_account_ids`](super::stored_account_ids) lists for that row: derived by
/// `account_of_record` from the two identity keys of the **stored
/// `IdentityDoc`**, whose ML-DSA-87 key must be the pinned key, and checked
/// against the row name, so it equals `claim`. No signature is checked:
/// the caller loads the contact, which verifies both records again, before it
/// writes anything for this id.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`](crate::error::ContactError::ContactMalformed) for a row of that name that does not give
/// its own account (never `None`, never another account);
/// [`StoreError::Sqlite`].
pub fn held_account_of_claim(
    database: &Database,
    claim: &[u8; ACCOUNT_ID_LEN],
) -> Result<Option<AccountId>, StoreError> {
    let name = name_of_account_bytes(claim);
    database
        .get(&name)?
        .map(|record| account_of_record(&name, &record))
        .transpose()
}
