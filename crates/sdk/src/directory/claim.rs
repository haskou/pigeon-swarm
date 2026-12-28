// SPDX-License-Identifier: AGPL-3.0-only
//! The account of a served `IdentityDoc` against the account that was asked for
//! (spec section 3.13.7).

use pigeon_crypto::{
    account::AccountId, error::RecordError, identity_records::identity_doc::account_of_doc,
};

use crate::error::SdkError;

/// The account `claimed`, when the two keys of `document` name exactly it.
///
/// The account of the keys is a lookup key and no proof: no signature is
/// checked here. The proof is the verification of the same bytes for this
/// account.
///
/// # Errors
/// [`SdkError::PeerRecord`] for a document that does not decode, whose keys are
/// not canonical or name another account.
pub(crate) fn account_of_claim(document: &[u8], claimed: &[u8; 32]) -> Result<AccountId, SdkError> {
    let account = account_of_doc(document)?;
    if account.as_bytes() != claimed {
        return Err(RecordError::WrongAccount.into());
    }
    Ok(account)
}
