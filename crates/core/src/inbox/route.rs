// SPDX-License-Identifier: AGPL-3.0-only
//! Which branch a blob takes and how the own branch refuses (spec section
//! 3.11.3 step 1; ADR 0011 section 2.6; spec section 3.10.4 point 4).
//!
//! [`route`] is pure and runs once per blob, after the envelope is peeked and
//! before anything is read, decrypted or built: the account the envelope names
//! (its identity key and its `pq_key_hash` claim together) is the own account,
//! [`Route::Own`]; the own classical identity key under another claim names
//! another account (one classical key belongs to many accounts, so the key
//! alone never decides) and is refused with [`RouteError::OwnKeyForeignClaim`],
//! at the price of one compare and with no notice, because the claim is
//! unsigned; anything else is [`Route::Contact`]. [`unkept_holder`] and
//! [`failed_bind`] map what the own branch found to [`OwnRefusal`]; whether a
//! learning fetch could change the answer (`may_learn`) is read from the own
//! lists by the caller.

// Every match on a verdict or error enum lists its arms, so a new variant fails
// to compile here and is decided on (code-style.md, "Shape of a rule verdict").
#![deny(clippy::wildcard_enum_match_arm)]

use pigeon_crypto::session::binding::BindingError;

use super::ClaimedSender;
use crate::{account::Account, error::CoreError};

/// Which branch a blob takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The blob names a contact's account.
    Contact,
    /// The blob names the own account: a sibling device.
    Own,
}

/// Why a blob is refused at the route, or why it cannot be routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// The envelope carries the own classical identity key and a `pq_key_hash`
    /// claim that is not the own one, so it names another account.
    #[error("the envelope has the own identity key and the claim of another account")]
    OwnKeyForeignClaim,
    /// The keys of the own account cannot be derived.
    #[error("the keys of the own account cannot be derived")]
    OwnKeys(#[source] CoreError),
}

/// The branch `claimed` takes for a device of `account` (module documentation).
///
/// # Errors
/// [`RouteError::OwnKeyForeignClaim`] for the own identity key under another
/// claim; [`RouteError::OwnKeys`] when the keys of `account` cannot be derived.
pub fn route(account: &Account, claimed: &ClaimedSender) -> Result<Route, RouteError> {
    let own_id = account
        .account_id()
        .map_err(|error| RouteError::OwnKeys(error.into()))?;
    if own_id == claimed.account_id {
        return Ok(Route::Own);
    }
    let keys = account.keys().map_err(RouteError::OwnKeys)?;
    if claimed.identity_key == *keys.identity_public_key() {
        return Err(RouteError::OwnKeyForeignClaim);
    }
    Ok(Route::Contact)
}

/// Why a message of the own account is refused by the own branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnRefusal {
    /// The held own list names no usable holder of the claimed device id, and a
    /// learning fetch could change that: the receiver fetches once per profile
    /// open and opens the blob again.
    HolderNotKept,
    /// No active holder, and this device cannot learn (its own key is revoked).
    NoActiveHolder,
}

/// The refusal for a claimed device id that the held own list gives to no
/// usable holder.
#[must_use]
pub const fn unkept_holder(may_learn: bool) -> OwnRefusal {
    if may_learn {
        OwnRefusal::HolderNotKept
    } else {
        OwnRefusal::NoActiveHolder
    }
}

/// The refusal of a failed bind of an own message, `None` when `error` is
/// returned as it is: a binding that does not verify under the held holder may
/// mean that the sender is a key the held list does not know under a reused id,
/// which a learning fetch can settle.
#[must_use]
pub fn failed_bind(error: &CoreError, may_learn: bool) -> Option<OwnRefusal> {
    let unverified_binding = matches!(error, CoreError::Binding(BindingError::Invalid));
    (unverified_binding && may_learn).then_some(OwnRefusal::HolderNotKept)
}

#[cfg(test)]
mod tests;
