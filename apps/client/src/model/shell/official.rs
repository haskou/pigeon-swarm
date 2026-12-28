// SPDX-License-Identifier: AGPL-3.0-only
//! Where "Not official" stands: at the name of an account that is not verified,
//! when the account chose a name that reads like the app or like a reserved one.
//!
//! The backend answers whether a name does, and the answer is a part of the name
//! ([`ContactName::imitates`]). Only the trust is added here. The mark is a hint:
//! no mark never means that an account is official.

use crate::port::chat::{ContactName, RequestTrust, Trust};

/// The trust that stands at an account a search found or a card names. A search
/// reads none, so a verified contact has this one there too.
pub const FOUND_TRUST: Trust = Trust::NotVerified;

/// Whether "Not official" stands at `name`, which an account with `trust` chose.
/// `None` is the trust of a contact that is not listed any more.
#[must_use]
pub const fn is_marked(trust: Option<Trust>, name: &ContactName) -> bool {
    let free = matches!(trust, Some(Trust::Verified));
    name.imitates() && !free
}

/// [`is_marked`] for the sender of a message request.
#[must_use]
pub const fn is_sender_marked(trust: RequestTrust, name: &ContactName) -> bool {
    let free = matches!(trust, RequestTrust::Compared);
    name.imitates() && !free
}
