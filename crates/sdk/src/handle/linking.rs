// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's side of device linking through the handle (ADR 0028 section 2.9,
//! "Linking"; spec section 3.2, steps 2 to 4; ADR 0025 sections 2.7 and 2.8): the types of its five
//! commands and the rule of the one live offer.
//!
//! - [`LinkingCodeText`] and [`GatePassword`] are the two secrets that cross the channel (class
//!   `wire_secret`): a code line the user pasted and the password the gate asks again;
//! - [`OfferId`] names the one live offer. The owner thread mints it, so a late command of an
//!   offer that was cancelled cannot reach the next one, nor an offer of another handle
//!   (`offers`);
//! - [`LinkConfirmation`], [`OfferStarted`] and [`LinkedView`] are the public data that go in and
//!   out.
//!
//! Nothing here holds a private or secret key, a grant or an authorization: those never leave the
//! owner thread.

mod code;
pub(super) mod offers;
mod password;

pub use self::{
    code::{CheckCodeText, CheckCodeTextError, LinkingCodeText, LinkingCodeTextError},
    password::{GatePassword, GatePasswordError},
};
use crate::{
    identifiers::{DeviceAuthPublicKey, DeviceId},
    linking_code::CheckCode,
};

/// The name of the one live offer of a handle. It is made by the owner thread alone, carries the
/// number of that thread (as a `ReceiverId` does), grows by one for every offer and is never used
/// twice, and it has no constructor from numbers, so a caller can only hand back an id that it was
/// given, and an id of one handle names no offer of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferId {
    owner: u64,
    number: u64,
}

impl OfferId {
    /// The id after `self`, or `None` when the numbers ran out.
    pub(super) fn next(self) -> Option<Self> {
        self.number.checked_add(1).map(|number| Self {
            owner: self.owner,
            number,
        })
    }

    /// The first id of the owner thread `owner`: no offer was made yet.
    pub(super) const fn first(owner: u64) -> Self {
        Self { owner, number: 1 }
    }

    /// The last id there is for `owner`, to test the end of the numbers.
    #[cfg(test)]
    pub(super) const fn last(owner: u64) -> Self {
        Self {
            owner,
            number: u64::MAX,
        }
    }
}

/// An offer was made: the check code to compare with the one the new device shows (E8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferStarted {
    offer: OfferId,
    check_code: CheckCode,
}

impl OfferStarted {
    pub(super) const fn new(offer: OfferId, check_code: CheckCode) -> Self {
        Self { offer, check_code }
    }

    /// The offer to confirm, send or cancel.
    #[must_use]
    pub const fn offer(&self) -> OfferId {
        self.offer
    }

    /// The check code of the fetched bundle, never of the pasted text.
    #[must_use]
    pub const fn check_code(&self) -> &CheckCode {
        &self.check_code
    }
}

/// How the user answered the check code (spec section 3.2, step 2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkConfirmation {
    /// The user looked at both screens and they show the same check code.
    DisplayedMatch,
    /// The user typed the check code the new device shows; a code that is not this offer's ends it.
    Typed(CheckCodeText),
}

/// The new device that step four listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedView {
    device_id: DeviceId,
    device_key: DeviceAuthPublicKey,
    list_version: u64,
}

impl LinkedView {
    pub(super) const fn new(
        device_id: DeviceId,
        device_key: DeviceAuthPublicKey,
        list_version: u64,
    ) -> Self {
        Self {
            device_id,
            device_key,
            list_version,
        }
    }

    /// The device id the new device got.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The device key that was listed.
    #[must_use]
    pub const fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.device_key
    }

    /// The version of the device list that lists it.
    #[must_use]
    pub const fn list_version(&self) -> u64 {
        self.list_version
    }
}
