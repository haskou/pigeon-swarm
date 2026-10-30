// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number the new device shows while the user compares it with the
//! existing device's screen (spec section 3.2; ADR 0025 sections 2.4 and 2.7,
//! step E8).
//!
//! Both devices derive it from the temporary account of the new device: the
//! existing device from the bundle it fetched and verified, the new device
//! from the temporary identity key it published the bundle with. The two
//! derivations agree unless something answered in the new device's place, so
//! the user's comparison is what stops that.

use pigeon_crypto::account::AccountId;

use super::{NewDeviceLinking, Stage};
use crate::{linking_code::CheckCode, port::LinkingConnector};

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// The safety number to show once a provisioning is accepted and before
    /// the user confirms it: the check code of the temporary account, the
    /// same 80 bits the existing device shows. `None` before the acceptance
    /// and once the linking has moved past the confirmation or is over.
    ///
    /// The user compares it with the existing device's screen. When the two
    /// differ, the caller reports that with [`NewDeviceLinking::numbers_differ`]
    /// and never calls [`NewDeviceLinking::confirm_safety_number`].
    #[must_use]
    pub fn safety_number(&self) -> Option<CheckCode> {
        match &self.stage {
            Stage::Accepted(held) => {
                Some(CheckCode::of(&AccountId::of(&held.temporary_identity_key)))
            }
            _ => None,
        }
    }
}
