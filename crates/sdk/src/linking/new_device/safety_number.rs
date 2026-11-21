// SPDX-License-Identifier: AGPL-3.0-only
//! The account number the new device shows at step 3 while the user compares it
//! with the existing device's screen (spec sections 3.2 step 3 and 3.6.4; ADR
//! 0025 sections 2.8.3 and 2.8.4, threat T12 and residual R6).
//!
//! The number is the check code of the account that the accepted provisioning
//! carries: the `AccountId` of the identity key of its sender, which N5 bound to
//! the seed (`read_payload` refuses a seed that is not the sender's). It is not
//! the step-2 check code of the temporary account, which both devices derived
//! from the same bundle and which says nothing about what was provisioned. The
//! existing device shows the check code of its own account
//! ([`crate::linking::PendingLinking::account_number`]). The two agree when the
//! provisioning is the user's own and differ when someone else's account was
//! accepted, which is what the user's comparison catches before activation.
//!
//! The name differs on purpose from both the step-2 `check_code` and the
//! contact safety number of ADR 0012 (the 60 digits of two accounts): this value
//! is public, 80 bits, and about one account. `confirm_safety_number` keeps its
//! name, which follows the order line of spec section 3.2 ("compare the safety
//! numbers, both confirm"); what the user confirms is this account number.

use super::NewDeviceLinking;
use crate::{linking_code::CheckCode, port::LinkingConnector};

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// The account number of spec section 3.2 step 3: the check code of the
    /// account whose provisioning was accepted, the same 80 bits the existing
    /// device shows for its own account. It is not the step-2 check code of the
    /// temporary account and not the safety number of a contact.
    ///
    /// `Some` while a provisioning is accepted and not yet answered, `None`
    /// before the acceptance and once the reply is sent or the linking is over:
    /// the machine lends the provisioning only in that stage
    /// (`pigeon_new_device::Machine::accepted`).
    ///
    /// The user compares it with the existing device's screen. When the two
    /// differ, the caller reports that with [`NewDeviceLinking::numbers_differ`]
    /// and never calls [`NewDeviceLinking::confirm_safety_number`].
    #[must_use]
    pub fn account_number(&self) -> Option<CheckCode> {
        self.machine
            .accepted()
            .map(|provisioning| CheckCode::of(provisioning.account_id()))
    }
}
