// SPDX-License-Identifier: AGPL-3.0-only
//! The witness of the removed-state refusal (ADR 0027 section 2.4): a removed
//! device sends nothing for the account and signs nothing with its device key.
//!
//! Every port method that sends for the account takes a [`SendPermit`] by
//! value, and the only way to hold one is the `Ok` of a refusal that checked
//! the observed set. The rule is held by the types, not by a reading of the
//! source: a send with no permit does not compile, a permit cannot be made by
//! hand (private field), copied, cloned or defaulted, and one permit is spent
//! by one send.
//!
//! The mints are a closed set, all inside `crate::mailbox_vault`:
//! [`Profile::refuse_sending_when_removed`] (M1, the one
//! that checks), the default body of `MailboxVault::refuse_when_removed` (M2,
//! the vaults that are no profile and have no observed set), and
//! `SharedVault::refuse_when_removed` after the inner vault answered (M3).

use std::marker::PhantomData;

use crate::{error::SdkError, profile::Profile};

/// The `Ok` of the removed-state refusal: this device was not removed from its
/// account when the permit was made, so it may make one send for the account.
///
/// Taken by value by every send of the ports (`crate::port`): one refusal
/// covers one send, so a removal observed later is seen by the next send. The
/// lifetime ties the permit to the vault or profile that made it, so it cannot
/// be kept past that borrow. It carries no secret; `Debug` prints the marker.
#[must_use = "a permit is spent by the one send it was asked for"]
#[derive(Debug)]
pub struct SendPermit<'a> {
    /// Ties the permit to the borrow of the vault that checked. Not a
    /// reference to the profile: a `Profile` is not `Sync`, and the futures of
    /// the ports must stay `Send`.
    vault: PhantomData<&'a ()>,
}

impl SendPermit<'_> {
    /// Makes a permit without a check. Visible only in `crate::mailbox_vault`
    /// and its modules, the home of the three mints of the module doc.
    pub(super) const fn unchecked() -> Self {
        Self { vault: PhantomData }
    }

    /// A permit for a unit test that drives a double of a node directly, with
    /// no vault in the test (the records of another party it publishes as the
    /// scene of a test). It does not exist outside the tests of this crate.
    #[cfg(test)]
    pub(crate) const fn for_test() -> Self {
        Self::unchecked()
    }
}

impl Profile {
    /// The one refusal of the removed state (ADR 0027 section 2.4) and the one
    /// mint of a [`SendPermit`] that checks: every path that sends for the
    /// account, or signs with the device key, takes its permit here (through
    /// `MailboxVault::refuse_when_removed` for a profile behind a vault). A request in a network
    /// goes through `Profile::permit_in`, which adds that this device still uses the network.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; the errors of
    /// reading the observed set.
    pub(crate) fn refuse_sending_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        if self.own_device_is_removed()? {
            return Err(SdkError::OwnDeviceRemoved);
        }
        Ok(SendPermit::unchecked())
    }
}

/// A permit is held across the `await` of the one
/// send it is spent by, in futures that must be `Send` (`crate::port`), so it is
/// `Send` and `Sync`. Checked when the crate compiles, not when a test runs.
const fn send_permit_is_send_and_sync() {
    const fn assert_send_and_sync<T: Send + Sync>() {}
    assert_send_and_sync::<SendPermit<'static>>();
}

const _: () = send_permit_is_send_and_sync();
