// SPDX-License-Identifier: AGPL-3.0-only
//! The pending-linking state of the existing device (ADR 0025 section 2.8.4).
//!
//! Created when the provisioning is sent. It holds, in memory only, the
//! temporary session (state `0x02`: one message sent, one `SignalMessage` to
//! accept), the temporary account and keys, the send time, whether the local
//! user confirmed the safety number, and the grants that did not fit the
//! provisioning. At most one exists per device. It ends, and is wiped, at the
//! first of: a reply applied (A9), a reply of kind "refused" or one that fails
//! A3, A7 or A8, the local user's "the numbers differ" or cancel, the timeout
//! of [`PENDING_LINKING_TIMEOUT`] after the send (value LV10), or a restart of
//! the app. The reply handling (A1 to A9) is card PS-024; this module is the
//! state it works on.

use std::time::{Duration, SystemTime};

use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthPublicKey, identity::IdentityPublicKey,
    session::linking::initiator::ProvisioningSession,
};

use super::payload::CarriedGrant;

/// How long a pending linking waits for the reply: 10 minutes after the
/// provisioning was sent (ADR 0025 section 2.8.4, value LV10, confirmed by the
/// user on 2026-10-25).
pub const PENDING_LINKING_TIMEOUT: Duration = Duration::from_mins(10);

/// The one linking in progress on an existing device. No `Clone`, `Debug` or
/// `Display`; dropping it drops (and so wipes) the session and the grants.
pub struct PendingLinking {
    session: ProvisioningSession,
    temporary_account: AccountId,
    temporary_identity_key: IdentityPublicKey,
    temporary_device_key: DeviceAuthPublicKey,
    sent_at: SystemTime,
    safety_number_confirmed: bool,
    overflow: Vec<CarriedGrant>,
    total_grants: u32,
}

/// What a new pending linking is made from.
pub(super) struct PendingParts {
    pub(super) session: ProvisioningSession,
    pub(super) temporary_account: AccountId,
    pub(super) temporary_identity_key: IdentityPublicKey,
    pub(super) temporary_device_key: DeviceAuthPublicKey,
    pub(super) sent_at: SystemTime,
    pub(super) overflow: Vec<CarriedGrant>,
    pub(super) total_grants: u32,
}

impl PendingLinking {
    pub(super) fn new(parts: PendingParts) -> Self {
        Self {
            session: parts.session,
            temporary_account: parts.temporary_account,
            temporary_identity_key: parts.temporary_identity_key,
            temporary_device_key: parts.temporary_device_key,
            sent_at: parts.sent_at,
            safety_number_confirmed: false,
            overflow: parts.overflow,
            total_grants: parts.total_grants,
        }
    }

    /// When the provisioning was sent, on this device's clock.
    #[must_use]
    pub const fn sent_at(&self) -> SystemTime {
        self.sent_at
    }

    /// Whether the timeout is over at `now`. A clock that went back does not
    /// extend the wait past the timeout once it moves forward again, and a
    /// clock that reads before `sent_at` is not yet over.
    #[must_use]
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        now.duration_since(self.sent_at)
            .is_ok_and(|waited| waited >= PENDING_LINKING_TIMEOUT)
    }

    /// The temporary `AccountId` of the new device.
    #[must_use]
    pub const fn temporary_account(&self) -> &AccountId {
        &self.temporary_account
    }

    /// The temporary identity key: the pending linking is the only handler of a
    /// blob whose header names it with device 1 (A1).
    #[must_use]
    pub const fn temporary_identity_key(&self) -> &IdentityPublicKey {
        &self.temporary_identity_key
    }

    /// The temporary device key, which a reply may not offer as the permanent
    /// one (A7).
    #[must_use]
    pub const fn temporary_device_key(&self) -> &DeviceAuthPublicKey {
        &self.temporary_device_key
    }

    /// Whether the local user confirmed the safety number (A6).
    #[must_use]
    pub const fn safety_number_confirmed(&self) -> bool {
        self.safety_number_confirmed
    }

    /// Records that the local user confirmed the safety number on this device.
    pub const fn confirm_safety_number(&mut self) {
        self.safety_number_confirmed = true;
    }

    /// The temporary session, to open the one reply on (A2, A4). The session
    /// sends nothing more and accepts exactly one `SignalMessage`.
    pub const fn session_mut(&mut self) -> &mut ProvisioningSession {
        &mut self.session
    }

    /// Every grant the account held when the provisioning was sent.
    #[must_use]
    pub const fn total_grants(&self) -> u32 {
        self.total_grants
    }

    /// The grants that did not fit the provisioning, in the payload's order.
    /// They go to the new device's mailbox by `Put` after step 4 (A9).
    #[must_use]
    pub fn overflow_grants(&self) -> &[CarriedGrant] {
        &self.overflow
    }

    /// Takes the overflow out for that `Put`, leaving none behind.
    pub fn take_overflow_grants(&mut self) -> Vec<CarriedGrant> {
        std::mem::take(&mut self.overflow)
    }
}
