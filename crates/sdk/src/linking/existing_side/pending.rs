// SPDX-License-Identifier: AGPL-3.0-only
//! The pending-linking state of the existing device (ADR 0025 section 2.8.4).
//!
//! Created when the provisioning is sent. It holds, in memory only, the temporary session (state
//! `0x02`), the temporary account and keys, the send time, whether the local user confirmed that
//! the account numbers match (spec section 3.2 step 3; [`PendingLinking::account_number`]) and the
//! grants that did not fit. At most one exists per device. It ends, and is wiped, at the first of:
//! a reply applied (A9), a reply of kind "refused" or one that fails A3, A7 or A8, the user's "the
//! numbers differ" or cancel, the timeout of [`PENDING_LINKING_TIMEOUT`] after the send (LV10), or
//! a restart of the app. The reply handling (A1 to A8) is in the `accept` module of
//! [`super::existing`].
//!
//! The confirm methods are about the account number that step 3 shows, never the contact safety
//! number of ADR 0012. The timeout counts on a monotonic clock read when the provisioning is sent:
//! a wall clock set forward or back (by the user, a time sync, or someone who wants the wait to end
//! early or to last) neither ends the wait nor extends it.

use std::time::Duration;

use pigeon_core::linking::reply::ConfirmedReply;
use pigeon_crypto::{
    account::AccountId,
    identity::IdentityPublicKey,
    identity_records::{
        linking_bundle::temporary_id::LinkingTemporaryId,
        listing_grant::{ListingGrant, PasswordAct},
    },
    session::linking::initiator::ProvisioningSession,
};

use crate::identifiers::LinkingTemporaryId as SdkLinkingTemporaryId;
use crate::{
    identifiers::{DeviceAuthPublicKey, DeviceId},
    linking::CarriedGrant,
    linking_code::CheckCode,
};

/// How long a pending linking waits for the reply: 10 minutes after the
/// provisioning was sent (ADR 0025 section 2.8.4, value LV10).
pub const PENDING_LINKING_TIMEOUT: Duration = Duration::from_mins(10);

/// The LV10 deadline of one pending linking: [`PENDING_LINKING_TIMEOUT`] after
/// the send, on the monotonic clock. It is the one place that decides whether
/// the time is over, for the pending state and for step 4 (A9), where no
/// `DeviceList` publish request may start at or after it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    sent_at: Duration,
}

impl Deadline {
    /// A deadline for a linking whose provisioning was sent at the monotonic
    /// reading `sent_at`, for the tests of the publication.
    #[cfg(test)]
    pub(crate) const fn sent_at(sent_at: Duration) -> Self {
        Self { sent_at }
    }

    /// How long is left at the monotonic reading `now`, or `None` when the
    /// timeout is over (exactly [`PENDING_LINKING_TIMEOUT`] after the send
    /// counts as over). A reading below the send time is not yet over.
    pub(crate) fn remaining_at(self, now: Duration) -> Option<Duration> {
        let waited = now.saturating_sub(self.sent_at);
        PENDING_LINKING_TIMEOUT
            .checked_sub(waited)
            .filter(|remaining| !remaining.is_zero())
    }
}

/// The one linking in progress on an existing device. No `Clone`, `Debug` or
/// `Display`; dropping it drops (and so wipes) the session and the grants of
/// this device. It carries the listing grant of the password confirmation that
/// started it, which step four takes once to sign the list (ADR 0028 section
/// 2.2 rule 2). The overflow holds received grants as sealed rows of the store,
/// not keys (ADR 0025 section 2.8.6).
pub struct PendingLinking {
    own_account: AccountId,
    own_device: DeviceId,
    session: ProvisioningSession,
    temporary_id: LinkingTemporaryId,
    temporary_identity_key: IdentityPublicKey,
    temporary_device_key: DeviceAuthPublicKey,
    sent_at: Duration,
    account_number_confirmed: bool,
    reply: Option<ConfirmedReply>,
    overflow: Vec<CarriedGrant>,
    total_grants: u32,
    grant: Option<ListingGrant<PasswordAct>>,
}

/// What a new pending linking is made from.
pub(super) struct PendingParts {
    pub(super) own_account: AccountId,
    pub(super) own_device: DeviceId,
    pub(super) session: ProvisioningSession,
    pub(super) temporary_id: LinkingTemporaryId,
    pub(super) temporary_identity_key: IdentityPublicKey,
    pub(super) temporary_device_key: DeviceAuthPublicKey,
    pub(super) sent_at: Duration,
    pub(super) overflow: Vec<CarriedGrant>,
    pub(super) total_grants: u32,
    pub(super) grant: ListingGrant<PasswordAct>,
}

impl PendingLinking {
    pub(super) fn new(parts: PendingParts) -> Self {
        Self {
            own_account: parts.own_account,
            own_device: parts.own_device,
            session: parts.session,
            temporary_id: parts.temporary_id,
            temporary_identity_key: parts.temporary_identity_key,
            temporary_device_key: parts.temporary_device_key,
            sent_at: parts.sent_at,
            account_number_confirmed: false,
            reply: None,
            overflow: parts.overflow,
            total_grants: parts.total_grants,
            grant: Some(parts.grant),
        }
    }

    /// When the provisioning was sent, as a reading of this device's monotonic
    /// clock.
    #[must_use]
    pub const fn sent_at(&self) -> Duration {
        self.sent_at
    }

    /// Whether the timeout is over at the monotonic reading `now`. A reading
    /// below `sent_at` (another clock, which cannot happen on one device) is
    /// not yet over.
    #[must_use]
    pub fn is_expired_at(&self, now: Duration) -> bool {
        self.deadline().remaining_at(now).is_none()
    }

    /// The deadline of this linking, to carry through step 4 (A9) while the
    /// pending state itself is held by the caller.
    pub(super) const fn deadline(&self) -> Deadline {
        Deadline {
            sent_at: self.sent_at,
        }
    }

    /// The account and device id the provisioning was sent for: those of the
    /// `UserAuthorization` that `send` spent (spec section 3.2, "Send your
    /// account to this device?"). Step four signs only for this account and
    /// device, so one confirmation cannot be used for another account that the
    /// same front end has open.
    #[must_use]
    pub(crate) const fn authorized_for(&self) -> (&AccountId, DeviceId) {
        (&self.own_account, self.own_device)
    }

    /// The temporary id of the new device: never an `AccountId` (spec section
    /// 3.13.7).
    #[must_use]
    pub fn temporary_id(&self) -> SdkLinkingTemporaryId {
        SdkLinkingTemporaryId::from_crypto(self.temporary_id)
    }

    /// The temporary identity key: the pending linking is the only handler of a
    /// blob whose header names it with device 1 (A1).
    #[must_use]
    pub(crate) const fn temporary_identity_key(&self) -> &IdentityPublicKey {
        &self.temporary_identity_key
    }

    /// The temporary device key, which a reply may not offer as the permanent
    /// one (A7).
    #[must_use]
    pub const fn temporary_device_key(&self) -> &DeviceAuthPublicKey {
        &self.temporary_device_key
    }

    /// The account number of spec section 3.2 step 3 on this device: the check
    /// code of this device's own account (the account the provisioning was sent
    /// for), which the user compares with
    /// what the new device shows. It is not the step-2 check code of the
    /// linking bundle and not the safety number of a contact.
    ///
    /// It exists only while this linking is pending: the linking state hands
    /// out a `PendingLinking` only until the timeout of
    /// [`PENDING_LINKING_TIMEOUT`], a cancel or a reply that ends it. It is
    /// computed from the public account id on each call and reads nothing of the
    /// temporary identity.
    #[must_use]
    pub fn account_number(&self) -> CheckCode {
        CheckCode::of_crypto(&self.own_account)
    }

    /// Whether the local user confirmed that the account numbers match (A6).
    #[must_use]
    pub const fn account_number_confirmed(&self) -> bool {
        self.account_number_confirmed
    }

    /// Records that the local user confirmed on this device that the account
    /// number ([`PendingLinking::account_number`]) matches the new device's.
    pub const fn confirm_account_number(&mut self) {
        self.account_number_confirmed = true;
    }

    /// Keeps the confirmed reply until the local user also confirms (A6).
    pub(super) fn hold_reply(&mut self, reply: ConfirmedReply) {
        self.reply = Some(reply);
    }

    /// Whether a reply of kind "confirmed" is held (A6).
    #[must_use]
    pub const fn holds_reply(&self) -> bool {
        self.reply.is_some()
    }

    /// Takes the held reply out for A7 and A8, leaving none behind.
    pub(super) fn take_reply(&mut self) -> Option<ConfirmedReply> {
        self.reply.take()
    }

    /// The temporary session, to open the one reply on (A2, A4). The session
    /// sends nothing more and accepts exactly one `SignalMessage`.
    pub(crate) const fn session_mut(&mut self) -> &mut ProvisioningSession {
        &mut self.session
    }

    /// Every grant the provisioning was to hand over when it was sent: those of
    /// the networks its `IdentityDoc` lists.
    #[must_use]
    pub const fn total_grants(&self) -> u32 {
        self.total_grants
    }

    /// The grants that did not fit the provisioning, in the payload's order.
    /// This version sends no overflow batch: ADR 0025 section 2.8.6 says they
    /// follow through the new device's intro queue, never by a `Put` into its
    /// mailbox, and that sender is not built. The grants stay here, received
    /// ones as the sealed rows of the store (no key is open), until
    /// [`PendingLinking::take_overflow_grants`] takes them, and the new device
    /// gets each missing grant by a first message (spec section 3.8.11).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn overflow_grants(&self) -> &[CarriedGrant] {
        &self.overflow
    }

    /// Takes the grant of the confirmation out, once: a second call gives
    /// `None`, and a linking without it signs nothing.
    pub(crate) const fn take_grant(&mut self) -> Option<ListingGrant<PasswordAct>> {
        self.grant.take()
    }

    /// Takes the overflow out for the sender of the batches, leaving none
    /// behind.
    pub(crate) fn take_overflow_grants(&mut self) -> Vec<CarriedGrant> {
        std::mem::take(&mut self.overflow)
    }
}

#[cfg(test)]
mod tests;
