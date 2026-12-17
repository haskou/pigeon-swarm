// SPDX-License-Identifier: AGPL-3.0-only
//! Step four on the existing device (rule A9 of ADR 0025 section 2.8.4; flow
//! F06): list the new device in `DeviceList` v+1, publish it first (ADR 0014
//! section 2.4, "Linking order"), store the grants of the reply only after the
//! publication, and end the pending linking.
//!
//! [`ExistingDevice::apply_reply`] is the one entry. It reads the account's
//! `DeviceList` fresh from the node and gives that list, not a cached one, to
//! `ExistingDevice::accept_reply` (A7 against what is published now). The publication, its deadline
//! and the unknown outcome are in [`listing`]. The overflow grants that did not fit the
//! provisioning are returned in [`LinkedDevice`]; their `Put` into the new device's mailbox is not
//! built.

mod error;
mod listing;

use pigeon_core::own_list::VerifiedOwnList as CoreVerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    identity_records::listing_grant::{ListingGrant, PasswordAct},
    write_grant::ReceivedWriteGrant,
};

pub use error::StepFourError;
use listing::{Listed, PublishContext, fetch_list, publish_listing};

use super::ExistingDevice;
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::SdkError,
    identifiers::{DeviceAuthPublicKey, DeviceId},
    linking::{CarriedGrant, GrantSender, PendingLinking},
    own_list::OwnListSubject,
    port::DirectoryNode,
    profile::Profile,
    verified_own_list::VerifiedOwnList,
};

/// What step four reads and writes, borrowed from the caller.
#[expect(
    clippy::exhaustive_structs,
    reason = "the borrowed inputs of step four, built by the caller field by field"
)]
pub struct StepFour<'step, N: DirectoryNode> {
    /// The directory of the node this device publishes its records at.
    pub directory: &'step mut DirectoryClient<N>,
    /// The profile that keeps the signed records and the received grants.
    pub profile: &'step Profile,
    /// The account of this device; its keys sign `DeviceList` v+1.
    pub account: &'step DeviceAccount,
    /// The account's verified `IdentityDoc` (its networks and keys).
    pub identity_doc: &'step crate::identifiers::VerifiedIdentityDoc,
    /// The same `IdentityDoc` as published, for the profile's record check.
    pub identity_doc_bytes: &'step [u8],
    /// The `DeviceList` this device holds, joined to the one fetched so a node
    /// that serves an older list cannot hide a revocation.
    pub held_device_list: &'step VerifiedOwnList,
}

/// The witness of linking step A9 (ADR 0025 section 2.8.4; ADR 0027 section
/// 2.3 and card C2): the permanent key of a confirmed reply that step four is
/// about to list. It is the only way to make the keep exempt a listed key from
/// the own-device notice, and only step four makes one, after the
/// password-confirmed linking was checked for this account and device and the
/// reply was accepted ([`ExistingDevice::apply_reply`]). Its field is private
/// and it has no public constructor, so no received path and no other code can
/// pass one (trybuild `offered_listing_made_by_hand`). Public data.
pub struct OfferedListing {
    key: DeviceAuthPublicKey,
}

impl OfferedListing {
    /// The witness for `key`, the device key of the reply step four accepted.
    /// Private to step four on purpose (see the type).
    const fn of_accepted_reply(key: DeviceAuthPublicKey) -> Self {
        Self { key }
    }

    /// The key step four lists.
    #[must_use]
    pub const fn key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }

    /// A witness for `key`, for the unit tests of the keep: the product makes
    /// one only in step four.
    #[cfg(test)]
    pub(crate) const fn for_test(key: DeviceAuthPublicKey) -> Self {
        Self { key }
    }
}

/// A device that step four listed. It holds the grants that still wait for
/// their batch: received ones as sealed rows of the store, so no received key
/// is open while they wait. No `Debug`, `Clone` or `Display`.
pub struct LinkedDevice {
    device_id: DeviceId,
    device_key: DeviceAuthPublicKey,
    list_version: u64,
    overflow: Vec<CarriedGrant>,
}

impl LinkedDevice {
    /// The device id the new key is listed under.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The permanent device key that was listed.
    #[must_use]
    pub const fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.device_key
    }

    /// The version of the `DeviceList` that lists the key.
    #[must_use]
    pub const fn list_version(&self) -> u64 {
        self.list_version
    }

    /// The grants that did not fit the provisioning, in the payload's order,
    /// for the overflow batches after step four (ADR 0025 section 2.8.6, not
    /// built). Taking them leaves none behind.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the sender of the overflow batches calls it (ADR 0025 section 2.8.6, not built)"
        )
    )]
    pub(crate) fn take_overflow(&mut self) -> Vec<CarriedGrant> {
        std::mem::take(&mut self.overflow)
    }
}

impl ExistingDevice {
    /// A9: with a held reply and the local user's confirmation, lists the new
    /// device and stores its grants.
    ///
    /// In order: read the account's `DeviceList` from the node and verify it;
    /// check the reply against it (`ExistingDevice::accept_reply`, A7 and A8);
    /// sign `DeviceList` v+1 under the lowest free device id and publish it
    /// (module `listing`); only when the node took it (or a fetch shows it lists the
    /// key) store the grants under the sender address of the new device; wipe
    /// the pending state.
    ///
    /// The `DeviceList` is built from the join of the fetched, the held and the
    /// kept list, above the highest of their versions, with every key of an
    /// earlier linking that did not settle revoked (A9 failure rule,
    /// `Profile::next_list_base`). The offered key is recorded in the profile
    /// with the kept list, before the first request, and removed with the
    /// storing of the grants.
    ///
    /// Returns `Ok(None)` while there is no pending linking, no held reply or no
    /// local confirmation (nothing is consumed).
    ///
    /// # Errors
    /// [`StepFourError::Fetch`] before anything is consumed (the pending linking
    /// stays); every other error ends the linking and drops the grants of the
    /// reply, see [`StepFourError`]. [`StepFourError::GrantsNotStored`] is the
    /// one case where the key is listed.
    pub async fn apply_reply<N: DirectoryNode>(
        &mut self,
        step: StepFour<'_, N>,
    ) -> Result<Option<LinkedDevice>, StepFourError> {
        self.end_pending_at_timeout();
        let Some(pending) = self.pending.as_ref() else {
            return Ok(None);
        };
        if !pending.account_number_confirmed() || !pending.holds_reply() {
            return Ok(None);
        }
        let deadline = pending.deadline();
        let account_id = step
            .account
            .account()
            .account_id()
            .map_err(SdkError::from)?;
        check_authorized_account(pending, &account_id, &step)?;
        let keys = step.identity_doc.as_crypto().keys();
        let fetch_subject = OwnListSubject {
            account: step.account.account(),
            account_id: &account_id,
            keys,
            identity_doc_bytes: step.identity_doc_bytes,
        };
        let fresh = fetch_list(step.directory, step.profile, &fetch_subject)
            .await
            .map_err(StepFourError::Fetch)?;
        // A standby device links nothing and a removed one signs nothing (ADR
        // 0011 section 2.6, merge list, point 4, ADR 0027 section 2.3): refused before the
        // reply is read, with the pending state ended like any refusal.
        if let Err(refusal) = step.profile.refuse_linking_unless_active(
            &account_id,
            &[fresh.list(), step.held_device_list.as_core().list()],
        ) {
            self.finish_pending();
            return Err(refusal.into());
        }
        let Some(accepted) = self.accept_reply(fresh.list(), step.identity_doc.as_crypto())? else {
            return Ok(None);
        };
        let (device_key, grants) = accepted.into_parts();
        // The grant of the password confirmation goes out of the pending
        // linking once. A linking without it lists nothing and ends.
        let Some(grant) = self.pending.as_mut().and_then(PendingLinking::take_grant) else {
            self.finish_pending();
            return Err(StepFourError::NotTheAuthorizedAccount);
        };
        let offered = OfferedListing::of_accepted_reply(device_key);
        let context = PublishContext {
            account: step.account.account(),
            account_id: &account_id,
            keys,
            profile: step.profile,
            identity_doc_bytes: step.identity_doc_bytes,
            clock: self.monotonic.as_ref(),
            deadline,
        };
        let outcome = list_and_store(
            step.directory,
            &context,
            &fresh,
            step.held_device_list.as_core(),
            &offered,
            grant,
            &grants,
        )
        .await;
        let overflow = self.finish_pending();
        outcome.map(|listed| {
            Some(LinkedDevice {
                device_id: DeviceId::from_crypto(listed.device_id),
                device_key,
                list_version: listed.version,
                overflow,
            })
        })
    }

    /// Ends the pending linking after step four and gives back the overflow it
    /// held. The pending state is gone on every path out of step four.
    fn finish_pending(&mut self) -> Vec<CarriedGrant> {
        self.pending
            .take()
            .map(|mut pending| pending.take_overflow_grants())
            .unwrap_or_default()
    }
}

/// Refuses a step four for any account, device or profile other than the ones
/// the `UserAuthorization` of `send` was spent for: a front end with two profiles open must not use
/// the confirmation of one to link a device to the other. Runs before the first request, so nothing
/// is fetched, signed or stored and the pending linking stays.
fn check_authorized_account<N: DirectoryNode>(
    pending: &PendingLinking,
    account_id: &AccountId,
    step: &StepFour<'_, N>,
) -> Result<(), StepFourError> {
    let (authorized_account, authorized_device) = pending.authorized_for();
    if account_id != authorized_account || step.account.device_id() != authorized_device {
        return Err(StepFourError::NotTheAuthorizedAccount);
    }
    step.profile
        .check_account(authorized_account)
        .map_err(|_| StepFourError::NotTheAuthorizedAccount)
}

/// Publishes the list and then, only then, stores the grants of the reply
/// under the sender address of the new device (A9).
async fn list_and_store<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &PublishContext<'_>,
    fetched: &CoreVerifiedOwnList,
    held: &CoreVerifiedOwnList,
    offered: &OfferedListing,
    grant: ListingGrant<PasswordAct>,
    grants: &[ReceivedWriteGrant],
) -> Result<Listed, StepFourError> {
    let device_key = offered.key();
    let listed = publish_listing(directory, context, offered, grant, fetched, held).await?;
    let sender = GrantSender::of_device(context.account_id, device_key);
    context
        .profile
        .store_linked_device_grants(&sender, grants, device_key.as_crypto())
        .map_err(StepFourError::GrantsNotStored)?;
    Ok(listed)
}

#[cfg(test)]
mod tests;
