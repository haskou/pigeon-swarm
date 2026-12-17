// SPDX-License-Identifier: AGPL-3.0-only
//! The send of E9 (ADR 0025 section 2.7): [`ExistingDevice::send`] and the
//! steps it is made of, in the order E9 gives them: the checks before anything
//! is read for the payload (`check_may_send`), the read of the correspondents
//! and the seal (`seal_for_offer`), the ticket and the put, and the pending
//! linking (`start_pending`). Its error is [`SendError`].

use std::{sync::Arc, time::SystemTime};

use pigeon_crypto::{
    account::AccountId,
    identity_records::{
        linking_bundle::verified::VerifiedLinkingBundle,
        listing_grant::{ListingGrant, PasswordAct},
    },
};

use super::{ExistingDevice, ProvisioningReceipt, put_retry::put_until_stored};
use crate::{
    identifiers::DeviceAuthPublicKey,
    linking::{
        CarriedGrant, ConfirmedOffer, LinkingError, OwnDevice, OwnProfilePart, SendError,
        existing_side::{
            offer::check_bundle_age,
            pending::{PendingLinking, PendingParts},
        },
        wire::now_ms,
        wire::{Sealed, seal_provisioning},
    },
    mailbox_vault::SendPermit,
    port::LinkingNode,
    profile::{Profile, UserAuthorization},
};

/// What the checks before the send of E9 hand to its later steps.
struct MaySend<'profile> {
    /// The account of this device.
    own_account: AccountId,
    /// The permit of the reservation of the node ticket.
    permit: SendPermit<'profile>,
    /// The listing grant of the password confirmation that was spent.
    grant: ListingGrant<PasswordAct>,
    /// The wall clock when the replay check ran: the time of the record of the
    /// provisioned account.
    now: SystemTime,
}

impl ExistingDevice {
    /// E9: seals the provisioning to the verified target, reserves a ticket and
    /// puts the blob in the temporary queue at the node of E2, then starts the
    /// pending linking.
    ///
    /// `authorization` is the password confirmation of spec section 3.2 ("Send
    /// your account to this device?"), made by [`crate::Profile::authorize`]
    /// just before. It is spent here, before anything else is checked or sent,
    /// and it must be the one of the account and device in `own`; a call
    /// without it does not compile (spec section 3.2, step 2: the gate sits in
    /// the operation that sends the provisioning). The signing of `DeviceList`
    /// v+1 in step four ([`Self::apply_reply`]) is reachable only through the
    /// pending linking that this call starts, so one confirmation covers the
    /// whole linking.
    ///
    /// `profile` is the profile of this device (the account and device id of
    /// `own`). A device that its account removed sends nothing (ADR 0027
    /// section 2.4): right after the authorization is spent, the profile's one
    /// removed-state refusal runs, before any ticket is reserved or blob put.
    /// A device whose own key is on standby sends nothing either: its linking
    /// could never finish, because step four refuses it (A9), and no seed is
    /// sent for a linking that cannot finish (spec section 3.8.6, E7a). The
    /// refusal is the profile's one linking rule
    /// (`Profile::refuse_linking_unless_active`), on the lists the profile
    /// kept; nothing is fetched for it.
    ///
    /// The accepted correspondents of the account travel in the same
    /// provisioning. This call reads them from `profile` itself (ADR 0025
    /// section 2.8.2): no caller can add an account to the set the new device
    /// stores. A contact that is not a correspondent is never carried.
    ///
    /// `grants` are every grant the account holds (its own and the received
    /// ones). Those for a network the `IdentityDoc` of `own` does not list are
    /// dropped (the new device refuses them, N2). The others go in the
    /// provisioning in the payload's order as far as they fit; the rest, the
    /// overflow, is held in the pending state and counted in
    /// [`ProvisioningReceipt::grants_pending`]. This version does not send it:
    /// the batches through the new device's intro queue after step 4 (ADR 0025
    /// section 2.8.6, option C4) are not built yet, and it never goes by a
    /// `Put` into a mailbox of the new device (option C3 was rejected).
    ///
    /// The temporary account is remembered as provisioned before the blob is
    /// put: a put that fails after the node took the blob must not allow a
    /// second provisioning to the same code (E7).
    ///
    /// A put the node refuses as full (`QUOTA_EXCEEDED`, a code observer
    /// filled the queue; ADR 0025 R2) is repeated with the same sealed bytes
    /// and a new ticket every `PUT_RETRY_INTERVAL` (20 seconds), until it is
    /// stored or the delivery grace of the invitation is over (`put_retry.rs`).
    ///
    /// # Errors
    ///
    /// [`SendError::Authorization`] first, when `authorization` was made for
    /// another account or device; then [`SendError::ProfileOfAnotherDevice`]
    /// when `profile` is not the one of `own`, [`SendError::OwnDeviceRemoved`],
    /// [`SendError::OwnKeyStandby`] and [`SendError::OwnProfileUnreadable`];
    /// then, as [`SendError::Linking`],
    /// [`LinkingError::LinkingInProgress`] and
    /// [`LinkingError::AlreadyProvisioned`] (the state may have changed since the
    /// offer) and the age errors of E6; then the errors of reading the
    /// correspondents, of building the payload and of the node. The
    /// authorization is spent on every path.
    pub(crate) async fn send<N: LinkingNode>(
        &mut self,
        offer: ConfirmedOffer<N>,
        authorization: UserAuthorization,
        profile: &Profile,
        own: &OwnDevice<'_>,
        grants: Vec<CarriedGrant>,
    ) -> Result<ProvisioningReceipt, SendError> {
        let may_send = self.check_may_send(&offer, authorization, profile, own)?;
        let (sealed, skipped) = self.seal_for_offer(&offer, profile, own, grants)?;
        let ConfirmedOffer {
            mut node, bundle, ..
        } = offer;
        let ticket = node.reserve_linking_intro(&bundle, may_send.permit).await?;
        self.sent.record(bundle.temporary_id(), may_send.now);
        put_until_stored(
            &mut node,
            &bundle,
            ticket,
            &sealed.blob,
            profile,
            self.clock.as_ref(),
            self.put_retry_interval,
        )
        .await?;
        Ok(self.start_pending(
            may_send.own_account,
            may_send.grant,
            own,
            &bundle,
            sealed,
            skipped,
        ))
    }

    /// The checks of E9 that run before anything is read for the payload, in
    /// this order: the authorization is spent, `profile` is the one of `own`,
    /// the profile's standing refusals (removed, then standby), no linking is
    /// pending, the temporary account was not provisioned lately (E7) and the
    /// bundle is not too old or too new (E6).
    fn check_may_send<'profile, N: LinkingNode>(
        &mut self,
        offer: &ConfirmedOffer<N>,
        authorization: UserAuthorization,
        profile: &'profile Profile,
        own: &OwnDevice<'_>,
    ) -> Result<MaySend<'profile>, SendError> {
        let grant = authorization.spend_for(own.account.account())?.into_grant();
        let own_account = own
            .account
            .account()
            .account_id()
            .map_err(LinkingError::from)?;
        if profile.account_id() != &own_account || profile.device_id() != own.account.device_id() {
            return Err(SendError::ProfileOfAnotherDevice);
        }
        // The permit of the reservation in `send`: nothing between here and that
        // send waits, so the refusal is the one immediately before it.
        let permit = profile
            .refuse_sending_when_removed()
            .map_err(SendError::of_standing_refusal)?;
        profile
            .refuse_linking_unless_active(&own_account, &[])
            .map_err(SendError::of_standing_refusal)?;
        self.refuse_while_pending()?;
        let now = self.clock.now();
        if self.sent.contains(offer.bundle.temporary_id(), now) {
            return Err(LinkingError::AlreadyProvisioned.into());
        }
        check_bundle_age(offer.bundle.created_at_ms(), now_ms(self.clock.as_ref())?)?;
        Ok(MaySend {
            own_account,
            permit,
            grant,
            now,
        })
    }

    /// Reads the accepted correspondents of the account from `profile` (ADR
    /// 0025 section 2.8.2: no caller can add an account to the set) and seals
    /// the provisioning to the target of `offer`. It gives the sealed
    /// provisioning and the number of contacts the read left out.
    ///
    /// The session is built and the payload sealed before a ticket is
    /// reserved, as E9 orders it: a seal error then spends no node ticket.
    fn seal_for_offer<N>(
        &self,
        offer: &ConfirmedOffer<N>,
        profile: &Profile,
        own: &OwnDevice<'_>,
        grants: Vec<CarriedGrant>,
    ) -> Result<(Sealed, usize), SendError> {
        let carried = profile
            .carried_correspondents()
            .map_err(|error| SendError::unreadable(OwnProfilePart::Correspondents, Some(error)))?;
        let sealed = seal_provisioning(
            own,
            profile,
            &offer.target,
            &offer.nonce,
            grants,
            carried.accounts,
            Arc::clone(&self.clock),
        )?;
        Ok((sealed, carried.skipped))
    }

    /// Starts the one pending linking once the provisioning is put, and gives
    /// the receipt of what it carried. `correspondents_skipped` is what the
    /// read of the profile left out; the seal counts the rest.
    fn start_pending(
        &mut self,
        own_account: AccountId,
        grant: ListingGrant<PasswordAct>,
        own: &OwnDevice<'_>,
        bundle: &VerifiedLinkingBundle,
        sealed: Sealed,
        correspondents_skipped: usize,
    ) -> ProvisioningReceipt {
        let receipt = ProvisioningReceipt {
            grants_sent: sealed.in_message,
            grants_pending: sealed.overflow.len(),
            grants_total: sealed.total,
            correspondents_sent: sealed.correspondents_in_message,
            correspondents_not_carried: correspondents_skipped + sealed.correspondents_left_out,
        };
        self.pending = Some(PendingLinking::new(PendingParts {
            own_account,
            own_device: own.account.device_id(),
            session: sealed.session,
            temporary_id: *bundle.temporary_id(),
            temporary_identity_key: *bundle.identity_public_key(),
            temporary_device_key: DeviceAuthPublicKey::from_crypto(
                *bundle.device_auth_public_key(),
            ),
            sent_at: self.monotonic.now(),
            overflow: sealed.overflow,
            total_grants: sealed.total,
            grant,
        }));
        receipt
    }
}

#[cfg(test)]
mod tests;
