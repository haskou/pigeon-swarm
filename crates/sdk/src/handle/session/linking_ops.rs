// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the existing device's side of device linking (ADR 0028 section 2.9,
//! "Linking"): each calls the one method of the library it stands for, in the order of the flow,
//! and keeps the rule of the one live offer (module `linking::offers`).
//!
//! Order of a send, as the command line does it: the id is compared and the offer taken (a
//! refusal there runs no key derivation), the password gate runs (a refusal ends the offer),
//! and only then the account is sent. The gate's Argon2id runs right here on the owner thread,
//! one run of the profile's cost, never on a pool.

use super::Session;
use crate::{
    NodeRoles,
    directory::DirectoryClient,
    error::SdkError,
    handle::{
        command::Reply,
        error::HandleError,
        interrupts::Care,
        linking::{
            GatePassword, LinkConfirmation, LinkedView, LinkingCodeText, OfferId, OfferStarted,
        },
        wire::Slot,
    },
    linking::{LinkedDevice, OwnLinking, PendingLinking, ProvisioningReceipt, StepFour},
    port::{DirectoryConnector, LinkingConnector, NetworkEntry, NodeConnector},
    profile::Profile,
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// E1 to E7 on the text of a code. The slot and the ids are checked before the node is dialled.
    pub(super) async fn link_offer(
        &mut self,
        mode: Care,
        code: Slot<LinkingCodeText>,
        mut reply: Reply<OfferStarted>,
    ) {
        let code = code.into_inner();
        let (messenger, connector) = (self.messenger, &self.connector);
        let offers = &mut self.offers;
        let operation = async {
            let live = messenger.linking().lock().await.pending().is_some();
            let id = offers.begin(live)?;
            let offered = messenger
                .linking()
                .lock()
                .await
                .offer(connector, code.as_str())
                .await?;
            let started = OfferStarted::new(id, offered.check_code().clone());
            offers.place(id, offered);
            Ok(started)
        };
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        match driven {
            Some(Ok(started)) => {
                let id = started.offer();
                // A caller that left names nobody: end the offer it never got the id of.
                if reply.offer(Ok(started)).is_some() {
                    self.offers.end_unnamed(id);
                }
            }
            Some(Err(error)) => reply.send(Err(error)),
            None => reply.send(Err(HandleError::Closed)),
        }
    }

    /// E8: the user's answer to the check code.
    pub(super) fn link_confirm(
        &mut self,
        offer: Slot<OfferId>,
        how: Slot<LinkConfirmation>,
        reply: Reply<()>,
    ) {
        reply.send(self.offers.confirm(offer.into_inner(), &how.into_inner()));
    }

    /// The gate and E9. `password` is spent here and dropped, wiped, on every path out.
    pub(super) async fn link_send(
        &mut self,
        mode: Care,
        offer: Slot<OfferId>,
        password: Slot<GatePassword>,
        mut reply: Reply<ProvisioningReceipt>,
    ) {
        let (offer, password) = (offer.into_inner(), password.into_inner());
        let confirmed = match self.offers.take_confirmed(offer) {
            Ok(confirmed) => confirmed,
            Err(refused) => return reply.send(Err(refused)),
        };
        let authorization = self.profile.authorize(password.as_bytes());
        drop(password);
        let authorization = match authorization {
            Ok(authorization) => authorization,
            Err(refused) => return reply.send(Err(HandleError::Gate(refused))),
        };
        // The account leaves only for a caller who still waits and a handle that still runs. The
        // gate took a key derivation, and the command may have waited in the queue before it: the
        // caller may have left, or a close arrived, meanwhile. Nothing is put on this path before
        // this check.
        if self.interrupts.is_cut(&reply) {
            return reply.send(Err(HandleError::Closed));
        }
        let profile = self.profile;
        let driven = self
            .interrupts
            .drive_linking_send(
                mode,
                &mut reply,
                Box::pin(profile.send_linking(confirmed, authorization)),
            )
            .await;
        match driven {
            Some(Ok(receipt)) => {
                self.offers.mark_sent(offer);
                reply.send(Ok(receipt));
            }
            Some(Err(failed)) => reply.send(Err(failed.into())),
            None => reply.send(Err(HandleError::Closed)),
        }
    }

    /// A6: the user's yes to the account number, for the offer that was sent. `false` when the
    /// linking is over.
    pub(super) async fn link_confirm_account_number(
        &mut self,
        offer: Slot<OfferId>,
        reply: Reply<bool>,
    ) {
        let offer = offer.into_inner();
        if let Err(unknown) = self.offers.holds_sent(offer) {
            return reply.send(Err(unknown));
        }
        let confirmed = self
            .messenger
            .linking()
            .lock()
            .await
            .pending()
            .map(PendingLinking::confirm_account_number)
            .is_some();
        if !confirmed {
            self.offers.end_sent();
        }
        reply.send(Ok(confirmed));
    }

    /// Step four on the reply the own mailbox gave, for the offer that was sent. Nothing is dialled
    /// until the account number was confirmed and a reply is held.
    pub(super) async fn link_apply_reply(
        &mut self,
        mode: Care,
        offer: Slot<OfferId>,
        roles: Slot<NodeRoles>,
        mut reply: Reply<Option<LinkedView>>,
    ) {
        let (offer, roles) = (offer.into_inner(), roles.into_inner());
        if let Err(unknown) = self.offers.holds_sent(offer) {
            return reply.send(Err(unknown));
        }
        let (messenger, connector, profile) = (self.messenger, &self.connector, self.profile);
        let ready = apply_is_ready(messenger.linking()).await;
        if ready != Some(true) {
            if ready.is_none() {
                self.offers.end_sent();
            }
            return reply.send(Ok(None));
        }
        let applied = Box::pin(apply(profile, connector, messenger.linking(), &roles));
        let driven = self.interrupts.drive(mode, &mut reply, applied).await;
        if messenger.linking().lock().await.pending().is_none() {
            self.offers.end_sent();
        }
        reply.finish(driven);
    }
}

/// `None` when no linking is pending; else whether the account number was confirmed and a reply
/// is held, which is what step four needs before it makes a request.
async fn apply_is_ready(linking: &OwnLinking) -> Option<bool> {
    linking
        .lock()
        .await
        .pending()
        .map(|pending| pending.account_number_confirmed() && pending.holds_reply())
}

/// Step four from this device's own records, like the command line builds it. A linking runs in
/// the public network, where the new device can read the list that names it.
async fn apply<C>(
    profile: &Profile,
    connector: &C,
    linking: &OwnLinking,
    roles: &NodeRoles,
) -> Result<Option<LinkedView>, HandleError>
where
    C: DirectoryConnector,
{
    let account = profile
        .device_account()
        .map_err(|_| SdkError::SeedUnreadable)?;
    let account_id = account.account_id()?;
    let records = profile
        .published_records(&account_id)?
        .ok_or(SdkError::OwnRecordsNotPublished)?;
    let (identity_doc_bytes, _) = records.records_to_hand_out()?;
    let mut directory = DirectoryClient::connect(connector, NetworkEntry::public(), roles.named())
        .await
        .map_err(SdkError::from)?;
    let linked = linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile,
            account: &account,
            identity_doc: records.identity_doc(),
            identity_doc_bytes,
            held_device_list: records.kept_list(),
        })
        .await?;
    Ok(linked.map(|linked| view_of(&linked)))
}

/// What a front end sees of a listed device. The overflow it carries is not read here.
fn view_of(linked: &LinkedDevice) -> LinkedView {
    LinkedView::new(
        linked.device_id(),
        *linked.device_key(),
        linked.list_version(),
    )
}
