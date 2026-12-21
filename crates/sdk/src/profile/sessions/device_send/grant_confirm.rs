// SPDX-License-Identifier: AGPL-3.0-only
//! Keeping a grant that arrived on a `0x01` record, after one receive-side R3
//! (spec sections 4.5.5 and 3.11.4; ADR 0021 section 2.5).
//!
//! The grant-only message of a newly linked device opens on a `0x01` record.
//! The grant gate (`devices/grants/gate.rs`, row G2) does the cheap local
//! checks and hands the grant out as a [`HeldGrant`]; this module needs a node,
//! so it runs through the seam [`GrantKeeper`]. In this order, the first
//! failure drops the grant, stores nothing and logs nothing: the device address
//! was not tried in this open (`ListsFetched`, marked before the request, so
//! one request at most per address per open); the stored record is still
//! `0x01`; the sender's `DeviceList` is fetched once on the class N connection
//! (ADR 0021 section 2.13); `Profile::confirm_bound_session` confirms by that
//! token (the one reviewed promotion site: the served list must be the
//! contact's newest, with no fork, and name the sender key as the active
//! holder); then the store rules judge the grant. No retry, no second request.

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::account::Account;
use pigeon_crypto::{
    clock::Clock, session::peer::SessionPeer, session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;

use super::{Stored, confirmation::fetch_device_list};
use crate::{
    device_account::DeviceAccount,
    directory::{DirectoryClient, OwnAccount},
    port::DirectoryNode,
    profile::{
        AckQueuer, ContactListLearner, Profile, ReceiverDirectory,
        devices::grants::{
            gate::{AnswerNode, HeldGrant, IntroAnswer},
            receive::{GrantKeeper, IntroAnswerer, PrekeyUpkeep},
        },
        pending_publication::Attempt,
    },
};

impl<N: DirectoryNode> ReceiverDirectory for DirectoryClient<N> {
    fn grants(&mut self) -> Option<&mut dyn GrantKeeper> {
        Some(self)
    }

    fn intros(&mut self) -> Option<&mut dyn IntroAnswerer> {
        Some(self)
    }

    fn prekeys(&mut self) -> Option<&mut dyn PrekeyUpkeep> {
        Some(self)
    }

    fn acks(&mut self) -> Option<&mut dyn AckQueuer> {
        Some(self)
    }

    fn contacts(&mut self) -> Option<&mut dyn ContactListLearner> {
        Some(self)
    }
}

impl<N: DirectoryNode> GrantKeeper for DirectoryClient<N> {
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
        clock: &'call Arc<dyn Clock>,
        held: HeldGrant,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(profile.confirm_held_grant(self, account, clock, held))
    }
}

impl<N: DirectoryNode> IntroAnswerer for DirectoryClient<N> {
    fn answer_intro<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        answer: IntroAnswer,
        network: &'call NetworkId,
        node: &'call mut dyn AnswerNode,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(profile.answer_intro(self, account, clock, answer, network, node))
    }
}

impl<N: DirectoryNode> PrekeyUpkeep for DirectoryClient<N> {
    fn keep_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>> {
        Box::pin(profile.keep_prekeys(self, network))
    }
}

impl Profile {
    /// Keeps `held` after one fetch of the sender's `DeviceList` from
    /// `directory`, or drops it (module documentation).
    async fn confirm_held_grant<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &Account,
        clock: &Arc<dyn Clock>,
        held: HeldGrant,
    ) {
        let sender = *held.sender();
        let Ok(address) = SessionRecordAddress::of(&sender) else {
            return;
        };
        if !self.lists_fetched.try_first_grant_fetch(address) {
            return;
        }
        let Ok(Some(read)) = self.read_contact(sender.account_id()) else {
            return;
        };
        let Ok(peer) = SessionPeer::new(read.contact.identity_doc_crypto().keys(), &sender) else {
            return;
        };
        let Ok(Stored::NotConfirmed(mut conversation)) = self.stored_session(account, &peer, clock)
        else {
            return;
        };
        let own = OwnAccount::of_profile(self);
        let Ok(fetched) = fetch_device_list(directory, sender.account_id(), &own).await else {
            return;
        };
        if self
            .confirm_bound_session(&read, &sender, &mut conversation, &fetched)
            .is_err()
        {
            return;
        }
        // Refused or not written: dropped, as at the receive gate.
        self.keep_grant(held);
    }
}
