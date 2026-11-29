// SPDX-License-Identifier: AGPL-3.0-only
//! Keeping a grant that arrived on a `0x01` record, after one receive-side R3
//! (spec sections 4.5.5 and 3.11.4; ADR 0021 section 2.5).
//!
//! A correspondent's newly linked device has no send-ready session with anyone,
//! so the grant-only message of its fan-out opens on a `0x01` record. The
//! grant gate (`devices/grants/gate.rs`, row G2) does the cheap local checks and hands the
//! grant out as a [`HeldGrant`]; this module is the rest, and it needs a node,
//! so it runs where the receiver has one (the seam [`HeldGrantConfirmer`]).
//!
//! **The keep rule.** In this order, the first failure drops the grant, stores
//! nothing and logs nothing:
//!
//! 1. the device address was not tried in this open (`ListsFetched` of
//!    `pigeon_core::send::fetched_lists`: marked before the request, so a fetch that
//!    fails counts; one request at most per device address per open, however
//!    many messages it sends);
//! 2. the contact of the sender is read again, and its record of the device is
//!    still `0x01` ([`Stored::NotConfirmed`]): a record that another handle
//!    promoted meanwhile, or that is gone, keeps nothing;
//! 3. the `DeviceList` of the sender's account is fetched once, on the class N
//!    connection of the receiver (the one it reads its intro queue on, ADR 0021
//!    section 2.13), as the token of rule R3;
//! 4. the record is confirmed by that token (`Profile::confirm_bound_session`,
//!    the one reviewed promotion site): the served list must have become the
//!    contact's newest list, with no fork, and name the sender key as the
//!    active holder of its id. The byte `0x02` and the list update are stored
//!    in one transaction there, and what an answer that does not confirm taught
//!    (a revocation, with the rows of the key) is stored there as it is for a
//!    send;
//! 5. only then the store rules of section 4.5.5 judge the grant.
//!
//! Every error of step 3 or 4 drops the grant, with no retry and no second
//! request. The set of lists a send fetched is not written: the next send to
//! the device still makes its own first-send fetch.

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
        Profile,
        devices::grants::{
            gate::{AnswerNode, HeldGrant, IntroAnswer},
            receive::HeldGrantConfirmer,
        },
        pending_publication::{Attempt, RotationError},
    },
};

impl<N: DirectoryNode> HeldGrantConfirmer for DirectoryClient<N> {
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        parts: (&'call Account, &'call Arc<dyn Clock>),
        held: HeldGrant,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(profile.confirm_held_grant(self, parts, held))
    }

    fn answer_intro<'call>(
        &'call mut self,
        profile: &'call Profile,
        parts: (&'call DeviceAccount, &'call Arc<dyn Clock>),
        answer: (IntroAnswer, &'call NetworkId),
        node: &'call mut dyn AnswerNode,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(profile.answer_intro(self, parts, answer, node))
    }

    fn refill_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        network: &'call NetworkId,
    ) -> Pin<Box<dyn Future<Output = Attempt> + 'call>> {
        Box::pin(profile.refill_one_time_prekeys(network, self))
    }

    fn keep_static_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
    ) -> Pin<Box<dyn Future<Output = Result<(), RotationError>> + 'call>> {
        Box::pin(profile.keep_static_prekeys(self))
    }
}

impl Profile {
    /// Keeps `held` after one fetch of the sender's `DeviceList` from
    /// `directory`, or drops it (module documentation).
    async fn confirm_held_grant<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        (account, clock): (&Account, &Arc<dyn Clock>),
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
        let Ok(peer) = SessionPeer::new(read.contact.identity_doc().keys(), &sender) else {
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
