// SPDX-License-Identifier: AGPL-3.0-only
//! Keeping a grant that arrived on a `0x01` record, after one receive-side R3
//! (spec sections 4.5.5 and 3.11.4; ADR 0021 section 2.5).
//!
//! The grant-only message of a newly linked device opens on a `0x01` record.
//! The grant gate (`devices/grants/gate.rs`, row G2) does the cheap local
//! checks and hands the grant out as a [`HeldGrant`]; this module needs a node,
//! so it runs through the seam [`GrantKeeper`]. A record that is already `0x02`
//! at the turn of its grant needs no fetch and spends no try: row G1 judges the
//! grant on the contact held now. On a record at `0x01`, in this order, the first
//! failure drops the grant, stores nothing and logs nothing: the device address
//! was not tried in this open (`ListsFetched`, marked before the request, so one
//! request at most per address per open; the turn that took the try goes on with
//! its request when its call was dropped, and starts again from the first check);
//! the sender's `DeviceList` is fetched once on the class N connection (ADR 0021
//! section 2.13);
//! `Profile::confirm_bound_session` confirms by that token (the one reviewed
//! promotion site: the served list must be the contact's newest, with no fork,
//! and name the sender key as the active holder); then the store rules judge the
//! grant. No retry, no second request.

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_core::account::Account;
use pigeon_crypto::{clock::Clock, session::record::SessionRecordAddress};

use super::{Stored, confirmation::fetch_device_list};
use crate::{
    device_account::DeviceAccount,
    directory::{DirectoryClient, OwnAccount},
    port::DirectoryNode,
    profile::{
        AckQueuer, ContactListLearner, PrekeyStep, Profile, ReceiverDirectory, UseOfNetwork,
        devices::grants::{
            gate::AnswerNode,
            receive::{
                AnswerEnd, GrantKeeper, GrantTurn, IntroAnswerer, PendingAnswer, PrekeyUpkeep,
            },
        },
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

    fn is_spent(&self) -> bool {
        self.connection_is_spent()
    }

    fn forget_request(&mut self) {
        self.forget_left_out();
    }
}

impl<N: DirectoryNode> GrantKeeper for DirectoryClient<N> {
    fn confirm<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
        clock: &'call Arc<dyn Clock>,
        turn: &'call mut GrantTurn,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(async move {
            profile.confirm_held_grant(self, account, clock, turn).await;
            turn.held = None;
        })
    }
}

impl<N: DirectoryNode> IntroAnswerer for DirectoryClient<N> {
    fn answer_intro<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call DeviceAccount,
        clock: &'call Arc<dyn Clock>,
        answer: &'call mut PendingAnswer,
        used: &'call UseOfNetwork,
        node: Option<&'call mut dyn AnswerNode>,
    ) -> Pin<Box<dyn Future<Output = AnswerEnd> + 'call>> {
        Box::pin(profile.answer_intro(self, account, clock, answer, used, node))
    }
}

impl<N: DirectoryNode> PrekeyUpkeep for DirectoryClient<N> {
    fn keep_prekeys<'call>(
        &'call mut self,
        profile: &'call Profile,
        used: &'call UseOfNetwork,
        step: &'call mut PrekeyStep,
    ) -> Pin<Box<dyn Future<Output = ()> + 'call>> {
        Box::pin(profile.keep_prekeys(self, used, step))
    }
}

impl Profile {
    /// Keeps the grant of `turn` on a confirmed record, or after one fetch of the
    /// sender's `DeviceList` from `directory` (module documentation). One that is
    /// still in `turn` when this returns is not kept.
    async fn confirm_held_grant<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &Account,
        clock: &Arc<dyn Clock>,
        turn: &mut GrantTurn,
    ) {
        let Some(sender) = turn.held.as_ref().map(|held| *held.sender()) else {
            return;
        };
        let Ok(Some(read)) = self.read_contact(sender.account_id()) else {
            return;
        };
        let keys = read.contact.identity_doc_crypto().keys();
        let mut conversation = match self.stored_session(account, keys, &sender, clock) {
            Ok(Stored::NotConfirmed(conversation)) => conversation,
            // A served list confirmed the record while the grant waited.
            Ok(Stored::Ready(_)) => {
                if let Some(held) = turn.held.take() {
                    self.keep_held_on_send_ready(&read.contact, held);
                }
                return;
            }
            Ok(Stored::Absent) | Err(_) => return,
        };
        let Ok(address) = SessionRecordAddress::of(&sender) else {
            return;
        };
        turn.took_the_try |= self.lists_fetched.try_first_grant_fetch(address);
        if !turn.took_the_try {
            return;
        }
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
        if let Some(held) = turn.held.take() {
            self.keep_grant(held);
        }
    }
}
