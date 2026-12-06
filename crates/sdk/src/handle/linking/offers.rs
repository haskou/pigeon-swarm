// SPDX-License-Identifier: AGPL-3.0-only
//! The one live offer of the owner thread and the id that names it (ADR 0028 section 2.9,
//! "Linking"): one slot, and an id that is minted by the owner thread, never reused and compared
//! before anything is taken.
//!
//! A device links one other device at a time, so there is one slot. Without a name, a late command
//! of an offer that was cancelled would hit the next one, whose check code the user never compared
//! (E8). So the owner thread names every offer with an [`OfferId`] that grows and is never reused,
//! and every command that carries one compares it before it touches anything.
//!
//! ```text
//!  (empty) --begin--> id --place--> Offered --confirm--> Confirmed --take_confirmed--> (empty)
//!                                     |                                                 |
//!                       typed mismatch: (empty)             gate refused or send failed: still empty
//!                                                           send done: `mark_sent`, which lasts
//!                                                           until the linking ends
//! ```
//!
//! The stage is an enum with no wildcard arm: a stage added later has to be handled everywhere.

use super::{LinkConfirmation, OfferId};
use crate::{
    handle::error::HandleError,
    linking::{ConfirmedOffer, LinkingError, LinkingOffer},
};

/// How far the live offer got.
enum Stage<N> {
    /// Fetched and verified; the check code was not answered yet.
    Offered(LinkingOffer<N>),
    /// The user said the check codes match.
    Confirmed(ConfirmedOffer<N>),
}

/// The slot of the live offer, the id of the linking that was sent, and the next id to give.
pub(in crate::handle) struct Offers<N> {
    slot: Option<(OfferId, Stage<N>)>,
    /// The offer whose account was sent, until the linking ends (applied, cancelled, expired or
    /// refused): the name that the account-number yes and step four must carry.
    sent: Option<OfferId>,
    /// The id of the next offer; `None` when the numbers ran out.
    next: Option<OfferId>,
}

impl<N> Offers<N> {
    /// No offer, nothing sent, the first id of the owner thread `owner` next.
    pub(in crate::handle) const fn new(owner: u64) -> Self {
        Self {
            slot: None,
            sent: None,
            next: Some(OfferId::first(owner)),
        }
    }

    /// Offers whose next id is the last one, to test the end of the numbers.
    #[cfg(test)]
    pub(in crate::handle) const fn at_the_last_id(owner: u64) -> Self {
        Self {
            slot: None,
            sent: None,
            next: Some(OfferId::last(owner)),
        }
    }

    /// Starts an offer: refused while another is live or sent (`pending_live` says whether the
    /// linking of the sent one still runs, so an expired one frees the slot), and when the ids ran
    /// out. Nothing is dialled before this returns, so the refusal costs nothing.
    ///
    /// # Errors
    /// [`LinkingError::LinkingInProgress`] and
    /// [`HandleError::OfferLimit`].
    pub(in crate::handle) fn begin(&mut self, pending_live: bool) -> Result<OfferId, HandleError> {
        if !pending_live {
            self.sent = None;
        }
        if self.slot.is_some() || self.sent.is_some() {
            return Err(LinkingError::LinkingInProgress.into());
        }
        let id = self.next.ok_or(HandleError::OfferLimit)?;
        self.next = id.next();
        Ok(id)
    }

    /// Keeps the offer that was fetched for `id`, which [`begin`](Self::begin) gave.
    pub(in crate::handle) fn place(&mut self, id: OfferId, offer: LinkingOffer<N>) {
        self.slot = Some((id, Stage::Offered(offer)));
    }

    /// Records the user's answer to the check code of `id`. A typed code that is not the offer's
    /// ends the offer, as the library does: the slot is empty afterwards.
    ///
    /// # Errors
    /// [`HandleError::UnknownOffer`], which touches nothing; [`HandleError::AlreadyConfirmed`];
    /// the library's [`LinkingError::CheckCodeMismatch`].
    pub(in crate::handle) fn confirm(
        &mut self,
        id: OfferId,
        how: &LinkConfirmation,
    ) -> Result<(), HandleError> {
        self.require(id)?;
        let Some((held, stage)) = self.slot.take() else {
            return Err(HandleError::UnknownOffer);
        };
        match stage {
            Stage::Offered(offer) => {
                let confirmed = match how {
                    LinkConfirmation::DisplayedMatch => offer.confirm_displayed_match(),
                    LinkConfirmation::Typed(typed) => offer.confirm_typed(typed.as_str())?,
                };
                self.slot = Some((held, Stage::Confirmed(confirmed)));
                Ok(())
            }
            Stage::Confirmed(confirmed) => {
                self.slot = Some((held, Stage::Confirmed(confirmed)));
                Err(HandleError::AlreadyConfirmed)
            }
        }
    }

    /// Takes the confirmed offer of `id` for its send: the slot is empty from here on, whatever
    /// the gate and the send answer, so a refused gate gives no second try on the same offer.
    ///
    /// # Errors
    /// [`HandleError::UnknownOffer`], which touches nothing; [`HandleError::NotConfirmed`], which
    /// keeps the offer where it was.
    pub(in crate::handle) fn take_confirmed(
        &mut self,
        id: OfferId,
    ) -> Result<ConfirmedOffer<N>, HandleError> {
        self.require(id)?;
        match self.slot.take() {
            Some((_, Stage::Confirmed(confirmed))) => Ok(confirmed),
            Some((held, offered @ Stage::Offered(_))) => {
                self.slot = Some((held, offered));
                Err(HandleError::NotConfirmed)
            }
            None => Err(HandleError::UnknownOffer),
        }
    }

    /// The account of `id` was sent: its linking runs until [`end_sent`](Self::end_sent).
    pub(in crate::handle) const fn mark_sent(&mut self, id: OfferId) {
        self.sent = Some(id);
    }

    /// Checks that `id` is the offer that was sent.
    ///
    /// # Errors
    /// [`HandleError::UnknownOffer`], which touches nothing.
    pub(in crate::handle) fn holds_sent(&self, id: OfferId) -> Result<(), HandleError> {
        if self.sent == Some(id) {
            Ok(())
        } else {
            Err(HandleError::UnknownOffer)
        }
    }

    /// The linking of the sent offer ended.
    pub(in crate::handle) const fn end_sent(&mut self) {
        self.sent = None;
    }

    /// Ends the live offer when it is `id`: its caller left before it read the id, so nobody can
    /// name the offer (its nonce and its node connection would stay for ever). Another offer, or
    /// none, stays as it is: a late return of an old id must not reach the next offer.
    pub(in crate::handle) fn end_unnamed(&mut self, id: OfferId) {
        if matches!(&self.slot, Some((held, _)) if *held == id) {
            self.slot = None;
        }
    }

    /// Ends every offer, the one live and the one sent (a cancel). The next id is not reset.
    pub(in crate::handle) fn clear(&mut self) {
        self.slot = None;
        self.sent = None;
    }

    /// Whether the live offer is `id`; the one place that compares an id before a slot is taken.
    fn require(&self, id: OfferId) -> Result<(), HandleError> {
        match &self.slot {
            Some((held, _)) if *held == id => Ok(()),
            _ => Err(HandleError::UnknownOffer),
        }
    }
}
