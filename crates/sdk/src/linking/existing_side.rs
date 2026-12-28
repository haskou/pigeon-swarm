// SPDX-License-Identifier: AGPL-3.0-only
//! What the **existing device** runs in device linking (spec section 3.2, flow
//! F06; ADR 0025 sections 2.7, 2.8.1, 2.8.2 and 2.8.4, ADR 0021 section 2.7
//! writer side):
//!
//! - `offer` (with `sent_accounts`): the checks E1 to E8 on the text of a code,
//!   giving a [`LinkingOffer`] and, after the user's comparison, a
//!   [`ConfirmedOffer`];
//! - `existing`: [`ExistingDevice`], which runs the send of E9 and holds the
//!   one pending linking (`pending`), then step four (A1 to A9) on the reply;
//!   [`SendError`](super::SendError) is the error of that send;
//! - `own`: [`OwnLinking`], the one [`ExistingDevice`] of a device.
//!
//! The bytes and checks shared with the new device are in [`super::wire`].

mod existing;
mod offer;
mod own;
mod pending;
mod sent_accounts;

#[cfg(test)]
pub(crate) use self::existing::tests::scene::{ListNode, ProfileHold, Publish, Request, Scene};
pub(crate) use self::pending::Deadline;
pub use self::{
    existing::{
        AcceptedReply, ExistingDevice, InboxOutcome, LinkedDevice, MessageSender, OfferedListing,
        ProvisioningReceipt, ReplyEvent, StepFour, StepFourError,
    },
    offer::{ConfirmedOffer, LinkingOffer, check_bundle_age},
    own::{LinkingGuard, OwnLinking},
    pending::{PENDING_LINKING_TIMEOUT, PendingLinking},
    sent_accounts::SENT_ACCOUNT_MEMORY,
};
