// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every type that crosses the channel of the handle: the one list the review holds.
//! A type that is not here cannot be put in a slot; the rules are in `wire.rs`.

use std::time::Duration;

use pigeon_crypto::account::AccountId;

use super::{
    delivery::{Handed, Ticket},
    error::HandleError,
    linking::{GatePassword, LinkConfirmation, LinkedView, LinkingCodeText, OfferId, OfferStarted},
    payload::{LinkingStatus, OutgoingText},
    receivers::ReceiverId,
    wire::{wire_public, wire_secret},
};
use crate::{
    ContactCard, InboxOutcome, NetworkId, NodeRoles, PendingRotation, RecheckSettings,
    error::TransportError,
    linking::{ProvisioningReceipt, ReplyEvent},
    messenger::{AddedContact, RotationRunReport, SendReport},
    own_recheck::NetworkNodes,
};

// Public: each has `Debug`, which `wire_public!` asserts.
wire_public!(AccountId);
wire_public!(AddedContact);
wire_public!(LinkConfirmation);
wire_public!(ContactCard);
wire_public!(Duration);
wire_public!(HandleError);
wire_public!(LinkedView);
wire_public!(LinkingStatus);
wire_public!(NetworkId);
wire_public!(NetworkNodes);
wire_public!(NodeRoles);
wire_public!(OfferId);
wire_public!(OfferStarted);
wire_public!(PendingRotation);
wire_public!(ProvisioningReceipt);
wire_public!(ReceiverId);
wire_public!(RecheckSettings);
wire_public!(ReplyEvent);
wire_public!(RotationRunReport);
wire_public!(SendReport);
wire_public!(TransportError);
wire_public!(bool);

// Secret: message plaintext, what names an unconfirmed message, and the two secrets of the linking
// commands. None has `Debug` or `Display`, which `wire_secret!` asserts.
wire_secret!(GatePassword);
wire_secret!(Handed);
wire_secret!(InboxOutcome);
wire_secret!(LinkingCodeText);
wire_secret!(OutgoingText);
wire_secret!(Ticket);
