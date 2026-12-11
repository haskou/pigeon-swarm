// SPDX-License-Identifier: AGPL-3.0-only
//! Who a send writes to and where (ADR 0021 section 2.16): a contact card the recipient issued, or
//! the target this device made of a contact it holds ([`Messenger::target_of_contact`]).
//!
//! A `Put` into a mailbox goes only to the first node of a card the caller presents as issued by
//! the recipient: that card is the one proof of the node of the recipient's mailbox, since a held
//! grant names no node. The SDK cannot check who issued a card, so every [`ContactCard`] it is
//! handed, decoded or built, converts only to a peer-issued target. A made target names the
//! directory node of this device and no mailbox node, so every send to it goes through the intro
//! queue and never names a mailbox at a node the recipient did not name.
//!
//! A made target is public data. What is enforced: it has no `encode`, lends no card, and has no
//! public constructor (the SDK alone makes one); its `Debug` prints its provenance only, never the
//! account or a node, because a made target exists only for a held contact. It is a value a caller
//! holds per call, not a listing of contacts: the contact list itself (`ContactRow`) stays secret.
//!
//! [`Messenger::target_of_contact`]: crate::Messenger::target_of_contact

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

use crate::{
    contact_card::{CardNodes, ContactCard},
    error::SdkError,
};

/// Who to write to and where: a card the recipient issued, or the target this device made of a
/// held contact (module documentation). Public data; `Debug` prints the provenance only.
#[derive(Clone, PartialEq, Eq)]
pub struct MessagingTarget(Kind);

/// The provenance only: a made target stands for a held contact, so neither its account nor its
/// node is printed (module documentation).
impl std::fmt::Debug for MessagingTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("MessagingTarget")
            .field(&self.provenance())
            .finish()
    }
}

/// The two origins of a target. No `Debug`: [`MessagingTarget`] prints the provenance only.
#[derive(Clone, PartialEq, Eq)]
enum Kind {
    /// A card the recipient issued: its first node holds the recipient's mailbox.
    PeerIssued(ContactCard),
    /// A target this device made of a held contact: its nodes are this device's directory node,
    /// and none of them is proven to hold the recipient's mailbox.
    Synthesized(ContactCard),
}

/// Where a [`MessagingTarget`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetProvenance {
    /// A contact card the recipient issued.
    PeerIssued,
    /// A target this device made of a contact it holds: a send to it never `Put`s.
    Synthesized,
}

impl MessagingTarget {
    /// The account the target claims, as bytes: a claim until the directory proves it, as for a
    /// [`ContactCard`].
    #[must_use]
    pub const fn account_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        self.card().account_bytes()
    }

    /// Where the target came from.
    #[must_use]
    pub const fn provenance(&self) -> TargetProvenance {
        match &self.0 {
            Kind::PeerIssued(_) => TargetProvenance::PeerIssued,
            Kind::Synthesized(_) => TargetProvenance::Synthesized,
        }
    }

    /// The target this device makes of the held contact `account` at the node `node`. The one
    /// maker of a synthesized target (`Messenger::target_of_contact`).
    ///
    /// # Errors
    /// [`SdkError::Contact`] for a node address a card cannot carry.
    pub(crate) fn synthesized(account: &AccountId, node: &str) -> Result<Self, SdkError> {
        let card = ContactCard::new_crypto(account, &[node.to_owned()])?;
        Ok(Self(Kind::Synthesized(card)))
    }

    /// The card the target holds: the claimed account and the node addresses to dial.
    pub(crate) const fn card(&self) -> &ContactCard {
        match &self.0 {
            Kind::PeerIssued(card) | Kind::Synthesized(card) => card,
        }
    }

    /// The node roles of `addresses`, the node addresses of [`MessagingTarget::card`] in card
    /// order: a card the recipient issued names the node of its mailbox first
    /// ([`CardNodes::of`]); a synthesized target names no mailbox node
    /// ([`CardNodes::intro_only`]).
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] for no address.
    pub(crate) fn nodes<'a>(&self, addresses: &'a [&'a str]) -> Result<CardNodes<'a>, SdkError> {
        match &self.0 {
            Kind::PeerIssued(_) => CardNodes::of(addresses),
            Kind::Synthesized(_) => CardNodes::intro_only(addresses),
        }
    }
}

impl From<ContactCard> for MessagingTarget {
    /// A card is one the recipient issued.
    fn from(card: ContactCard) -> Self {
        Self(Kind::PeerIssued(card))
    }
}

impl From<&ContactCard> for MessagingTarget {
    /// A card is one the recipient issued.
    fn from(card: &ContactCard) -> Self {
        Self(Kind::PeerIssued(card.clone()))
    }
}

/// What the send family takes: a [`ContactCard`] the recipient issued, or a [`MessagingTarget`].
/// Sealed: no other type implements it.
pub trait AsMessagingTarget: sealed::Sealed {
    /// The target this value stands for.
    fn messaging_target(&self) -> MessagingTarget;
}

impl AsMessagingTarget for ContactCard {
    fn messaging_target(&self) -> MessagingTarget {
        MessagingTarget::from(self)
    }
}

impl AsMessagingTarget for MessagingTarget {
    fn messaging_target(&self) -> MessagingTarget {
        self.clone()
    }
}

mod sealed {
    /// Only the two types of the module implement [`super::AsMessagingTarget`].
    pub trait Sealed {}
    impl Sealed for crate::contact_card::ContactCard {}
    impl Sealed for super::MessagingTarget {}
}

#[cfg(test)]
mod tests;
