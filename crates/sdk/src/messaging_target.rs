// SPDX-License-Identifier: AGPL-3.0-only
//! Who a send writes to and where (ADR 0021 section 2.16): a contact card the recipient issued, or
//! the target this device made of a contact it holds ([`Messenger::target_of_contact`]).
//!
//! A `Put` into a mailbox goes only to the node the held grant of the recipient names (ADR 0021
//! section 2.16.1), for a card and for a made target alike; the nodes of a target are the nodes of
//! the directory, the bundle and the intro queue, and never take a `Put`. The SDK cannot check who
//! issued a card, so every [`ContactCard`] it is handed, decoded or built, converts only to a
//! peer-issued target. A made target names the nodes kept with the contact when there are some, or
//! else the directory node of this device, so a first message or a message with no grant held goes
//! through the intro queue there.
//!
//! A made target is public data. What is enforced: it has no `encode`, lends no card, and has no
//! public constructor (the SDK alone makes one); its `Debug` prints its provenance only, never the
//! account or a node, because a made target exists only for a held contact. It is a value a caller
//! holds per call, not a listing of contacts: the contact list itself (`ContactRow`) stays secret.
//!
//! [`Messenger::target_of_contact`]: crate::Messenger::target_of_contact

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_store::kept_nodes::KeptNodesWrite;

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

/// The origins of a target. No `Debug`: [`MessagingTarget`] prints the provenance only.
#[derive(Clone, PartialEq, Eq)]
enum Kind {
    /// A card the recipient issued: its first node holds the recipient's mailbox when it names
    /// more than one, and the nodes after it take the intro queue.
    PeerIssued(ContactCard),
    /// A target this device made of a held contact at the nodes kept with it: every one is an
    /// intro node.
    KeptNodes(ContactCard),
    /// A target this device made of a held contact: its nodes are this device's directory node,
    /// the intro node.
    Synthesized(ContactCard),
}

/// Where a [`MessagingTarget`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetProvenance {
    /// A contact card the recipient issued.
    PeerIssued,
    /// A target this device made of a contact it holds, at the nodes of the contact's card that
    /// were kept when the user added it. The author of that card is not proven.
    KeptNodes,
    /// A target this device made of a contact it holds: its node is the directory node of this
    /// device, an intro node.
    Synthesized,
}

/// What an add did to the nodes kept with the contact (ADR 0021 section 2.16.1, item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeptNodesChange {
    /// The contact keeps no node and kept none before: it was added by its username.
    None,
    /// The contact kept the nodes of a card, and this add by its username deleted them: its
    /// messages go to the own directory node from now on, and the user should be told.
    Removed,
    /// The contact kept no node before and keeps the ones of this card. When the profile held the
    /// contact before this add, its messages went to the own directory node until now, and the user
    /// should be told as for [`Replaced`](Self::Replaced).
    Stored,
    /// The contact keeps what it kept before: exactly these nodes, or, when no node of the card
    /// served the records that the contact holds after the add, whatever it had, also nothing.
    Unchanged,
    /// The contact kept other nodes before: they were replaced, and the user should be told.
    Replaced,
}

impl From<KeptNodesWrite> for KeptNodesChange {
    fn from(written: KeptNodesWrite) -> Self {
        match written {
            KeptNodesWrite::Stored => Self::Stored,
            KeptNodesWrite::Unchanged => Self::Unchanged,
            KeptNodesWrite::Replaced => Self::Replaced,
        }
    }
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
            Kind::KeptNodes(_) => TargetProvenance::KeptNodes,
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

    /// The target this device makes of a held contact at the nodes of `card`, the ones kept with
    /// it. The one caller is `Messenger::target_of_contact`.
    pub(crate) const fn at_kept_nodes(card: ContactCard) -> Self {
        Self(Kind::KeptNodes(card))
    }

    /// The card the target holds: the claimed account and the node addresses to dial.
    pub(crate) const fn card(&self) -> &ContactCard {
        match &self.0 {
            Kind::PeerIssued(card) | Kind::KeptNodes(card) | Kind::Synthesized(card) => card,
        }
    }

    /// The intro nodes of `addresses`, the node addresses of [`MessagingTarget::card`] in card
    /// order: a card the recipient issued names the node of its mailbox first, which is no intro
    /// node when the card names another ([`CardNodes::of`]); a target this device made names intro
    /// nodes only ([`CardNodes::intro_only`]).
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] for no address.
    pub(crate) fn nodes<'a>(&self, addresses: &'a [&'a str]) -> Result<CardNodes<'a>, SdkError> {
        match &self.0 {
            Kind::PeerIssued(_) => CardNodes::of(addresses),
            Kind::KeptNodes(_) | Kind::Synthesized(_) => CardNodes::intro_only(addresses),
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
