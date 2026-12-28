// SPDX-License-Identifier: AGPL-3.0-only
//! The grant gate: whether a write grant that arrives is kept or held, and
//! whether one that leaves may go (spec section 3.2.1 rows G1, G2, G5, G6, G7
//! and W10; spec section 4.5.5). [`gate`] and [`send_refusal`] are pure: the
//! caller loads the facts, they read no store, clock or log, and no key.
//!
//! The checks of a row run in this fixed order, the first that fails is the
//! reason: G1 the sender is another account, it is the held holder, the network
//! is listed, a mailbox of this device is there; G2 another account, an
//! accepted correspondent, listed, mailbox; G5 exactly one entry, the entry
//! names the sender, listed by the own `IdentityDoc`, mailbox; G6 and G7 the
//! sender is the active holder. W10 runs ([`send_refusal`]) the correspondent,
//! listed, mailbox and mailbox-node checks, and for the intro answer the own account
//! first. A grant that leaves names the node of this run that reads the mailbox (ADR 0021
//! section 2.16.1, item 2), so a mailbox with no such node has nothing to grant.
//! Every check is one function below, used by both functions. The loads and
//! the store step (row G10) stay in `pigeon-sdk`.

// Every match on a state or verdict enum lists its arms, so a new variant fails
// to compile here and is decided on.
#![deny(clippy::wildcard_enum_match_arm)]

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    device_auth::DEVICE_ADDRESS_HASH_LEN,
    identity_records::device_list::RemoteDevice,
};
use pigeon_proto::identity_records::NetworkId;

use crate::payload::OwnGrantEntry;

/// Why no write grant goes to a device or is taken from one (spec section
/// 4.5.5). A text message then goes without a grant; a grant-only message is
/// refused. No variant names the account or the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantRefusal {
    /// The peer is not an accepted correspondent: an account this device
    /// started a conversation with, replied to, or added as a contact. A
    /// stranger whose first message was never answered gets no grant.
    #[error("the account is not an accepted correspondent")]
    NotACorrespondent,
    /// This device has no mailbox in the network, so it has nothing to grant
    /// there.
    #[error("this device has no mailbox in the network")]
    NoOwnMailbox,
    /// This device has a mailbox in the network, but no node of this run that
    /// reads it holds its current registration version, so a grant would name no
    /// node a contact could write to.
    #[error("this device has no node that holds its mailbox in the network")]
    NoMailboxNode,
    /// The verified `IdentityDoc` the profile holds for the peer does not list
    /// the network (spec section 4.5.5).
    #[error("the peer does not list the network")]
    NetworkNotListed,
}

/// Why the gate does not keep or hold a received grant: the first check of its
/// row that failed. No variant names an account, a device or a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantDrop {
    /// G1, G2: the sender is the own account, whose devices never send a
    /// contact's grant.
    SenderIsThisAccount,
    /// G5: the batch has no entry or several.
    NotOneEntry,
    /// G5: the entry does not name the device the message was opened on.
    EntryNamesAnotherDevice,
    /// G1: the sender is not the active holder of its id in the list the profile
    /// held before the message.
    SenderNotHeldHolder,
    /// G6, G7: the sender is not the holder of its id that the own lists answer:
    /// not the active holder in the held own list, or revoked in the own lists.
    SenderNotActiveHolder,
    /// A check shared with the send row failed.
    Refused(GrantRefusal),
}

/// The networks of a grant and what the caller loaded about them.
#[derive(Debug, Clone, Copy)]
pub struct NetworkFacts<'a> {
    /// The network of the grant.
    pub network: &'a NetworkId,
    /// The networks the verified `IdentityDoc` of the grant's other party lists:
    /// the sender's (G1, G2), the own (G5), the peer's (W10). Empty lists
    /// nothing, so every network is refused.
    pub listed: &'a [NetworkId],
    /// The networks this device has a mailbox in.
    pub own_mailboxes: &'a [NetworkId],
}

/// What the entry of a sibling's batch claims about its sender; the claims of
/// the payload, which the session does not authenticate.
#[derive(Debug, Clone, Copy)]
pub struct EntryNames<'a> {
    account: &'a [u8; ACCOUNT_ID_LEN],
    key_hash: &'a [u8; DEVICE_ADDRESS_HASH_LEN],
}

impl<'a> EntryNames<'a> {
    /// The names `entry` claims, by field reads only.
    #[must_use]
    pub const fn of(entry: &'a OwnGrantEntry) -> Self {
        Self {
            account: entry.account_id(),
            key_hash: entry.device_key_hash(),
        }
    }

    /// The names of an entry that claims `account` and `key_hash`; a test builds
    /// them without a batch (only the entry's own fields name a sender in product).
    #[cfg(test)]
    const fn new(
        account: &'a [u8; ACCOUNT_ID_LEN],
        key_hash: &'a [u8; DEVICE_ADDRESS_HASH_LEN],
    ) -> Self {
        Self { account, key_hash }
    }
}

/// The one entry of a sibling's batch: its names and its network.
#[derive(Debug, Clone, Copy)]
pub struct SiblingEntry<'a> {
    /// What the entry claims about its sender.
    pub names: EntryNames<'a>,
    /// The network of its grant.
    pub networks: NetworkFacts<'a>,
}

/// The facts of one received grant, one variant per row; each carries exactly
/// the facts of its row.
#[derive(Debug, Clone, Copy)]
pub enum GrantFacts<'a> {
    /// G1: a message on a `0x02` record carries a grant.
    SendReady {
        /// This device's account.
        own_account: &'a AccountId,
        /// The device the message was opened on.
        sender: &'a RemoteDevice,
        /// The active holder of the sender's id in the list held before the
        /// message; `None` for a sender the profile did not hold.
        held_holder: Option<&'a RemoteDevice>,
        /// The grant's network, the sender's listed networks.
        networks: NetworkFacts<'a>,
    },
    /// G2: a message on a `0x01` record carries a grant.
    BoundRecord {
        /// This device's account.
        own_account: &'a AccountId,
        /// The device the message was opened on.
        sender: &'a RemoteDevice,
        /// Whether the sender's account is an accepted correspondent.
        accepted_correspondent: bool,
        /// The grant's network, the sender's listed networks.
        networks: NetworkFacts<'a>,
    },
    /// G5: a sibling device's batch.
    SiblingBatch {
        /// This device's account.
        own_account: &'a AccountId,
        /// The sibling device the message was opened on.
        sender: &'a RemoteDevice,
        /// The entry when the batch has exactly one; `None` otherwise.
        entry: Option<SiblingEntry<'a>>,
    },
    /// G6, G7: the keep of a sibling's held grant.
    SiblingKeep {
        /// The sibling device the grant came from.
        sender: &'a RemoteDevice,
        /// The holder of the sender's id the own lists answer now.
        own_holder: Option<&'a RemoteDevice>,
    },
}

/// What the gate does with a received grant: the next state of its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantVerdict {
    /// The grant goes on: kept (G1, G6) or held (G2, G5).
    Keep,
    /// The grant is dropped, stores nothing and logs nothing.
    Drop(GrantDrop),
}

/// The facts of one grant that leaves (row W10).
#[derive(Debug, Clone, Copy)]
pub enum SendFacts<'a> {
    /// The final check at the seal of a message for a peer whose contact is held.
    Seal {
        /// Whether the peer's account is an accepted correspondent.
        accepted_correspondent: bool,
        /// The grant's network, the peer's listed networks.
        networks: NetworkFacts<'a>,
        /// The networks in which this device has a mailbox that names a node.
        mailbox_nodes: &'a [NetworkId],
    },
    /// The check before any request about the peer.
    BeforeRequest {
        /// Whether the peer's account is an accepted correspondent.
        accepted_correspondent: bool,
        /// The network of the grant.
        network: &'a NetworkId,
        /// The networks this device has a mailbox in.
        own_mailboxes: &'a [NetworkId],
        /// The networks in which this device has a mailbox that names a node.
        mailbox_nodes: &'a [NetworkId],
        /// The peer's listed networks; `None` when no contact is held, and the
        /// seal asks that half.
        listed: Option<&'a [NetworkId]>,
    },
    /// The answer to an accepted correspondent's message from the intro queue.
    IntroAnswer {
        /// This device's account.
        own_account: &'a AccountId,
        /// The device whose message is answered.
        sender: &'a RemoteDevice,
        /// Whether the sender's account is an accepted correspondent.
        accepted_correspondent: bool,
        /// The grant's network, the sender's listed networks (empty when no
        /// contact is held).
        networks: NetworkFacts<'a>,
        /// The networks in which this device has a mailbox that names a node.
        mailbox_nodes: &'a [NetworkId],
    },
}

/// Decides a received grant: rows G1, G2, G5 and G6 with G7, the checks in the
/// order of the module documentation.
#[must_use]
pub fn gate(facts: &GrantFacts<'_>) -> GrantVerdict {
    match check(facts) {
        Ok(()) => GrantVerdict::Keep,
        Err(reason) => GrantVerdict::Drop(reason),
    }
}

/// Row W10: `Ok` when a grant may go, else the first check that refuses it.
///
/// # Errors
/// The [`GrantRefusal`] of the first check that failed.
pub fn send_refusal(facts: &SendFacts<'_>) -> Result<(), GrantRefusal> {
    match facts {
        SendFacts::Seal {
            accepted_correspondent,
            networks,
            mailbox_nodes,
        } => correspondent(*accepted_correspondent)
            .and_then(|()| networks_checked(networks))
            .and_then(|()| mailbox_node_named(mailbox_nodes, networks.network)),
        SendFacts::BeforeRequest {
            accepted_correspondent,
            network,
            own_mailboxes,
            mailbox_nodes,
            listed,
        } => correspondent(*accepted_correspondent)
            .and_then(|()| network_checks(own_mailboxes, *listed, network))
            .and_then(|()| mailbox_node_named(mailbox_nodes, network)),
        SendFacts::IntroAnswer {
            own_account,
            sender,
            accepted_correspondent,
            networks,
            mailbox_nodes,
        } => {
            if is_this_account(own_account, sender) {
                return Err(GrantRefusal::NotACorrespondent);
            }
            correspondent(*accepted_correspondent)
                .and_then(|()| networks_checked(networks))
                .and_then(|()| mailbox_node_named(mailbox_nodes, networks.network))
        }
    }
}

/// The checks of the received rows in order; the first that fails is the reason.
fn check(facts: &GrantFacts<'_>) -> Result<(), GrantDrop> {
    match facts {
        GrantFacts::SendReady {
            own_account,
            sender,
            held_holder,
            networks,
        } => {
            other_account(own_account, sender)?;
            if !is_holder(sender, *held_holder) {
                return Err(GrantDrop::SenderNotHeldHolder);
            }
            networks_checked(networks).map_err(GrantDrop::Refused)
        }
        GrantFacts::BoundRecord {
            own_account,
            sender,
            accepted_correspondent,
            networks,
        } => {
            other_account(own_account, sender)?;
            correspondent(*accepted_correspondent).map_err(GrantDrop::Refused)?;
            networks_checked(networks).map_err(GrantDrop::Refused)
        }
        GrantFacts::SiblingBatch {
            own_account,
            sender,
            entry,
        } => {
            let entry = entry.as_ref().ok_or(GrantDrop::NotOneEntry)?;
            if !entry_names(&entry.names, own_account, sender) {
                return Err(GrantDrop::EntryNamesAnotherDevice);
            }
            networks_checked(&entry.networks).map_err(GrantDrop::Refused)
        }
        GrantFacts::SiblingKeep { sender, own_holder } => {
            if is_holder(sender, *own_holder) {
                Ok(())
            } else {
                Err(GrantDrop::SenderNotActiveHolder)
            }
        }
    }
}

/// Whether the sender is a device of the own account.
fn is_this_account(own_account: &AccountId, sender: &RemoteDevice) -> bool {
    sender.account_id() == own_account
}

/// The sender is another account than this one (rows G1 and G2).
fn other_account(own_account: &AccountId, sender: &RemoteDevice) -> Result<(), GrantDrop> {
    if is_this_account(own_account, sender) {
        Err(GrantDrop::SenderIsThisAccount)
    } else {
        Ok(())
    }
}

/// Whether `holder` is the sender itself: same account, id and key.
fn is_holder(sender: &RemoteDevice, holder: Option<&RemoteDevice>) -> bool {
    holder == Some(sender)
}

/// Both halves of the entry's claim: the own account, and the hash of the typed
/// key of the bound sender, never a hash parsed from text.
fn entry_names(names: &EntryNames<'_>, own_account: &AccountId, sender: &RemoteDevice) -> bool {
    names.account == own_account.as_bytes() && *names.key_hash == sender.key().device_address_hash()
}

/// The account is an accepted correspondent.
fn correspondent(accepted: bool) -> Result<(), GrantRefusal> {
    if accepted {
        Ok(())
    } else {
        Err(GrantRefusal::NotACorrespondent)
    }
}

/// The grant has a node to name: this device has a mailbox in `network` that names one.
fn mailbox_node_named(
    mailbox_nodes: &[NetworkId],
    network: &NetworkId,
) -> Result<(), GrantRefusal> {
    if mailbox_nodes.contains(network) {
        Ok(())
    } else {
        Err(GrantRefusal::NoMailboxNode)
    }
}

/// The network checks of one grant: listed, then a mailbox of this device.
fn networks_checked(networks: &NetworkFacts<'_>) -> Result<(), GrantRefusal> {
    network_checks(
        networks.own_mailboxes,
        Some(networks.listed),
        networks.network,
    )
}

/// [`network_refusal`] as the result of a check.
fn network_checks(
    own: &[NetworkId],
    listed: Option<&[NetworkId]>,
    network: &NetworkId,
) -> Result<(), GrantRefusal> {
    network_refusal(own, listed, network).map_or(Ok(()), Err)
}

/// Whether `network` is among the `listed` networks of an `IdentityDoc`: the one
/// listed-network predicate of every grant path.
///
/// It takes the slice, never an `Option`, so no caller reads "no list" as "every network": an
/// empty `listed` lists nothing (fail closed). The mailbox of this device is [`network_refusal`]'s
/// alone. Rows G1, G2, G5 and W10 reach it by `network_refusal`; the linking carriers of row G8
/// call it directly.
#[must_use]
pub fn network_listed(listed: &[NetworkId], network: &NetworkId) -> bool {
    listed.contains(network)
}

/// The network checks every grant row shares, in order: the network is among
/// `listed` when the networks of the peer are known (`None` skips only that
/// half), and among the `own` networks this device has a mailbox in.
#[must_use]
pub fn network_refusal(
    own: &[NetworkId],
    listed: Option<&[NetworkId]>,
    network: &NetworkId,
) -> Option<GrantRefusal> {
    if listed.is_some_and(|networks| !network_listed(networks, network)) {
        return Some(GrantRefusal::NetworkNotListed);
    }
    (!own.contains(network)).then_some(GrantRefusal::NoOwnMailbox)
}

#[cfg(test)]
mod tests;
