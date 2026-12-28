// SPDX-License-Identifier: AGPL-3.0-only
//! Reaching the node the person typed and saving the one a handshake proved,
//! with the node address types of the account library.
//!
//! The node of the account has one home: its record in the encrypted profile
//! ([`kept`], [`keep`]). The node list of the settings file is a start value
//! for an account with no record ([`of_account`]) and a list of known nodes:
//! it is not authenticated, so it chooses no node by itself.
//!
//! The id of a node comes only from the authenticated handshake of the
//! connection. The node of the account must prove the id of its record, a node
//! the settings file lists at the same name and port must prove the listed id,
//! and a typed long address names the id it must prove; a different one is
//! refused, never stored. The calls that write a node are [`save`] and
//! [`keep`], and both are given a [`ReachedNode`]. [`remove`] takes a node off
//! the list of the file, and never the one of the account.

use std::path::Path;

use pigeon_sdk::node_address::{KnownNode, NodeEndpoint, SHORT_ID_CHARACTERS, reach_node};
use pigeon_sdk::port::NodeProbe;
use pigeon_sdk::{Handle, HandleError, StoredNode};

use crate::backend::mapping;
use crate::backend::settings::{self, LoadError, SaveError};
use crate::port::first_run::{
    AccountNode, CONFIRM_ID_CHARACTERS, DifferentNode, IdOrigin, NodeAddress, NodeEntry, NodeId,
    NodeRefusal, NotRemoved, ReachedNode, SavedNode,
};

/// What the person typed, once its form was checked.
enum Typed {
    /// `name:port`: no id is named.
    Endpoint(NodeEndpoint),
    /// The long address that names the id the node must prove.
    Known(KnownNode),
}

// The characters the question about a new node id names are the characters of
// the id that the library gives a person to compare.
const _: () = assert!(CONFIRM_ID_CHARACTERS == SHORT_ID_CHARACTERS);

/// The node of a long address, with the refusal that says what it lacks.
fn long_address(text: &str) -> Result<KnownNode, NodeRefusal> {
    KnownNode::parse(text).map_err(|_| mapping::long_address_refusal(text))
}

/// The form of `entry`: `name:port`, or a long address (it starts with `/`)
/// in the stored form of a node. No node is asked.
fn typed_form(entry: &NodeEntry) -> Result<Typed, NodeRefusal> {
    // White space around a pasted address is not part of it.
    let text = entry.text().trim();
    if entry.is_long_address() {
        long_address(text).map(Typed::Known)
    } else {
        NodeEndpoint::parse(text)
            .map(Typed::Endpoint)
            .map_err(mapping::endpoint_refusal)
    }
}

/// The nodes the settings file of `profile_dir` names, with their ids.
///
/// A file that cannot be read, or breaks a rule, pins nothing here: the start
/// of the app refuses such a file before any screen, so this only happens when
/// the file changed since. Reaching a node then takes the id from the handshake
/// again, and saving it is refused by the same rule ([`save`]).
fn listed_nodes(profile_dir: &Path) -> Vec<KnownNode> {
    read_nodes(profile_dir).unwrap_or_default()
}

/// The nodes the settings file of `profile_dir` names, in its order, or `None`
/// when the file cannot be read or breaks a rule.
fn read_nodes(profile_dir: &Path) -> Option<Vec<KnownNode>> {
    let loaded = settings::load(profile_dir).ok()?;
    let nodes = loaded.node_addresses().iter();
    Some(
        nodes
            .filter_map(|text| KnownNode::parse(text).ok())
            .collect(),
    )
}

/// As the port call `saved_nodes`, for the settings file of `profile_dir`.
pub(in crate::backend) fn all_listed(profile_dir: &Path) -> Option<Vec<SavedNode>> {
    read_nodes(profile_dir).map(|nodes| nodes.iter().map(saved_of).collect())
}

/// The first node the settings file of `profile_dir` lists. `None` when it
/// lists none, cannot be used, or lists first a text that is not in the stored
/// form: no later node of the list takes its place.
pub(in crate::backend) fn first_listed(profile_dir: &Path) -> Option<SavedNode> {
    let loaded = settings::load(profile_dir).ok()?;
    let first = loaded.node_addresses().first()?;
    KnownNode::parse(first).ok().map(|known| saved_of(&known))
}

/// Reaches the node `entry` names and learns the id its handshake proves.
///
/// `kept` is the node of the account. At its name and port only its id is
/// taken, and only its id is [`IdOrigin::Saved`]. An id the settings file lists
/// there can refuse the node that answers and says nothing for it: that node
/// is shown with its whole id, as one that nothing named, unless the person
/// typed that id in a long address.
///
/// # Errors
/// [`NodeRefusal`]: the form is no node, nothing answered, or the node proved
/// another id than the one of `kept` or of the settings file at its name and
/// port, or the one the typed long address names.
pub(in crate::backend) async fn reach<P: NodeProbe>(
    probe: &P,
    profile_dir: &Path,
    kept: Option<&SavedNode>,
    entry: &NodeEntry,
) -> Result<ReachedNode, NodeRefusal> {
    let (endpoint, typed_id) = match typed_form(entry)? {
        Typed::Endpoint(endpoint) => (endpoint, None),
        Typed::Known(known) => (known.endpoint().clone(), Some(known)),
    };
    let kept = kept
        .and_then(|node| KnownNode::parse(node.address().text()).ok())
        .filter(|node| *node.endpoint() == endpoint);
    let listed = listed_nodes(profile_dir)
        .into_iter()
        .find(|node| *node.endpoint() == endpoint);
    let origin = match (&kept, &typed_id) {
        (Some(_), _) => IdOrigin::Saved,
        (None, Some(_)) => IdOrigin::Typed,
        (None, None) => IdOrigin::Learned,
    };
    let named = kept.as_ref().or(listed.as_ref()).or(typed_id.as_ref());
    let named_text = named.map(|node| node.peer_id().to_string());
    let reached = reach_node(probe, &endpoint, named.map(|node| *node.peer_id()))
        .await
        .map_err(|error| mapping::reach_refusal(error, named_text.as_deref()))?;
    let known = reached.known();
    // A long address names an id of its own: the node that answered must be
    // that one, also when another id is pinned at the same name.
    if let Some(typed) = &typed_id
        && typed.peer_id() != known.peer_id()
    {
        return Err(NodeRefusal::DifferentNode(DifferentNode::new(
            NodeId::new(typed.peer_id().to_string()),
            reached_of(known, IdOrigin::Learned),
        )));
    }
    Ok(reached_of(known, origin))
}

/// The node `known` as the port shows it: the stored address, the name and
/// port, the id and where the id was named. Nothing is asked or stored.
pub(in crate::backend) fn reached_of(known: &KnownNode, origin: IdOrigin) -> ReachedNode {
    ReachedNode::new(
        NodeAddress::checked(known.address()),
        known.endpoint().to_string(),
        NodeId::new(known.peer_id().to_string()),
        origin,
        known.endpoint().is_name(),
    )
}

/// The node `known` as the port shows one that was saved: the stored address,
/// the name and port and the id. Nothing is asked or stored.
pub(in crate::backend) fn saved_of(known: &KnownNode) -> SavedNode {
    SavedNode::new(
        NodeAddress::checked(known.address()),
        known.endpoint().to_string(),
        NodeId::new(known.peer_id().to_string()),
    )
}

/// The node of the account, from `read`, the answer of the account library for
/// its record in the encrypted profile. `None` when there is no record.
///
/// # Errors
/// [`NodeRefusal::Malformed`] when the record was not read, or names a node in
/// a form this client cannot show. That is never the same as no record.
pub(in crate::backend) fn kept(
    read: Result<Option<StoredNode>, HandleError>,
) -> Result<Option<SavedNode>, NodeRefusal> {
    read.map_err(|_| NodeRefusal::Malformed)?
        .map(|stored| {
            KnownNode::parse(&stored.address().to_string())
                .map(|known| saved_of(&known))
                .map_err(|_| NodeRefusal::Malformed)
        })
        .transpose()
}

/// The node an account that was just opened is used with, from `read` as in
/// [`kept`]. The settings file of `profile_dir` is read only for an account
/// that has no record: its first node is the start value of the node step.
pub(in crate::backend) fn of_account(
    read: Result<Option<StoredNode>, HandleError>,
    profile_dir: &Path,
) -> AccountNode {
    match kept(read) {
        Ok(Some(node)) => AccountNode::Kept(node),
        Ok(None) => AccountNode::None {
            listed: first_listed(profile_dir),
        },
        Err(_) => AccountNode::Unreadable,
    }
}

/// The node of an address that is already in the stored form, as the settings
/// file holds it. Only the form is checked: no node is asked and nothing is
/// saved, so it is no proof that a node answers there.
///
/// # Errors
/// [`NodeRefusal::NoPeerId`] when the path has no `/p2p/<peer id>` part,
/// [`NodeRefusal::Malformed`] for any other text that is not a stored address.
pub fn stored_node(stored: &str) -> Result<NodeAddress, NodeRefusal> {
    long_address(stored.trim()).map(|known| NodeAddress::checked(known.address()))
}

/// Makes `node` the node of the open account `handle`, in its record in the
/// encrypted profile. No node is asked.
///
/// # Errors
/// [`NodeRefusal::NotSaved`] when the record was not written. It is unchanged
/// then.
pub(in crate::backend) async fn keep(
    handle: &Handle,
    node: &ReachedNode,
) -> Result<(), NodeRefusal> {
    let known = KnownNode::parse(node.address().text()).map_err(|_| NodeRefusal::NotSaved)?;
    handle
        .keep_node(known)
        .await
        .map_err(|_| NodeRefusal::NotSaved)
}

/// Saves `node` as the first node of the settings file of `profile_dir`.
///
/// # Errors
/// [`NodeRefusal::ListFull`] when the file has no room for one more node;
/// [`NodeRefusal::NotSaved`] when the settings file or its folder was refused,
/// the file breaks a rule, would be too long or could not be written.
pub(in crate::backend) fn save(profile_dir: &Path, node: &ReachedNode) -> Result<(), NodeRefusal> {
    let known = KnownNode::parse(node.address().text()).map_err(|_| NodeRefusal::NotSaved)?;
    settings::save_node_addresses(profile_dir, &known).map_err(|error| match error {
        SaveError::FullList => NodeRefusal::ListFull,
        SaveError::Current(_)
        | SaveError::NewList(_)
        | SaveError::TooLarge
        | SaveError::Write(_) => NodeRefusal::NotSaved,
    })
}

/// Takes `node` off the list of the settings file of `profile_dir`, by its
/// whole address with the id. `account` is the node of the account as its
/// record holds it now: it is never removed, and it takes the place of the last
/// other node.
///
/// # Errors
/// [`NotRemoved::NotWritten`] when the file or its folder was refused or could
/// not be written; [`NotRemoved::Refused`] when `node` is the one of the
/// account, or a rule of the file refuses the current file or the new one. A
/// refusal of the second kind wrote nothing.
pub(in crate::backend) fn remove(
    profile_dir: &Path,
    node: &SavedNode,
    account: &SavedNode,
) -> Result<(), NotRemoved> {
    let known = |saved: &SavedNode| {
        KnownNode::parse(saved.address().text()).map_err(|_| NotRemoved::Refused)
    };
    let (node, account) = (known(node)?, known(account)?);
    if node == account {
        return Err(NotRemoved::Refused);
    }
    settings::remove_node_address(profile_dir, &node, &account).map_err(|error| match error {
        SaveError::Current(LoadError::File(_)) | SaveError::Write(_) => NotRemoved::NotWritten,
        SaveError::Current(LoadError::Invalid(_))
        | SaveError::FullList
        | SaveError::NewList(_)
        | SaveError::TooLarge => NotRemoved::Refused,
    })
}

#[cfg(test)]
mod tests;
