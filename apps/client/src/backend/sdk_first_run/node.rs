// SPDX-License-Identifier: AGPL-3.0-only
//! Reaching the node the person typed and saving the one a handshake proved,
//! with the node address types of the account library.
//!
//! The id of a node comes only from the authenticated handshake of the
//! connection. A node the settings file already pins at the same name and port
//! must prove that id, and a typed long address names the id it must prove; a
//! different one is refused, never stored. The only call that writes a node is
//! [`save`], and it is given a [`ReachedNode`].

use std::path::Path;

use pigeon_sdk::node_address::{KnownNode, NodeEndpoint, SHORT_ID_CHARACTERS, reach_node};
use pigeon_sdk::port::NodeProbe;

use crate::backend::mapping;
use crate::backend::settings;
use crate::port::first_run::{
    CONFIRM_ID_CHARACTERS, DifferentNode, IdOrigin, NodeAddress, NodeEntry, NodeId, NodeRefusal,
    ReachedNode, SavedNode,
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
fn saved_nodes(profile_dir: &Path) -> Vec<KnownNode> {
    settings::load(profile_dir).map_or_else(
        |_refused| Vec::new(),
        |loaded| {
            loaded
                .node_addresses()
                .iter()
                .filter_map(|text| KnownNode::parse(text).ok())
                .collect()
        },
    )
}

/// Reaches the node `entry` names and learns the id its handshake proves.
///
/// # Errors
/// [`NodeRefusal`]: the form is no node, nothing answered, or the node proved
/// another id than the one the settings file pins at its name and port, or the
/// one the typed long address names.
pub(in crate::backend) async fn reach<P: NodeProbe>(
    probe: &P,
    profile_dir: &Path,
    entry: &NodeEntry,
) -> Result<ReachedNode, NodeRefusal> {
    let (endpoint, typed_id) = match typed_form(entry)? {
        Typed::Endpoint(endpoint) => (endpoint, None),
        Typed::Known(known) => (known.endpoint().clone(), Some(known)),
    };
    let saved = saved_nodes(profile_dir)
        .into_iter()
        .find(|node| *node.endpoint() == endpoint);
    let (named, origin) = match (&saved, &typed_id) {
        (Some(saved), _) => (Some(saved), IdOrigin::Saved),
        (None, Some(typed)) => (Some(typed), IdOrigin::Typed),
        (None, None) => (None, IdOrigin::Learned),
    };
    let named_text = named.map(|node| node.peer_id().to_string());
    let reached = reach_node(probe, &endpoint, named.map(|node| *node.peer_id()))
        .await
        .map_err(|error| mapping::reach_refusal(error, named_text.as_deref()))?;
    let known = reached.known();
    // A long address names an id of its own: the node that answered must be
    // that one, also when the settings file pins another id at the same name.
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

/// The node the settings file of `profile_dir` names first: the entry node,
/// with the id it was saved with. `None` when the file names none. No node is
/// asked.
///
/// # Errors
/// [`NodeRefusal::Malformed`] when the settings file cannot be used or names a
/// node that is not in the stored form.
pub(in crate::backend) fn saved(profile_dir: &Path) -> Result<Option<SavedNode>, NodeRefusal> {
    let loaded = settings::load(profile_dir).map_err(|_| NodeRefusal::Malformed)?;
    loaded
        .node_addresses()
        .first()
        .map(|text| {
            let known = long_address(text)?;
            Ok(SavedNode::new(
                NodeAddress::checked(known.address()),
                known.endpoint().to_string(),
                NodeId::new(known.peer_id().to_string()),
            ))
        })
        .transpose()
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

/// Saves `node` as the entry node of the profile in `profile_dir`.
///
/// # Errors
/// [`NodeRefusal::NotSaved`] when the settings file or its folder was refused,
/// the file breaks a rule, would be too long or could not be written.
pub(in crate::backend) fn save(profile_dir: &Path, node: &ReachedNode) -> Result<(), NodeRefusal> {
    let known = KnownNode::parse(node.address().text()).map_err(|_| NodeRefusal::NotSaved)?;
    settings::save_node_addresses(profile_dir, &known).map_err(|_| NodeRefusal::NotSaved)
}

#[cfg(test)]
mod tests;
