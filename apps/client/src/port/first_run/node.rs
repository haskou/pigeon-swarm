// SPDX-License-Identifier: AGPL-3.0-only
//! The node of the account, in types of the client: what the person typed, the
//! node a handshake proved, and why a typed node was not taken.
//!
//! The ids and the address of a node are public data. The id of a node is
//! learned once, from the authenticated handshake of the connection
//! ([`ReachedNode`]); no id is ever read from a message, a record or the typed
//! name. Only a backend makes a [`ReachedNode`].

/// A node address the account library accepted: the stored form of a node, its
/// name and port and `/p2p/<node id>`. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAddress(String);

impl NodeAddress {
    /// The address `text`, which a backend checked.
    #[must_use]
    pub(crate) const fn checked(text: String) -> Self {
        Self(text)
    }

    /// The address as text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// A node as the person typed it, not checked: `name:port`, or the long address
/// that includes the node id. A screen shows it back as a text node only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEntry(String);

impl NodeEntry {
    /// What the person typed in the node field.
    #[must_use]
    pub const fn typed(text: String) -> Self {
        Self(text)
    }

    /// The typed text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl From<&NodeAddress> for NodeEntry {
    /// The entry that holds an accepted address again, for a field the person
    /// comes back to.
    fn from(address: &NodeAddress) -> Self {
        Self(address.0.clone())
    }
}

/// The id of a node: the text of its peer id, all of it. Public data. Two ids
/// are the same node when the values are equal; the screens never compare a
/// shortened text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeId(String);

/// The characters of one group of a node id, as it is drawn to be read aloud
/// and compared.
const GROUP: usize = 4;

impl NodeId {
    /// The id `text`, as a backend read it from a handshake or a stored
    /// address.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The whole id as text, the form that is copied.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// The whole id in groups of four characters apart by a space, the form
    /// that is read and compared.
    #[must_use]
    pub fn grouped(&self) -> String {
        let characters: Vec<char> = self.0.chars().collect();
        characters
            .chunks(GROUP)
            .map(|group| group.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The last `count` characters of the id: a label for a list, never the
    /// text a person compares to trust a node.
    #[must_use]
    pub fn ending(&self, count: usize) -> String {
        let skipped = self.0.chars().count().saturating_sub(count);
        self.0.chars().skip(skipped).collect()
    }
}

/// Where the id a node proved was named before the handshake, if anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdOrigin {
    /// Nowhere: the id comes from the node that answered, and the person is
    /// asked to compare it.
    Learned,
    /// In the long address the person typed.
    Typed,
    /// In the settings file of the profile.
    Saved,
}

/// A node a handshake proved: the address to store, what the person typed and
/// the id the node answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachedNode {
    address: NodeAddress,
    name_and_port: String,
    id: NodeId,
    origin: IdOrigin,
    by_name: bool,
}

impl ReachedNode {
    /// The node at `name_and_port` whose handshake proved `id`, stored as
    /// `address`. `origin` says where that id was named before the handshake,
    /// and `by_name` whether the host is a name that is looked up each time the
    /// node is reached, rather than an internet address.
    #[must_use]
    pub(crate) const fn new(
        address: NodeAddress,
        name_and_port: String,
        id: NodeId,
        origin: IdOrigin,
        by_name: bool,
    ) -> Self {
        Self {
            address,
            name_and_port,
            id,
            origin,
            by_name,
        }
    }

    /// The stored address: the name and port with the id.
    #[must_use]
    pub const fn address(&self) -> &NodeAddress {
        &self.address
    }

    /// The name and port, without the id.
    #[must_use]
    pub fn name_and_port(&self) -> &str {
        &self.name_and_port
    }

    /// The id the node proved.
    #[must_use]
    pub const fn id(&self) -> &NodeId {
        &self.id
    }

    /// Where the id was named before the handshake.
    #[must_use]
    pub const fn origin(&self) -> IdOrigin {
        self.origin
    }

    /// `true` when the node is reached through a name that is looked up each
    /// time, `false` for an internet address.
    #[must_use]
    pub const fn looked_up_by_name(&self) -> bool {
        self.by_name
    }
}

/// The node that answered with another id than the one that was named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentNode {
    named: NodeId,
    answered: NodeId,
}

impl DifferentNode {
    /// The node whose id was `named` (typed in a long address, or saved) and
    /// that answered as `answered`.
    #[must_use]
    pub(crate) const fn new(named: NodeId, answered: NodeId) -> Self {
        Self { named, answered }
    }

    /// The id that was named.
    #[must_use]
    pub const fn named(&self) -> &NodeId {
        &self.named
    }

    /// The id that answered.
    #[must_use]
    pub const fn answered(&self) -> &NodeId {
        &self.answered
    }
}

/// Why a typed node was not taken. The account library tells the rules of the
/// typed form apart, and the backend picks the variant by the rule that broke,
/// never by the text of an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeRefusal {
    /// The long address is not the address of a node.
    Malformed,
    /// The long address is a path that has no `/p2p/<peer id>` part.
    NoPeerId,
    /// The name has a character that a node name cannot have, or is empty, too
    /// long, or has an empty part.
    Name,
    /// The port is missing, is not a number, or is not between 1 and 65535.
    Port,
    /// The name led to no address that a node can be at. No node was asked.
    NoAddress,
    /// The node answered and refused: it rejected the connection or the
    /// request.
    Refused,
    /// The node did not answer: no connection, a failed lookup, or a timeout.
    Unreachable,
    /// A node answered with another id than the one that was named.
    DifferentNode(DifferentNode),
    /// The node was reached and could not be saved in the settings file of the
    /// profile.
    NotSaved,
}
