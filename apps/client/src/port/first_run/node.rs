// SPDX-License-Identifier: AGPL-3.0-only
//! The node of the account, in types of the client: what the person typed, the
//! node a handshake proved, and why a typed node was not taken.
//!
//! The ids and the address of a node are public data. The id of a node is
//! learned once, from the authenticated handshake of the connection
//! ([`ReachedNode`]); no id is ever read from a message, a record or the typed
//! name. Only a backend makes a [`ReachedNode`].

use super::PortFuture;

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

    /// `true` when this is an address of the node `id`: the id at the end of
    /// the stored form is `id`, all of it.
    #[must_use]
    pub fn is_of(&self, id: &NodeId) -> bool {
        self.0
            .rsplit_once("/p2p/")
            .is_some_and(|(_, named)| named == id.text())
    }

    /// `true` when both are addresses of one node: the ids are equal.
    #[must_use]
    pub fn same_node(&self, other: &Self) -> bool {
        let id = |address: &Self| {
            let (_, id) = address.0.rsplit_once("/p2p/")?;
            Some(NodeId::new(id.to_owned()))
        };
        id(self).is_some_and(|id| other.is_of(&id))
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

    /// Whether the person typed a long address (it starts with `/`, after any
    /// white space around it) and not a `name:port`. This only tells which of
    /// the two forms to check; the library alone decides what is accepted.
    #[must_use]
    pub fn is_long_address(&self) -> bool {
        self.0.trim().starts_with('/')
    }
}

impl From<&NodeAddress> for NodeEntry {
    /// The entry that holds an accepted address again, for a field the person
    /// comes back to.
    fn from(address: &NodeAddress) -> Self {
        Self(address.0.clone())
    }
}

/// The characters at the end of a new node id that the question about using it
/// names. The account library holds the same number as the least that cannot
/// be ground by an impostor; the backend refuses to build if the two differ.
pub const CONFIRM_ID_CHARACTERS: usize = 16;

/// The characters at the end of an id that label a node already compared.
const LABEL_CHARACTERS: usize = 5;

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

    /// The whole id as text, the form the Copy button writes: no space in it.
    /// A selection of the box on screen copies the spaces of
    /// [`NodeId::grouped`] too: the same id, another text.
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

    /// The end of the id: the label of a node that was already compared, never
    /// the text a person compares to trust a node.
    #[must_use]
    pub fn label(&self) -> String {
        self.ending(LABEL_CHARACTERS)
    }

    /// The last `count` characters of the id.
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
    /// In the encrypted profile: it is the node of the account.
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

    /// `true` when nothing named the id before the handshake: the person is
    /// shown all of it, to compare it with the one the owner gave.
    #[must_use]
    pub const fn is_to_compare(&self) -> bool {
        matches!(self.origin, IdOrigin::Learned)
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
    answered: ReachedNode,
}

impl DifferentNode {
    /// The node whose id was `named` (typed in a long address, or saved) and
    /// that answered as `answered`, a node its handshake proved.
    #[must_use]
    pub(crate) const fn new(named: NodeId, answered: ReachedNode) -> Self {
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
        self.answered.id()
    }

    /// The node that answered, with the id its handshake proved: the only node
    /// the person can choose to use instead of the one that was named, and
    /// only after being shown its id.
    #[must_use]
    pub const fn answered_node(&self) -> &ReachedNode {
        &self.answered
    }
}

/// A node that was saved: where it is and the id it was pinned with. Nothing
/// asked the node; the id is the one that was saved. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedNode {
    address: NodeAddress,
    name_and_port: String,
    id: NodeId,
}

impl SavedNode {
    /// The saved node at `name_and_port`, stored as `address`, pinned to `id`.
    #[must_use]
    pub(crate) const fn new(address: NodeAddress, name_and_port: String, id: NodeId) -> Self {
        Self {
            address,
            name_and_port,
            id,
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

    /// The id the node was saved with.
    #[must_use]
    pub const fn id(&self) -> &NodeId {
        &self.id
    }
}

/// The node an account that the unlock opened is used with, as the encrypted
/// profile answered. The settings file names a node only where the profile
/// names none, and that one is a start value for the person to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountNode {
    /// The profile holds the node of the account.
    Kept(SavedNode),
    /// The profile holds no node. `listed` is the first node of the settings
    /// file, when it names one.
    None {
        /// The start value for the node step.
        listed: Option<SavedNode>,
    },
    /// The profile holds a node that cannot be read. Nothing was changed.
    Unreadable,
}

/// What the node of the account asks of the backend, for the node step of the
/// first run and for the node page of the settings: one set of calls and one
/// model, so a node is reached and saved the same way from both.
pub trait NodeBackend {
    /// Reaches the node the person typed. The typed form is checked first and
    /// a refused form contacts nothing; then the node is asked for its id,
    /// which its handshake proves. `kept` is the node of the account, when it
    /// has one: a node at the same name and port must prove the id of that
    /// one, and only then is the answer [`IdOrigin::Saved`]. A node the
    /// settings file lists at the same name and port must prove the listed id,
    /// which can refuse a node and never vouches for one. Nothing is written.
    ///
    /// A later [`FirstRunBackend::profile_start`] or
    /// [`FirstRunBackend::close_unlocked`] ends the check with
    /// [`NodeRefusal::Unreachable`]: nobody waits for it any more.
    ///
    /// [`FirstRunBackend::profile_start`]: super::FirstRunBackend::profile_start
    /// [`FirstRunBackend::close_unlocked`]: super::FirstRunBackend::close_unlocked
    ///
    /// # Errors
    /// [`NodeRefusal`]: the form is not a node, the node was not reached, or
    /// it proved another id than the one named.
    fn reach_node(
        &self,
        typed: &NodeEntry,
        kept: Option<&SavedNode>,
    ) -> PortFuture<Result<ReachedNode, NodeRefusal>>;

    /// Saves the node a handshake proved as the first node of the settings
    /// file, and, while this backend holds an account the unlock opened, as the
    /// node of that account.
    ///
    /// # Errors
    /// [`NodeRefusal::ListFull`] when the file has no room for one more node,
    /// and nothing was written; [`NodeRefusal::NotSaved`] when one of the two
    /// could not be written.
    fn save_node(&self, node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>>;

    /// The nodes the settings file lists now, in its order. `None` when the file
    /// could not be read. No node is asked.
    fn saved_nodes(&self) -> PortFuture<Option<Vec<SavedNode>>>;

    /// Takes `node` off the list of the settings file, by its whole address with
    /// the id. `account` is the node of the account, as its encrypted profile
    /// holds it at the moment of the removal: it is never removed, and it takes
    /// the place of the last other node, because the list keeps one.
    ///
    /// # Errors
    /// [`NotRemoved`]: the node is still on the list, but for one case of
    /// [`NotRemoved::NotWritten`]: when only the last sync of the write failed,
    /// the new list can be in place. [`Self::saved_nodes`] says what it is.
    fn remove_node(
        &self,
        node: &SavedNode,
        account: &SavedNode,
    ) -> PortFuture<Result<(), NotRemoved>>;
}

/// Why a saved node was not removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRemoved {
    /// The settings file, or its folder, was refused or could not be written.
    NotWritten,
    /// Nothing was written: the node of the account is not known or is the one
    /// that was to go, or the new list breaks a rule of the file.
    Refused,
}

/// The node backend of a window that has none: every call answers that no node
/// is reached and nothing is saved.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNodes;

impl NodeBackend for NoNodes {
    fn reach_node(
        &self,
        _typed: &NodeEntry,
        _kept: Option<&SavedNode>,
    ) -> PortFuture<Result<ReachedNode, NodeRefusal>> {
        Box::pin(std::future::ready(Err(NodeRefusal::Unreachable)))
    }

    fn save_node(&self, _node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>> {
        Box::pin(std::future::ready(Err(NodeRefusal::NotSaved)))
    }

    fn saved_nodes(&self) -> PortFuture<Option<Vec<SavedNode>>> {
        Box::pin(std::future::ready(None))
    }

    fn remove_node(
        &self,
        _node: &SavedNode,
        _account: &SavedNode,
    ) -> PortFuture<Result<(), NotRemoved>> {
        Box::pin(std::future::ready(Err(NotRemoved::NotWritten)))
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
    /// The transport refused the address before it dialled. No node was
    /// asked.
    NoAddress,
    /// The name could not be looked up, or it led to no usable address.
    LookupFailed,
    /// The name led to an address that no node is dialled at (an address that
    /// is not one of a node, such as one that only names this computer or a
    /// whole network). Nothing was sent.
    DestinationRefused,
    /// Every address of the name answered that nothing accepts the
    /// connection: the node is not running there, or the port is wrong.
    ConnectionRefused,
    /// The connection proved another id than the one the address names. The
    /// transport does not hand over the id that answered.
    IdChanged,
    /// The node answered and refused: it rejected the connection or the
    /// request.
    Refused,
    /// The node did not answer: no connection, a failed lookup, or a timeout.
    Unreachable,
    /// A node answered with another id than the one that was named.
    DifferentNode(DifferentNode),
    /// The node was reached and the settings file lists the most nodes it can:
    /// none is dropped to make room, and nothing was written.
    ListFull,
    /// The node was reached and could not be saved, in the settings file or in
    /// the profile.
    NotSaved,
    /// The node was reached and does not have the account, and another node
    /// that has it still serves it. Nothing was written.
    AccountElsewhere,
    /// The node was reached, and whether it has the account could not be
    /// checked. Nothing was written.
    AccountNotChecked,
}

impl NodeRefusal {
    /// `true` when the node was reached and it is the save that was refused:
    /// the page that showed the node, with the button that was pressed, is
    /// gone, and nothing is wrong with the typed address.
    #[must_use]
    pub const fn is_of_the_save(&self) -> bool {
        matches!(
            self,
            Self::ListFull | Self::NotSaved | Self::AccountElsewhere | Self::AccountNotChecked
        )
    }
}
