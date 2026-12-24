// SPDX-License-Identifier: AGPL-3.0-only
//! The own username as the account library keeps it, what a person asks of
//! it, and what came of each change.
//!
//! Client types only. The full username is the text the account library
//! wrote: the client never joins a name with its second part, and never
//! splits one. A name is text of a person: its `Debug` prints lengths and
//! never the text.

use std::fmt;
use std::sync::Arc;

use crate::port::chat::Findable;

/// The full username, `name#XXXX-XXXX-XXXX-XXXX`, as the account library wrote
/// it. Only a backend (and a test double) makes one.
#[derive(Clone, PartialEq, Eq)]
pub struct FullNameText(String);

impl FullNameText {
    /// The full username `text`, as the account library wrote it.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FullNameText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FullNameText")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// How far the node confirmed what this device asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// A node took the last change, and no renewal is due.
    Confirmed,
    /// A change is signed and a node did not take all of it yet: it is sent
    /// again by itself.
    Waiting,
    /// The renewal is due and no node confirmed it: until then people may not
    /// find the person. It is tried again by itself.
    Renewing,
    /// The node refused the last renewal, and it is not tried again: the
    /// person has to publish again.
    RenewalRefused,
}

/// Which typed texts name a username, as the account library reads them: only a
/// backend (and a test double) makes one, for one username.
#[derive(Clone)]
pub struct NameCheck(Arc<dyn Fn(&str) -> bool + Send + Sync>);

impl NameCheck {
    /// The check that asks `names` whether a text names the username.
    #[must_use]
    pub(crate) fn new(names: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(names))
    }
}

/// The username alone decides what its check says, so two checks differ only
/// where [`OwnName::name`] does, which is compared beside them.
impl PartialEq for NameCheck {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for NameCheck {}

/// A signed step that a node did not take all of yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptStep {
    /// The renewal of the username as it is.
    Renewal,
    /// Any other step: a change that the person asked for.
    Change,
}

/// The own username of the public network, as this device holds it.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnName {
    /// The username, without its second part.
    pub name: String,
    /// Which typed texts name it.
    pub check: NameCheck,
    /// The full username, or `None` while the name is not published.
    pub full: Option<FullNameText>,
    /// Who may still find the person by it: what a node may hold, so also while
    /// a withdrawal is kept.
    pub findable: Findable,
    /// How far the node confirmed it.
    pub standing: Standing,
    /// Whether another username can be published now.
    pub rename_allowed: bool,
    /// The signed step that is kept, or none. The account library sends it
    /// before anything else, also while a renewal is due.
    pub kept: Option<KeptStep>,
}

impl OwnName {
    /// Whether somebody may still find the person by it, also while its
    /// withdrawal is kept.
    #[must_use]
    pub const fn is_published(&self) -> bool {
        !matches!(self.findable, Findable::NotPublished)
    }

    /// Whether `typed` names this username, as the account library reads it.
    #[must_use]
    pub fn is_named_by(&self, typed: &TypedName) -> bool {
        (self.check.0)(typed.text())
    }
}

impl fmt::Debug for OwnName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnName")
            .field("name_bytes", &self.name.len())
            .field("full", &self.full)
            .field("findable", &self.findable)
            .field("standing", &self.standing)
            .field("rename_allowed", &self.rename_allowed)
            .field("kept", &self.kept)
            .finish_non_exhaustive()
    }
}

/// A username as the person typed it. The account library checks it; the
/// client changes no character of it.
#[derive(Clone, PartialEq, Eq)]
pub struct TypedName(String);

impl TypedName {
    /// What the person typed in the username field.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The typed text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TypedName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TypedName")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// One change of the username, as the account library is asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernameWrite {
    /// Publish this name so that it is found this way. Another name than the
    /// one that is published replaces it.
    Publish {
        /// The username as typed.
        typed: TypedName,
        /// Who can find the person by it: never nobody, which is
        /// [`Self::Withdraw`].
        findable: Findable,
    },
    /// Stop publishing the username.
    Withdraw,
}

/// Why the node did not take a username. The order of the variants is the
/// order in which one is chosen when the node gave two answers: a reason that
/// also stops the full username comes before one that stops only the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeFault {
    /// The node holds a version this device did not sign.
    NewerHeld,
    /// The node says that the time of the record is over or not reached yet.
    TimeRefused,
    /// The node takes no new accounts, or does not serve this network.
    NotAdmitted,
    /// The node does not allow this name now.
    NameKept,
    /// The node refused the record at another of its checks.
    NotAccepted,
    /// The account holds the most usernames the node keeps for one account.
    AccountCap,
    /// The node takes no more accounts.
    NodeLimit,
    /// The usernames take all the space the node has for them.
    NetworkFull,
    /// The node lists the most accounts it can under this name.
    KeyFull,
}

/// Why a username was not read or not changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsernameFault {
    /// Fewer characters than a username has.
    TooShort,
    /// More characters than a username has.
    TooLong,
    /// The text looks like an email address.
    Email,
    /// The text holds a character no username has.
    Character,
    /// The first character is no letter.
    FirstLetter,
    /// The last character is a dot or an underscore.
    EndsWithSeparator,
    /// Two of dot and underscore follow each other.
    TwoSeparators,
    /// The text could be read as a phone number.
    Phone,
    /// The name is kept for the network.
    Reserved,
    /// The last username was published too recently. Nothing was changed.
    TooSoon {
        /// The hours until another one can be published, rounded up.
        hours: u64,
    },
    /// The node refused a part of the change.
    Node(NodeFault),
    /// The username that was used last is withdrawn, and the node refused a
    /// part of another one for this reason. The account library says it for a
    /// rename, and for a name that is published after another was withdrawn.
    RenameStopped(NodeFault),
    /// The node did not answer. A change that was signed is sent again by
    /// itself.
    Unreachable,
    /// No username is published that could be changed.
    NoUsername,
    /// The account removed this device.
    DeviceRemoved,
    /// The store could not read or keep the username.
    Store,
    /// The account library was busy and did not take the change: nothing was
    /// changed. Only the answer of a change says it, never a read.
    Busy,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a name was not published, and which one the answer is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRefused<F> {
    /// Why.
    pub fault: F,
    /// The username of the step that the node refused, as the account library
    /// names it. It can be another one than the person typed: a step that was
    /// kept goes first. `None` where the library names none.
    pub name: Option<TypedName>,
}

impl<F> NameRefused<F> {
    /// The same refusal with the fault that `told` makes of this one.
    pub(crate) fn map<G>(self, told: impl FnOnce(F) -> G) -> NameRefused<G> {
        NameRefused {
            fault: told(self.fault),
            name: self.name,
        }
    }
}

impl<F> From<F> for NameRefused<F> {
    fn from(fault: F) -> Self {
        Self { fault, name: None }
    }
}

/// What the account library holds after a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldNow {
    /// It was read: the username, or none.
    Read(Option<OwnName>),
    /// It could not be read.
    NotRead,
}

/// What came of a change of the username. What is held is read after every
/// change, a refused one too: the node can refuse a part of a change after it
/// took another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// Whether the change finished, or why not.
    pub outcome: Result<(), NameRefused<UsernameFault>>,
    /// What is held now.
    pub held: HeldNow,
}

impl Written {
    /// The answer of a runtime that ended: nothing is known.
    pub const CLOSED: Self = Self {
        outcome: Err(NameRefused {
            fault: UsernameFault::Closed,
            name: None,
        }),
        held: HeldNow::NotRead,
    };
}
