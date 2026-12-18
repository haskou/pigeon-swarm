// SPDX-License-Identifier: AGPL-3.0-only
//! What the first-run screens need from the account backend.
//!
//! [`FirstRunBackend`] is the port. Its value types and its typed outcomes are
//! plain Rust of the client: no type of the account library, of the transport
//! or of the UI runtime is named here.
//!
//! Two kinds of call:
//!
//! - the seed calls ([`FirstRunBackend::reveal_seed`],
//!   [`FirstRunBackend::confirm_group`], [`FirstRunBackend::discard_seed`]) and
//!   the address check answer at once, on the thread that calls them, so the
//!   seed text never crosses a thread;
//! - every other call may read key files, derive a key for a second or talk to
//!   a node. It answers through a [`PortFuture`], and the backend does the work
//!   off the thread of the UI.
//!
//! Every outcome is a closed enum. A cause the account library cannot tell
//! from another is the one `Unclassified` state of its call, never a guess.

use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;

use crate::secret::SecretText;

pub mod seed;

pub use seed::{SeedGroup, SeedSheet, spell_group};

/// The answer of a call that takes time. It is awaited on the thread of the
/// UI and is not `Send`.
pub type PortFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// A node address the account library accepted. Public data.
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

/// A node address as the person typed it, not checked. A screen shows it back
/// as a text node only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEntry(String);

impl NodeEntry {
    /// What the person typed in the address field.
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

/// The group of the seed the person must type back: its place, from 1 to 16.
/// It says where to look, not what is there. Only a backend makes one, from
/// the index the account library drew; no screen and no model computes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupAsked(u8);

impl GroupAsked {
    /// The group at `index`, counted from 0 as the account library counts, or
    /// `None` for an index that is not one of the 16 groups.
    #[must_use]
    pub(crate) fn new(index: usize) -> Option<Self> {
        let number = u8::try_from(index.checked_add(1)?).ok()?;
        (usize::from(number) <= seed::SEED_GROUPS).then_some(Self(number))
    }

    /// The place of the group, from 1 to 16, as the screen names it.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0
    }
}

/// The account number as the account library writes it: four groups of four
/// symbols. Public data. Only a backend makes one; the client never formats an
/// account number itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountNumber(String);

impl AccountNumber {
    /// The number `text`, as the account library gave it.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The number as text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// A display name as the person typed it. Untrusted when shown: a text node
/// only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayName(String);

impl DisplayName {
    /// What the person typed in the display name field.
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

/// A username as the person typed it. The account library checks its form and
/// makes it canonical. Untrusted when shown: a text node only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameText(String);

impl UsernameText {
    /// What the person typed in the username field.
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

/// What happens when the key store of the system cannot answer while the
/// profile is made. The protection never goes down on its own: the second
/// value is set only by an explicit choice of the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LowerTierChoice {
    /// A key store that cannot answer now is an error the person retries.
    FollowSelection,
    /// The person chose password-only protection for the case that the key
    /// store cannot answer now.
    PasswordOnlyIfStoreCannotAnswer,
}

/// How the key of this device is protected, as the profile says after it was
/// made, or as the device offers it before (the offer of
/// [`FirstRunBackend::protection_offer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// A key in the hardware of the device, with the password.
    Hardware,
    /// The password and a value in the key store of the system login.
    SystemLogin,
    /// The password alone.
    PasswordOnly,
    /// A level this build of the client has no name for.
    Unrecognised,
}

/// Who can find the person by username in the public network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Findability {
    /// No username is published.
    NotPublished,
    /// Only somebody who has the full username.
    FullUsernameOnly,
    /// Anybody who searches for the name.
    ByName,
}

/// What the check of the typed group said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupCheck {
    /// The group is the one that was asked: the seed is confirmed.
    Matched,
    /// The group is another one. That seed is gone.
    Mismatch,
}

/// What the profile folder holds when the flow starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileStart {
    /// The folder is there and holds no account.
    Fresh,
    /// The folder holds an account already: its password is asked.
    ProfileExists {
        /// The protection its key file names, when the account library can
        /// read it before the password. `None` until it can: the unlock then
        /// warns as for a key protected by the password alone, never less.
        // Not built yet: the protection read from the key file before the
        // password.
        tier: Option<Tier>,
    },
    /// This build makes no account on this operating system.
    TargetRefused,
    /// The folder is not there.
    FolderMissing,
    /// The folder cannot be read, or the worker of the backend ended.
    Unclassified,
}

/// Why a typed node address was refused. The account library gives one refusal
/// and does not say which rule failed; the backend tells the missing node id
/// from the rest by the text, only to choose the words of the help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRefusal {
    /// The text is not a node address.
    Malformed,
    /// The text is an address path that has no `/p2p/<peer id>` part.
    NoPeerId,
}

/// The place of a character of a typed password, counted from 1. Like the
/// library, the client keeps it out of every debug print: it is a fact about
/// the password.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CharacterPlace(NonZeroUsize);

impl CharacterPlace {
    /// The place `place`.
    #[must_use]
    pub const fn new(place: NonZeroUsize) -> Self {
        Self(place)
    }

    /// The place, counted from 1.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0.get()
    }
}

impl std::fmt::Debug for CharacterPlace {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CharacterPlace(..)")
    }
}

/// Why a password was not taken for a new profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectRefusal {
    /// The folder holds an account already.
    ProfileExists,
    /// Another process has this profile open.
    ProfileOpenElsewhere,
    /// This build makes no account on this operating system.
    TargetRefused,
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// The key store of the system lost what it held.
    KeyStoreLost,
    /// The computer has less free memory than the key derivation needs. Nothing
    /// was written.
    MemoryShort {
        /// What the derivation needs.
        needed: MemorySize,
        /// What is free now.
        available: MemorySize,
    },
    /// The computer did not give the memory the derivation asked for. Nothing
    /// was written.
    AllocFailed,
    /// The password has fewer characters than a new password needs.
    PasswordTooShort,
    /// The password has a character a new password cannot hold, and this is
    /// its place among the characters as typed. It tells the person where to
    /// look, and it is kept out of every debug print.
    PasswordCharacter(CharacterPlace),
    /// The password breaks another rule of the account library (it is too
    /// long, or the library does not say which).
    PasswordRefused,
    /// Anything else, and a worker that ended.
    Unclassified,
}

/// Why no seed can be shown or checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedFault {
    /// The account library could not make a seed, or made one this client
    /// cannot lay out.
    CouldNotMake,
    /// The seed was shown before. A seed is shown once.
    AlreadyShown,
    /// The check came before the seed was shown.
    NotShown,
    /// No seed waits for a check.
    NoSeed,
}

/// Why the profile was not made. The confirmed seed is used up by the attempt,
/// whatever the outcome: a new attempt needs a new seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateFault {
    /// No confirmed seed was handed over: the seed step was not passed.
    NotConfirmed,
    /// The folder holds an account already.
    ProfileExists,
    /// Another process has this profile open.
    ProfileOpenElsewhere,
    /// This build makes no account on this operating system.
    TargetRefused,
    /// An earlier creation in this folder stopped half way.
    IncompleteCreation,
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// The key store of the system lost what it held.
    KeyStoreLost,
    /// The computer has less free memory than the key derivation needs. Nothing
    /// was written, and the seed of the attempt is used up.
    MemoryShort {
        /// What the derivation needs.
        needed: MemorySize,
        /// What is free now.
        available: MemorySize,
    },
    /// The computer did not give the memory the derivation asked for. Nothing
    /// was written, and the seed of the attempt is used up.
    AllocFailed,
    /// Anything else, and a worker that ended.
    Unclassified,
}

/// Why the account was not published on the node. The profile exists on this
/// device by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishFault {
    /// The transport refused the address before it dialled.
    AddressRefused,
    /// The node did not answer: no connection, a failed request, a timeout, or
    /// a node that proved another peer id than its address.
    Unreachable,
    /// The node answered and refused: it rejected a record, the directory
    /// refused it, or the clock of the node disagreed. It gives no reason.
    Refused,
    /// The node did not serve the records back as they were published.
    NotServedBack,
    /// Anything else: an answer the client cannot read, a fault of this device
    /// after the records were signed, and a worker that ended.
    Unclassified,
}

/// Whether the first records of the account are signed when a publication
/// ends in a fault. The creation witness signs them once; after that no
/// publication of this identity can succeed, at any node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstRecords {
    /// Nothing was signed: the identity can publish here again or at another
    /// node.
    NotSigned,
    /// The first records are signed and kept on this device. This identity
    /// cannot publish again, also when the node did not take them.
    Signed,
}

/// A publication that failed: the fault, and what it left on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishFailure {
    /// Why the node did not take the account.
    pub fault: PublishFault,
    /// Whether the first records are signed. A backend that cannot tell says
    /// [`FirstRecords::Signed`], the state that offers no publish action.
    pub records: FirstRecords,
}

impl PublishFailure {
    /// A publication whose outcome is not known: the worker ended or holds no
    /// identity. It is taken as signed, because that state offers no publish
    /// action that could fail the same way again.
    pub const UNKNOWN: Self = Self {
        fault: PublishFault::Unclassified,
        records: FirstRecords::Signed,
    };
}

/// Why the account was not opened after it was published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFault {
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// Anything else, an account whose number cannot be read, and a worker
    /// that ended.
    Unclassified,
}

/// Why the display name or the username was not published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesFault {
    /// The account library refused the display name; it does not say why.
    DisplayNameRefused,
    /// The username breaks a rule of its form; the client cannot name which.
    UsernameFormat,
    /// The username was not published: the name is reserved, a rename came too
    /// soon, the node did not take it, or the request did not complete.
    UsernameNotPublished,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// Anything else, and a worker that ended.
    Unclassified,
}

/// Why the open account could not be handed to the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAppFault {
    /// No account is open: the names step did not leave one.
    NotOpen,
    /// Anything else, and a worker or a chat runtime that ended.
    Unclassified,
}

/// How an unlock treats a short memory. Set by the person for one attempt,
/// never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockPolicy {
    /// The account library checks the free memory before it derives the key.
    Checked,
    /// The person chose "Try anyway" for this one attempt.
    TryAnyway,
}

/// An amount of memory in bytes, as the account library counts it. Public
/// data: a screen shows it rounded, with the word "about".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySize(u64);

impl MemorySize {
    /// `bytes` bytes.
    #[must_use]
    pub const fn bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The amount in bytes.
    #[must_use]
    pub const fn in_bytes(self) -> u64 {
        self.0
    }
}

/// The account in the folder, opened by its password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlocked {
    /// Its account number, as the account library writes it.
    pub account_number: AccountNumber,
    /// The protection its key file has.
    pub tier: Tier,
}

/// Why the account in the folder was not opened. A cause the account library
/// does not tell apart from another is [`UnlockFault::Unclassified`], never a
/// guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockFault {
    /// The password, or the factor of the device, is not the right one.
    WrongPasswordOrFactor,
    /// The computer has less free memory than the key derivation needs.
    MemoryShort {
        /// What the derivation needs.
        needed: MemorySize,
        /// What is free now.
        available: MemorySize,
    },
    /// The computer did not give the memory the derivation asked for.
    AllocFailed,
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// The key store of the system answered with something unexpected.
    KeyStoreAdapterFault,
    /// The key that protects the data is no longer on this computer.
    KeyLost,
    /// Another process has this profile open.
    OpenElsewhere,
    /// This build opens no account on this operating system.
    TargetRefused,
    /// An earlier creation in this folder stopped half way: the folder holds
    /// no account, and a new one can be made in it.
    IncompleteCreation,
    /// An unlock came while an account is already held.
    Busy,
    /// Anything else, and a worker that ended.
    Unclassified,
}

/// What the first-run flow asks of the account backend.
///
/// One backend serves one flow, on the thread of the UI. A call that returns a
/// [`PortFuture`] has started its work when it returns: the order of the calls
/// is the order of the work.
pub trait FirstRunBackend {
    /// What the profile folder holds.
    fn profile_start(&self) -> PortFuture<ProfileStart>;

    /// Checks a typed node address. A parse: no node is contacted.
    ///
    /// # Errors
    /// [`NodeRefusal`] for a text that is not a node address.
    fn check_node_address(&self, typed: &str) -> Result<NodeAddress, NodeRefusal>;

    /// Checks that a profile can be made under `password`, before any seed is
    /// shown. On `Ok` the backend keeps the password, in a type that wipes it,
    /// until the account is open or the setup is cancelled. On `Err` the
    /// password is dropped.
    fn set_password(
        &self,
        password: SecretText,
        choice: LowerTierChoice,
    ) -> PortFuture<Result<(), ProtectRefusal>>;

    /// The protection a new profile gets on this device, before the password
    /// is typed. Advisory: the creation runs the selection again, so a stale
    /// answer never makes a profile weaker than the selection of its moment.
    /// A key store that may be there and cannot answer now is the refusal
    /// [`ProtectRefusal::KeyStoreTemporary`]: no level is guessed.
    fn protection_offer(&self) -> PortFuture<Result<Tier, ProtectRefusal>>;

    /// Makes a new seed and shows it once: `show` is called one time with the
    /// sheet, before this returns. Any earlier seed of this backend is dropped
    /// first, also a confirmed one. The answer is the group to ask back.
    ///
    /// # Errors
    /// [`SeedFault`]; `show` was not called.
    fn reveal_seed(&self, show: &mut dyn FnMut(SeedSheet<'_>)) -> Result<GroupAsked, SeedFault>;

    /// Checks the typed group against the seed that was shown. A match hands
    /// the confirmed seed to the creation; a mismatch drops the seed. Either
    /// way no seed waits afterwards.
    ///
    /// # Errors
    /// [`SeedFault`] when no shown seed waits for the check.
    fn confirm_group(&self, answer: SecretText) -> Result<GroupCheck, SeedFault>;

    /// Drops the seed, shown or confirmed.
    fn discard_seed(&self);

    /// Makes the profile from the confirmed seed and the kept password. The
    /// confirmed seed is used up, also when this fails. Answers with the
    /// protection the new profile has.
    fn create_profile(&self, choice: LowerTierChoice) -> PortFuture<Result<Tier, CreateFault>>;

    /// Publishes the account on `node`. After a fault that left
    /// [`FirstRecords::NotSigned`] it can be called again, here or at another
    /// node; after [`FirstRecords::Signed`] no call can succeed.
    fn publish(&self, node: &NodeAddress) -> PortFuture<Result<(), PublishFailure>>;

    /// Opens the account for the calls of the last step and answers with its
    /// account number. The kept password is dropped when this succeeds.
    fn open_session(&self) -> PortFuture<Result<AccountNumber, SessionFault>>;

    /// Publishes the display name.
    fn publish_display_name(&self, name: &DisplayName) -> PortFuture<Result<(), NamesFault>>;

    /// Makes the public network hold the username in the chosen state.
    fn publish_username(
        &self,
        name: &UsernameText,
        findable: Findability,
    ) -> PortFuture<Result<(), NamesFault>>;

    /// Closes the account that [`FirstRunBackend::open_session`] opened.
    fn close_session(&self) -> PortFuture<()>;

    /// Hands the account that [`FirstRunBackend::open_session`] opened to the
    /// app, with the node it was published on. Afterwards the backend of the
    /// first run holds no account.
    fn open_app(&self) -> PortFuture<Result<(), OpenAppFault>>;

    /// Cancel setup: drops the seed, the password and an open account. It
    /// deletes no file.
    fn cancel(&self) -> PortFuture<()>;

    /// Opens the account that is already in the folder under `password`. The
    /// password is dropped when the attempt ends, whatever came of it; it is
    /// never kept for a later step. A failed attempt changes no file.
    fn unlock(
        &self,
        password: SecretText,
        policy: UnlockPolicy,
    ) -> PortFuture<Result<Unlocked, UnlockFault>>;

    /// Resolves when the unlock started last begins to improve the protection
    /// of the key (the raise of its parameters, which makes the rest of that
    /// unlock take a few seconds longer). Call it right after
    /// [`FirstRunBackend::unlock`], and drop it when that answers: an unlock
    /// that raises nothing never resolves it. It carries no value, so it can
    /// show nothing of the password or the key.
    fn raise_started(&self) -> PortFuture<()>;

    /// Hands the account that [`FirstRunBackend::unlock`] opened to the app,
    /// with the node `node` the person named after the unlock. The library
    /// keeps no node. On `Err` the backend still holds the account, and the
    /// end of the backend or [`FirstRunBackend::close_unlocked`] closes it.
    fn open_unlocked(&self, node: &NodeAddress) -> PortFuture<Result<(), OpenAppFault>>;

    /// Closes the account that [`FirstRunBackend::unlock`] opened, and frees
    /// the lock of the profile. A backend that holds none does nothing.
    fn close_unlocked(&self) -> PortFuture<()>;
}

#[cfg(test)]
mod tests;
