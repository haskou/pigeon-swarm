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
//!   [`FirstRunBackend::confirm_group`], [`FirstRunBackend::discard_seed`])
//!   answer at once, on the thread that calls them, so the seed text never
//!   crosses a thread;
//! - every other call may read key files, derive a key for a second or talk to
//!   a node. It answers through a [`PortFuture`], and the backend does the work
//!   off the thread of the UI.
//!
//! Every outcome is a closed enum. A cause the account library cannot tell
//! from another is the one `Unclassified` state of its call, never a guess.

use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;

use super::account_at::AccountAt;
use super::chat::Findable;
use super::deletion::LeftBehind;
use super::deletion::RemainsFault;
use super::notices::{NotRead, NoticesBackend, OwnChange, Unread};
use super::password::PasswordRules;
use super::pasted_seed::PastedCopy;
use super::username::{NameRefused, OwnName, UsernameFault};
use crate::secret::SecretText;

pub mod node;
pub mod restore;
pub mod seed;

pub use node::{
    AccountNode, CONFIRM_ID_CHARACTERS, DifferentNode, IdOrigin, NoNodes, NodeAddress, NodeBackend,
    NodeEntry, NodeId, NodeRefusal, NotRemoved, ReachedNode, SavedNode,
};
pub use restore::{
    FindFault, GiveUp, GiveUpCause, GiveUpFault, GroupPlaces, Lookup, RemovedBecause, RestoreEnd,
    RestoreFailure, RestoreFault, RestoreLeft, RestoreNodeFault, SeedProblem,
};
pub use seed::{SeedGroup, SeedSheet, spell_seed_group};

/// The answer of a call that takes time. It is awaited on the thread of the
/// UI and is not `Send`.
pub type PortFuture<T> = Pin<Box<dyn Future<Output = T>>>;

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
        /// The protection its key file names, read before the password.
        /// `None` when it was not read: the unlock then claims no level, and
        /// its banner says that the protection is not known.
        tier: Option<Tier>,
    },
    /// The folder holds the key file of an account and no database: a deletion
    /// that stopped, or a database that was moved away. The two cannot be told
    /// apart.
    KeyFileAlone,
    /// The folder holds a database beside a key file that this version cannot
    /// use. Another version may open it.
    UnusableKeyFile,
    /// The folder holds a database and no key file. No password opens it, and no
    /// account can be made beside it.
    DatabaseAlone,
    /// This build makes no account on this operating system.
    TargetRefused,
    /// The folder is not there.
    FolderMissing,
    /// The folder cannot be read, or the worker of the backend ended.
    Unclassified,
}

/// The place of a character of a typed password or seed, counted from 1. Like
/// the library, the client keeps it out of every debug print: it is a fact
/// about the secret.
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
    /// The node answered that it takes no new accounts: its owner turned off
    /// new accounts, or the account has no admission it accepts. The node says
    /// one answer for both. Only the first publication at a node can tell.
    RegistrationClosed,
    /// The node answered that it takes no more accounts now: it holds as many
    /// as its owner allows. The answer comes to the first send, after the first
    /// records are signed for this node, so the account can go to no other one.
    NodeFull,
    /// The node did not serve the records back as they were published.
    NotServedBack,
    /// Anything else: an answer the client cannot read, a fault of this device
    /// after the records were signed, and a worker that ended.
    Unclassified,
}

/// An account in the folder that is not finished: its password opened it, and
/// no node confirmed it. It is not a fault, and it never opens as a normal
/// account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfinished {
    /// The first records are signed and kept on this device, and the node they
    /// are signed for did not confirm them. They can be sent to that node
    /// again ([`FirstRunBackend::send_again`]).
    NotConfirmed {
        /// The address of the node the records are signed for.
        node: NodeAddress,
    },
    /// As far as this device knows nothing was ever signed, and nothing can be
    /// any more. An older copy of the folder of a published account reads the
    /// same, so it does not say that no node has the account.
    NeverSigned,
}

/// What a publication that failed left on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterPublish {
    /// Nothing is signed: the identity can publish here again or at another
    /// node.
    CanPublish,
    /// The identity can sign no more. The account was opened again, and the
    /// disk says that it is not finished.
    Unfinished(Unfinished),
    /// The identity can sign no more. The account was opened again, and the
    /// disk says that the node confirmed it.
    Confirmed,
    /// The identity can sign no more, and the account could not be opened
    /// again to read what the disk says.
    NotRead(UnlockFault),
}

/// A publication that failed: the fault, and what it left on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishFailure {
    /// Why the node did not take the account.
    pub fault: PublishFault,
    /// What is left. A backend that cannot tell says
    /// [`AfterPublish::NotRead`], which offers no publish action.
    pub left: AfterPublish,
}

impl PublishFailure {
    /// A publication whose outcome is not known: the worker ended or holds no
    /// identity. The next unlock reads what the folder holds.
    pub const UNKNOWN: Self = Self {
        fault: PublishFault::Unclassified,
        left: AfterPublish::NotRead(UnlockFault::Unclassified),
    };
}

/// Why the kept first records can never be sent from this device again. A
/// second try cannot succeed, so none is offered. Nothing is removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// What this device keeps does not match the kept records any more. The
    /// node may have the account.
    RecordsDoNotMatch,
    /// This device was removed from the account.
    DeviceRemoved,
    /// A stored record cannot be read.
    Damaged,
}

/// Why the kept first records were not confirmed after they were sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAgainFault {
    /// The node did not confirm them, and they can be sent again.
    NotConfirmed(PublishFault),
    /// They can never be sent from this device again.
    Unsendable(Unsendable),
    /// This device holds no signed records, as [`Unfinished::NeverSigned`].
    NeverSigned,
    /// The backend no longer holds the account: the password opens it again.
    /// The kept records are as they were.
    Closed,
}

/// What the folder still holds after an account that was never signed was
/// asked to be removed. It is read from the folder after the call, never told
/// from the kind of an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leftover {
    /// The account, with its data and its key file. The backend no longer
    /// holds it: the password opens it again.
    Account,
    /// The key file of the account with no database. No password opens it, and
    /// no account can be made beside it.
    KeyFile,
    /// The account is gone, and this is left of it. A new account can be made in
    /// the folder, but not beside a [`LeftBehind::DamagedNote`]: one that uses
    /// the key store cannot be made there. A removal that did not end counts as a
    /// [`LeftBehind::KeyStoreEntry`].
    KeyStore(LeftBehind),
    /// The folder could not be read, or holds a key file this version cannot
    /// use.
    NotRead,
}

/// Why the account was not opened after it was published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFault {
    /// The key store of the system cannot answer now.
    KeyStoreTemporary,
    /// The backend holds no password any more: the same try cannot succeed, and
    /// only an unlock says what the account is.
    PasswordGone,
    /// Anything else, an account whose number cannot be read, and a worker
    /// that ended.
    Unclassified,
}

/// Why the display name or the username was not published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesFault {
    /// The account library refused the display name; it does not say why.
    DisplayNameRefused,
    /// The username was not published, for this cause.
    Username(UsernameFault),
    /// The node did not answer the call for the display name.
    Unreachable,
    /// The node answered the call for the display name and refused.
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
    /// The changes of the own devices that wait for an answer.
    pub changes: Vec<OwnChange>,
    /// Its node, read once from the opened account, after the changes.
    pub node: AccountNode,
}

/// The account in the folder, opened by its password on a device that is not
/// known to belong to it. It carries no node, so none can lead anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldAccount {
    /// Its account number, as the account library writes it.
    pub account_number: AccountNumber,
    /// The protection its key file has.
    pub tier: Tier,
}

/// What the right password found in the folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockAnswer {
    /// An account that its node confirmed, on a device that belongs to it: it
    /// is open.
    Opened(Unlocked),
    /// This device was removed from the account. The account is open on this
    /// device and nothing of it runs: it can only be read
    /// ([`FirstRunBackend::open_to_read`]).
    Removed {
        /// The account.
        account: HeldAccount,
        /// The changes that wait for an answer. A list that cannot be read
        /// does not keep the account closed: nothing of it runs.
        changes: Result<Vec<OwnChange>, NotRead>,
    },
    /// Whether this device belongs to the account cannot be read, or which
    /// changes wait cannot. The account is held and not opened
    /// ([`FirstRunBackend::read_state_again`]).
    NotRead(HeldAccount, Unread),
    /// An account that is not finished: nothing of it runs.
    Unfinished {
        /// What is not finished about it.
        found: Unfinished,
        /// The protection the opened account names.
        tier: Tier,
    },
    /// The restore of an account stopped half way in this folder. Nothing is
    /// held of it but the password, for [`FirstRunBackend::restore`].
    RestoreStopped {
        /// The first node of the settings file, as a start value of the field.
        listed: Option<SavedNode>,
    },
}

/// What stopped the open of the account in the folder, when it is none of the
/// causes that have a screen of their own ([`UnlockFault`]). No text of them
/// speaks of the typed password; three can come only after the right one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenStop {
    /// The key file or the database could not be used.
    Files,
    /// A record that every account holds is missing.
    RecordMissing,
    /// The self-test of the cryptography gave a wrong answer: no file was read.
    SelfTest,
    /// The account names a node address this client cannot show.
    NodeAddress,
    /// The session of the account did not start.
    Session,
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
    /// A key store answered, and it is not the one the account was set up with.
    /// The key may still be in the other one: this is never a lost key.
    AnotherKeyStore,
    /// The key store of the system answered with something unexpected.
    KeyStoreAdapterFault,
    /// The key store gives the key to the build that stored it, not to this
    /// one.
    KeyOfAnotherBuild,
    /// The key that protects the data is no longer on this computer.
    KeyLost,
    /// Another process has this profile open.
    OpenElsewhere,
    /// This build opens no account on this operating system.
    TargetRefused,
    /// An earlier creation in this folder stopped half way: the folder holds
    /// no account, and a new one can be made in it.
    IncompleteCreation,
    /// A record of the account is stored and cannot be read.
    Damaged,
    /// Something stopped the open.
    Stopped(OpenStop),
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
pub trait FirstRunBackend: NodeBackend + NoticesBackend + PasswordRules {
    /// What the profile folder holds. Every node check asked before it ends with
    /// [`NodeRefusal::Unreachable`]: the flow starts again.
    fn profile_start(&self) -> PortFuture<ProfileStart>;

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
    /// [`AfterPublish::CanPublish`] it can be called again, here or at another
    /// node; after any other no call can succeed.
    fn publish(&self, node: &NodeAddress) -> PortFuture<Result<(), PublishFailure>>;

    /// Sends the kept first records of an account that is
    /// [`Unfinished::NotConfirmed`] again, to the node they are signed for, at
    /// the address `node`. Nothing is signed. On `Ok` the node confirmed them,
    /// [`FirstRunBackend::open_session`] opens the account with no password,
    /// and the answer is the protection the account names.
    fn send_again(&self, node: &NodeAddress) -> PortFuture<Result<Tier, SendAgainFault>>;

    /// Removes the held account that is [`Unfinished::NeverSigned`] from the
    /// folder, all of it. The person was asked first: nothing can be undone.
    /// The account library reads again that the account was never signed and
    /// removes no other. Whatever the answer, the backend holds no unfinished
    /// account afterwards. On `Ok` nothing of it is left in the folder.
    ///
    /// # Errors
    /// [`Leftover`]: what the folder holds after the call.
    fn remove_unfinished(&self) -> PortFuture<Result<(), Leftover>>;

    /// Deletes the key file that is alone in the folder, and what belongs to it.
    /// The person was asked first: nothing can be undone, and no password is
    /// asked. A database is never deleted, also one that came back since the
    /// question: with one there nothing goes, or everything but the database.
    ///
    /// # Errors
    /// [`RemainsFault`]. None of its values says that nothing was deleted.
    fn delete_remains(&self) -> PortFuture<Result<(), RemainsFault>>;

    /// Opens the account that was published or restored, for the calls of the
    /// last step, and answers with its account number. The kept password is
    /// dropped when this succeeds.
    fn open_session(&self) -> PortFuture<Result<AccountNumber, SessionFault>>;

    /// Publishes the display name.
    fn publish_display_name(&self, name: &DisplayName) -> PortFuture<Result<(), NamesFault>>;

    /// Makes the public network hold the username in the chosen state, and
    /// answers with the username that is held after it: `None` where none is, or
    /// where it could not be read.
    fn publish_username(
        &self,
        name: &UsernameText,
        findable: Findable,
    ) -> PortFuture<Result<Option<OwnName>, NameRefused<NamesFault>>>;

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
    /// password is dropped when the attempt ends, whatever came of it but
    /// [`UnlockAnswer::RestoreStopped`]: finishing that restore needs it, so it
    /// is kept until the account is open, the next unlock or
    /// [`FirstRunBackend::cancel`]. A failed attempt changes no file. An
    /// account that is not finished is held and not opened: a second unlock is
    /// [`UnlockFault::Busy`] until [`FirstRunBackend::cancel`].
    fn unlock(
        &self,
        password: SecretText,
        policy: UnlockPolicy,
    ) -> PortFuture<Result<UnlockAnswer, UnlockFault>>;

    /// Resolves when the unlock started last begins to improve the protection
    /// of the key (the raise of its parameters, which makes the rest of that
    /// unlock take a few seconds longer). Call it right after
    /// [`FirstRunBackend::unlock`], and drop it when that answers: an unlock
    /// that raises nothing never resolves it. It carries no value, so it can
    /// show nothing of the password or the key.
    fn raise_started(&self) -> PortFuture<()>;

    /// Hands the account that [`FirstRunBackend::unlock`] opened to the app, on
    /// `node`: the one it keeps, or the one the person saved after the unlock.
    /// Only an account that is [`UnlockAnswer::Opened`] goes; any other is
    /// [`OpenAppFault::NotOpen`]. On `Err` the backend still holds the account,
    /// until it ends or [`FirstRunBackend::close_unlocked`] closes it.
    fn open_unlocked(&self, node: &NodeAddress) -> PortFuture<Result<(), OpenAppFault>>;

    /// Whether `node`, which a handshake proved, has the account that
    /// [`FirstRunBackend::unlock`] opened: asked in the node step after an
    /// unlock, before anything is written. No other node of the account is known
    /// there. A later [`FirstRunBackend::profile_start`] or
    /// [`FirstRunBackend::close_unlocked`] ends the question.
    fn account_at(&self, node: &ReachedNode) -> PortFuture<AccountAt>;

    /// Reads again what an unlock left as [`UnlockAnswer::NotRead`]: whether
    /// this device belongs to the account, and the changes that wait. It reads
    /// the profile and asks no node.
    fn read_state_again(&self) -> PortFuture<Result<UnlockAnswer, UnlockFault>>;

    /// Hands the account of a device that is [`UnlockAnswer::Removed`] to the
    /// app, for reading only: it goes over with no node, so nothing of the app
    /// can reach one with it. Any other account is [`OpenAppFault::NotOpen`].
    fn open_to_read(&self) -> PortFuture<Result<(), OpenAppFault>>;

    /// Closes the account that [`FirstRunBackend::unlock`] opened, and frees
    /// the lock of the profile. A backend that holds none does nothing. Every
    /// node check asked before it ends with [`NodeRefusal::Unreachable`].
    fn close_unlocked(&self) -> PortFuture<()>;

    /// Whether [`FirstRunBackend::read_seed`] tries to clear a pasted copy of
    /// an accepted seed from the pasteboard. The screen says what this says:
    /// the call and the words come from the one value.
    fn pasted_copy(&self) -> PastedCopy;

    /// Reads a typed recovery seed and keeps it, parsed, for
    /// [`FirstRunBackend::find_account`]. It asks no node and writes no file.
    /// The answer is the account number of the seed. An earlier seed is
    /// dropped first; a refused one is dropped at once and nothing is held.
    ///
    /// The text of an accepted seed is handed over once to be cleared from the
    /// pasteboard where [`FirstRunBackend::pasted_copy`] says so; a refused
    /// text never is.
    fn read_seed(&self, typed: SecretText) -> PortFuture<Result<AccountNumber, SeedProblem>>;

    /// Asks `node`, and no other node, for the account of the seed that is
    /// held. It writes no file. The seed stays held after an answer that is
    /// not [`Lookup::Found`]; a found account takes its place, for
    /// [`FirstRunBackend::restore`]. `choice` is what that restore makes the
    /// profile with.
    fn find_account(
        &self,
        node: &NodeAddress,
        choice: LowerTierChoice,
    ) -> PortFuture<Result<Lookup, FindFault>>;

    /// Saves the node of a restore, as [`NodeBackend::save_node`] does, after one
    /// more look at the profile folder. The two are one call, and the look is the
    /// last thing before the write: with an account in the folder nothing is
    /// written.
    ///
    /// # Errors
    /// [`RestoreNodeFault`].
    fn save_node_of_a_restore(
        &self,
        node: &ReachedNode,
    ) -> PortFuture<Result<(), RestoreNodeFault>>;

    /// Makes the profile of the account that was found, adds this device to the
    /// account on the node it was found on, and publishes its keys. After
    /// [`UnlockAnswer::RestoreStopped`], or a failure that left
    /// [`RestoreLeft::Kept`], it goes on with the restore in the folder instead.
    /// On [`RestoreEnd::Restored`], and on nothing else, the account is on this
    /// device and [`FirstRunBackend::open_session`] opens it.
    ///
    /// Before it goes on it asks whether the list of the node proves that this
    /// device was removed. Then it sends nothing and answers
    /// [`RestoreEnd::CanGiveUp`]. The seed is used up by every other answer. The
    /// kept password stays.
    ///
    /// # Errors
    /// [`RestoreFailure`]: why, and what the folder holds after the call.
    fn restore(&self) -> PortFuture<Result<RestoreEnd, RestoreFailure>>;

    /// Asks whether the restore in the folder can be given up for `cause`, for the
    /// account that was found. A stuck restore is asked for a proof of the removal
    /// first, which needs no exit that signs. Nothing is sent and nothing is deleted. The seed is used up
    /// by every answer but [`RestoreEnd::CanGiveUp`].
    ///
    /// # Errors
    /// [`RestoreFailure`]: why not, and what the folder holds.
    fn ask_to_give_up(&self, cause: GiveUpCause) -> PortFuture<Result<RestoreEnd, RestoreFailure>>;

    /// Gives up the restore of the last [`RestoreEnd::CanGiveUp`], once
    /// `password` opens it. The person read the question first: nothing can be
    /// undone.
    ///
    /// [`RestoreEnd::Removed`] says that the folder was read and holds nothing of
    /// it. [`RestoreEnd::Restored`] says that the node took the last step after
    /// all: nothing was deleted, and the account opens as after a restore.
    ///
    /// # Errors
    /// [`GiveUpFault`]. Only [`GiveUpFault::Refused`] keeps the account that was
    /// found.
    fn give_up(&self, password: SecretText) -> PortFuture<Result<RestoreEnd, GiveUpFault>>;

    /// Drops the seed that [`FirstRunBackend::read_seed`] keeps, and the
    /// account that was found with it, also while the question about a restore
    /// that can be given up is open.
    fn discard_restore_seed(&self) -> PortFuture<()>;
}

#[cfg(test)]
mod tests;
