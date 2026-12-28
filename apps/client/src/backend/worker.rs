// SPDX-License-Identifier: AGPL-3.0-only
//! The account worker: one thread that does every call of the backend that
//! takes time, and holds what must outlive a call.
//!
//! The worker takes one [`Command`] at a time and answers it before the next one.
//! So the calls of one flow never overlap, and the order in which the UI sent
//! them is the order in which they happen.
//!
//! It does not wait for a node that nobody waits for any more ([`super::node_calls`]).
//! A call that is cut there gives no answer, and the UI half then has the one of
//! a worker that is gone. When the backend is gone, no command that still
//! stands in the queue runs.
//!
//! [`Custody`] is the one place that holds the password, the confirmed seed,
//! the seed of a restore, the identity of the new device and the open account.
//! Each is dropped as soon as the flow no longer needs it, on a cancel, and when
//! the worker ends.
//!
//! An unlock has a path of its own: its password is gone when the open ends,
//! and the account it opened waits in [`Unlocked`] until the app takes it, or
//! until the person goes back and it is closed. The unlock first reads whether
//! this device belongs to the account, and the changes of its devices that wait
//! for an answer ([`super::notices`]). Only then it reads the node
//! of the account, from its record in the encrypted profile, and the answer
//! carries it. The settings file gives a start value for the node step only when
//! there is no record. A device that was removed goes to the app with no node, for
//! reading only. One whose state cannot be read goes nowhere, and neither does a
//! device of the account whose changes cannot be read.
//!
//! An account that no node confirmed starts no session ([`opening`]). It waits
//! in [`Custody`], open and with the lock of its folder, while its screen
//! stands; no password is kept for it. The one-use
//! choice of "Try anyway" that a refusal for memory gives waits in
//! [`Custody`] until the next unlock takes it: that unlock spends it if the
//! person asked for "Try anyway", and drops it otherwise.
//!
//! A typed recovery seed is read here and nowhere else. Its text is lent to the
//! parser of the library. A refused text is wiped at once. The text of an
//! accepted seed is moved once to the pasteboard port, where there is one, and
//! wiped there; the parsed seed waits in [`Custody`]. The lookup at the node is
//! a later command, so it never starts before that hand-over. The account that
//! was found takes the place of the seed, and the restore uses it up
//! ([`restore`]).
//!
//! A restore that stopped half way opens as no account. The unlock keeps its
//! password for that one answer, because finishing the restore needs it, with
//! the call of the library that goes on. Both go with the next unlock, the next
//! start of the flow and a cancel.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use pigeon_platform::clock::Clock;
use pigeon_sdk::{
    ConfirmedIdentity, ConfirmedProfile, DeviceIdentity, Handle, NetworkId, NodeRoles, Profile,
    ProfileEdit, RecoveryCandidate, RecoverySeed, UnfinishedProfile, UnlockBudget,
    linking_code::CheckCode,
    new_device_draft::ProfileEnvironment,
    port::DirectoryConnector,
    profile::{StoredProfile, TryAnyway},
};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot::Sender;

use super::account_at::{self, NodeSays};
use super::chat::reserved::Own;
use super::chat::username::{change_refused, held_after_the_first, now_s};
use super::chat::{ChatInbox, key_of};
use super::connector::Connector;
use super::node_calls::End;
use super::notices::OwnNotices;
use super::opening::{self, Found, NextCall, NotOpened, NotStarted, Sent, Started};
use super::sdk_first_run::{PROFILE_DATABASE_FILE, node};
use super::standing::{self, Standing};
use super::{connector, mapping};
use crate::port::account_at::{AccountAt, Elsewhere};
use crate::port::chat::Findable;
use crate::port::deletion::RemainsFault;
use crate::port::first_run;
use crate::port::first_run::{
    AccountNumber, AfterPublish, CreateFault, FindFault, GiveUpCause, GiveUpFault, HeldAccount,
    Leftover, Lookup, LowerTierChoice, NamesFault, NodeEntry, NodeRefusal, OpenAppFault, OpenStop,
    ProfileStart, ProtectRefusal, PublishFailure, ReachedNode, RestoreEnd, RestoreFailure,
    RestoreNodeFault, SavedNode, SeedProblem, SendAgainFault, SessionFault, Tier, UnlockAnswer,
    UnlockFault, UnlockPolicy,
};
use crate::port::notices::{NotRead, OwnChange, OwnChanges, ThisDevice, Unread};
use crate::port::pasted_seed::PastedSeed;
use crate::port::username::{NameRefused, OwnName};
use crate::secret::SecretText;

mod restore;

use restore::give_up::Asked;

/// One request of the UI half of the backend.
pub(super) enum Command {
    /// What does the profile folder hold?
    ProfileStart(Sender<ProfileStart>),
    /// The protection a new profile gets on this device.
    ProtectionOffer(Sender<Result<Tier, ProtectRefusal>>),
    /// Check that a profile can be made under this password, and keep it.
    SetPassword {
        /// The typed password.
        password: SecretText,
        /// The choice for a key store that cannot answer.
        choice: LowerTierChoice,
        /// Where the answer goes.
        reply: Sender<Result<(), ProtectRefusal>>,
    },
    /// The person typed the asked group: keep the confirmed seed.
    Confirmed(Box<ConfirmedIdentity>),
    /// Drop a confirmed seed.
    DiscardConfirmed,
    /// Make the profile.
    CreateProfile {
        /// The choice for a key store that cannot answer.
        choice: LowerTierChoice,
        /// Where the answer goes.
        reply: Sender<Result<Tier, CreateFault>>,
    },
    /// Reach the node the person typed and learn its id.
    ReachNode {
        /// What the person typed.
        entry: NodeEntry,
        /// The node of the account, when it has one.
        kept: Option<SavedNode>,
        /// What ends the check before the node answers.
        end: End,
        /// Where the answer goes.
        reply: Sender<Result<ReachedNode, NodeRefusal>>,
    },
    /// Ask a node whether it has the account the unlock opened.
    AccountAt {
        /// The node that was reached.
        node: ReachedNode,
        /// What ends the question before the node answers.
        end: End,
        /// Where the answer goes.
        reply: Sender<AccountAt>,
    },
    /// Save a node a handshake proved in the settings file, and in the account
    /// the unlock opened.
    SaveNode {
        /// The node that was reached.
        node: ReachedNode,
        /// Where the answer goes.
        reply: Sender<Result<(), NodeRefusal>>,
    },
    /// Look at the folder again and, when it takes a restore, save this node.
    SaveNodeOfARestore {
        /// The node that was reached.
        node: ReachedNode,
        /// Where the answer goes.
        reply: Sender<Result<(), RestoreNodeFault>>,
    },
    /// Publish the account on this node.
    Publish {
        /// The address, checked.
        node: String,
        /// Where the answer goes.
        reply: Sender<Result<(), PublishFailure>>,
    },
    /// Send the kept first records of the held account again.
    SendAgain {
        /// The address, checked.
        node: String,
        /// Where the answer goes.
        reply: Sender<Result<Tier, SendAgainFault>>,
    },
    /// Remove the held account that was never signed.
    RemoveUnfinished(Sender<Result<(), Leftover>>),
    /// Delete the key file that is alone in the folder.
    DeleteRemains(Sender<Result<(), RemainsFault>>),
    /// Open the account. The answer is its account number.
    OpenSession(Sender<Result<AccountNumber, SessionFault>>),
    /// Publish the display name.
    PublishDisplayName {
        /// The name as typed.
        name: String,
        /// Where the answer goes.
        reply: Sender<Result<(), NamesFault>>,
    },
    /// Make the public network hold the username.
    PublishUsername {
        /// The name as typed.
        name: String,
        /// The state to publish it in.
        findable: Findable,
        /// Where the answer goes.
        reply: Sender<Result<Option<OwnName>, NameRefused<NamesFault>>>,
    },
    /// Close the open account.
    CloseSession(Sender<()>),
    /// Hand the open account and its node to the chat runtime.
    HandOver(Sender<Result<(), OpenAppFault>>),
    /// Cancel setup: drop everything that is held.
    Cancel(Sender<()>),
    /// Open the account that is already in the folder, under this password.
    /// The answer is its number, its protection and its node, with the changes
    /// of its devices that wait for an answer; or that this device was removed
    /// from it; or why it was not opened, a standing of this device that could
    /// not be read among the reasons.
    Unlock {
        /// The typed password.
        password: SecretText,
        /// Whether the memory check of the derivation holds.
        policy: UnlockPolicy,
        /// Where the notice goes when the unlock begins to improve the
        /// protection of the key.
        raise: UnboundedSender<()>,
        /// Where the answer goes.
        reply: Sender<Result<UnlockAnswer, UnlockFault>>,
    },
    /// Hand the unlocked account and this node to the chat runtime.
    OpenUnlocked {
        /// The address of the node of the account, checked.
        node: String,
        /// Where the answer goes.
        reply: Sender<Result<(), OpenAppFault>>,
    },
    /// Read again whether this device belongs to the unlocked account.
    ReadStateAgain(Sender<Result<UnlockAnswer, UnlockFault>>),
    /// Hand the unlocked account of a removed device to the chat runtime, for
    /// reading only.
    OpenToRead(Sender<Result<(), OpenAppFault>>),
    /// Close the unlocked account.
    CloseUnlocked(Sender<()>),
    /// Read a typed recovery seed and hold it. The answer is its account
    /// number.
    ReadSeed {
        /// The typed seed.
        typed: SecretText,
        /// Where the answer goes.
        reply: Sender<Result<AccountNumber, SeedProblem>>,
    },
    /// Ask this node for the account of the held seed.
    FindAccount {
        /// The address, checked.
        node: String,
        /// The choice for a key store that cannot answer.
        choice: LowerTierChoice,
        /// Where the answer goes.
        reply: Sender<Result<Lookup, FindFault>>,
    },
    /// Restore the account that was found, or go on with the restore in the
    /// folder.
    Restore(Sender<Result<RestoreEnd, RestoreFailure>>),
    /// Ask whether the restore in the folder can be given up.
    AskToGiveUp {
        /// Why the person wants to give it up.
        cause: GiveUpCause,
        /// Where the answer goes.
        reply: Sender<Result<RestoreEnd, RestoreFailure>>,
    },
    /// Give up the restore the person was asked about.
    GiveUp {
        /// The typed password.
        password: SecretText,
        /// Where the answer goes.
        reply: Sender<Result<RestoreEnd, GiveUpFault>>,
    },
    /// Drop the held seed, and the account that was found with it.
    DiscardRestoreSeed(Sender<()>),
}

/// The recovery seed the person typed, or the account it found. One of them is
/// held and never two, because the account holds the seed.
#[derive(Default)]
enum RestoreHeld {
    /// None.
    #[default]
    Nothing,
    /// The seed, parsed, until its account is found or the person goes back.
    Seed(Box<RecoverySeed>),
    /// The account a node has for the seed, until the restore uses it up or the
    /// person goes back.
    Found(Box<RecoveryCandidate>),
    /// The same account, while the person is asked whether the restore in the
    /// folder is given up. The answer that deletes uses it up.
    Asked(Box<Asked>),
}

/// What the worker holds between two calls.
#[derive(Default)]
struct Custody {
    /// The password, from the protect step until the account is open, or until
    /// the disk says that it is not finished. An unlock leaves it here only
    /// beside `stopped`.
    password: Option<SecretText>,
    /// The seed the person confirmed, until the creation takes it.
    confirmed: Option<Box<ConfirmedIdentity>>,
    /// The identity of the new device, from the creation until the account is
    /// opened. It holds the lock of the profile.
    identity: Option<DeviceIdentity>,
    /// An account that no node confirmed, while its screen stands. It holds
    /// the lock of the profile.
    unfinished: Option<UnfinishedProfile>,
    /// An account the node confirmed after its records were signed in an
    /// earlier try, until its session starts. It holds the lock of the profile.
    confirmed_late: Option<ConfirmedProfile>,
    /// The node the account was published on.
    node: Option<String>,
    /// The open account, for the last step.
    session: Option<Handle>,
    /// The open account, which goes over with its handle.
    own: Option<Own>,
    /// The choice of "Try anyway" that the last refusal for memory gave, until
    /// the next attempt takes it or drops it. It opens once and is kept
    /// nowhere else.
    try_anyway: Option<TryAnyway>,
    /// The typed recovery seed, or the account it found.
    restore: RestoreHeld,
    /// The folder holds a restore that stopped half way, and this call goes on
    /// with it; `None` for a folder a restore starts in.
    stopped: Option<NextCall>,
}

/// An account the unlock opened, until the app takes it.
struct Unlocked {
    /// The open account. It holds the lock of the profile.
    handle: Handle,
    /// The open account, which goes over with its handle.
    own: Own,
    /// What the screens show of it.
    shown: HeldAccount,
    /// What the profile says about the own devices. Only a device of the
    /// account whose changes were read goes over with a node.
    read: OwnChanges,
}

/// Where an unlocked account may go.
#[derive(Debug, PartialEq, Eq)]
enum Way {
    /// To the app, with a node. These are the changes that were read.
    WithNode(Vec<OwnChange>),
    /// To the app, for reading only.
    ToRead,
    /// Nowhere, until this is read.
    Nowhere(Unread),
}

/// The way the read `read` leaves open. That this device was removed counts
/// also when the changes cannot be read.
fn way_of(read: &OwnChanges) -> Way {
    match (&read.this_device, &read.changes) {
        (Ok(ThisDevice::Removed), Ok(_) | Err(NotRead)) => Way::ToRead,
        (Ok(ThisDevice::InAccount), Ok(changes)) => Way::WithNode(changes.clone()),
        (Ok(ThisDevice::InAccount), Err(NotRead)) => Way::Nowhere(Unread::Notices),
        (Err(NotRead), Ok(_) | Err(NotRead)) => Way::Nowhere(Unread::State),
    }
}

impl Unlocked {
    /// What the unlock says about this account. Its node is read, from the
    /// profile or `profile_dir`, only for a device that belongs to it and after
    /// the changes that wait were read.
    fn answer(&self, runtime: &Runtime, profile_dir: &Path) -> UnlockAnswer {
        let shown = self.shown.clone();
        match way_of(&self.read) {
            Way::WithNode(changes) => UnlockAnswer::Opened(first_run::Unlocked {
                account_number: shown.account_number,
                tier: shown.tier,
                changes,
                node: node::of_account(runtime.block_on(self.handle.stored_node()), profile_dir),
            }),
            Way::ToRead => UnlockAnswer::Removed {
                account: shown,
                changes: self.read.changes.clone(),
            },
            Way::Nowhere(unread) => UnlockAnswer::NotRead(shown, unread),
        }
    }
}

/// How the worker reaches nodes.
pub(super) struct Reach<D> {
    /// The connector of the library: the node the person types is typed here, and the library
    /// holds a clone of the same connector, so it sees it.
    pub(super) connector: Connector,
    /// Where the first publication of an account is sent, and sent again. The
    /// product passes a clone of `connector`; a test passes directories in
    /// memory.
    pub(super) directories: D,
    /// The clock of the first publication.
    pub(super) clock: Arc<dyn Clock>,
    /// Comes when the backend is gone. It ends the calls that write at a node.
    pub(super) gone: End,
}

impl Reach<Connector> {
    /// The one of the product: every dial goes through the one connector, at
    /// the time of the system.
    pub(super) fn of_the_product(gone: End) -> Self {
        let connector = Connector::new();
        Self {
            directories: connector.clone(),
            connector,
            clock: connector::clock(),
            gone,
        }
    }
}

/// The state of the worker thread.
pub(super) struct Worker<'r, D> {
    /// The runtime the calls of the library that talk to a node run on.
    runtime: &'r Runtime,
    /// The profile folder.
    profile_dir: PathBuf,
    /// The database of the profile, inside the folder.
    database: PathBuf,
    /// What is held between two calls.
    custody: Custody,
    /// The time budget of the derivation of the key, from the settings file.
    unlock_budget: UnlockBudget,
    /// Makes the environment of every profile call. The product passes the
    /// default one; a test passes one without a key store, or one that reads a
    /// fixed amount of free memory.
    environment_maker: fn() -> ProfileEnvironment,
    /// The account the unlock opened, until the app takes it.
    unlocked: Option<Unlocked>,
    /// How nodes are reached.
    reach: Reach<D>,
    /// Where the open account and the text of an accepted seed go.
    outlets: Outlets,
    /// The notices of the open account, shared with the half on the thread of
    /// the UI.
    notices: OwnNotices,
}

/// Where the worker hands on what it does not keep.
pub(super) struct Outlets {
    /// The way to the chat runtime, which takes the open account; `None` for a
    /// worker with no app behind it.
    pub(super) chat: Option<ChatInbox>,
    /// The pasteboard for the text of an accepted recovery seed; `None` where
    /// the app leaves a pasted copy alone.
    pub(super) pasted_seed: Option<Box<dyn PastedSeed>>,
}

impl Outlets {
    /// No app and no pasteboard: a worker of a test.
    pub(super) const fn none() -> Self {
        Self {
            chat: None,
            pasted_seed: None,
        }
    }
}

/// The environment of every profile call: the one `maker` gives, with the unlock
/// budget of the settings file. The product passes the maker of the default
/// entries of the library, so key files are read and written at the product cost
/// and no other. The client names no cost of its own.
///
/// Every environment of the worker is this one; a call on any other environment
/// would take the default budget.
fn base_environment(
    maker: fn() -> ProfileEnvironment,
    unlock_budget: UnlockBudget,
) -> ProfileEnvironment {
    maker().with_unlock_budget(unlock_budget)
}

/// The base environment with the lower-tier choice of the person.
fn environment(
    maker: fn() -> ProfileEnvironment,
    unlock_budget: UnlockBudget,
    choice: LowerTierChoice,
) -> ProfileEnvironment {
    base_environment(maker, unlock_budget).with_first_run_choice(mapping::first_run_choice(choice))
}

impl<'r, D: DirectoryConnector> Worker<'r, D> {
    /// A worker for the profile in `profile_dir`.
    pub(super) fn new(
        runtime: &'r Runtime,
        profile_dir: PathBuf,
        outlets: Outlets,
        unlock_budget: UnlockBudget,
        environment_maker: fn() -> ProfileEnvironment,
        reach: Reach<D>,
        notices: OwnNotices,
    ) -> Self {
        Self {
            runtime,
            database: profile_dir.join(PROFILE_DATABASE_FILE),
            profile_dir,
            custody: Custody::default(),
            unlock_budget,
            environment_maker,
            unlocked: None,
            reach,
            outlets,
            notices,
        }
    }

    /// Serves commands until the UI half is gone, and none that still waits by
    /// then: it is dropped with the secret it may hold. Then closes an open account
    /// and drops what is held. An app that runs closes its own account; one
    /// that ended without that leaves it to this thread.
    pub(super) fn run(mut self, commands: &Receiver<Command>) {
        while let Ok(command) = commands.recv() {
            if self.reach.gone.has_come() {
                break;
            }
            self.serve(command);
        }
        self.close_session();
        self.close_unlocked();
        if self.outlets.chat.as_ref().is_some_and(ChatInbox::has_ended) {
            self.close_what_is_left();
        }
    }

    /// Runs one command and answers.
    fn serve(&mut self, command: Command) {
        match command {
            Command::ProfileStart(reply) => answer(reply, self.profile_start()),
            Command::ProtectionOffer(reply) => answer(reply, self.protection_offer()),
            Command::SetPassword {
                password,
                choice,
                reply,
            } => answer(reply, self.set_password(password, choice)),
            Command::Confirmed(confirmed) => self.custody.confirmed = Some(confirmed),
            Command::DiscardConfirmed => self.custody.confirmed = None,
            Command::CreateProfile { choice, reply } => {
                answer(reply, self.create_profile(choice));
            }
            Command::ReachNode {
                entry,
                kept,
                end,
                reply,
            } => answer_if_ended(reply, self.reach_node(&entry, kept.as_ref(), &end)),
            Command::AccountAt { node, end, reply } => {
                answer_if_ended(reply, self.account_at(&node, &end));
            }
            Command::SaveNode { node, reply } => answer(reply, self.save_node(&node)),
            Command::SaveNodeOfARestore { node, reply } => {
                answer(reply, self.save_node_of_a_restore(&node));
            }
            Command::Publish { node, reply } => answer_if_ended(reply, self.publish(node)),
            Command::SendAgain { node, reply } => {
                answer_if_ended(reply, self.send_again(node));
            }
            Command::RemoveUnfinished(reply) => answer(reply, self.remove_unfinished()),
            Command::DeleteRemains(reply) => answer(reply, self.delete_remains()),
            Command::OpenSession(reply) => answer(reply, self.open_session()),
            Command::PublishDisplayName { name, reply } => {
                answer_if_ended(reply, self.publish_display_name(name));
            }
            Command::PublishUsername {
                name,
                findable,
                reply,
            } => answer_if_ended(reply, self.publish_username(&name, findable)),
            Command::CloseSession(reply) => {
                self.close_session();
                answer(reply, ());
            }
            Command::HandOver(reply) => answer(reply, self.hand_over()),
            Command::Cancel(reply) => {
                self.cancel();
                answer(reply, ());
            }
            Command::Unlock {
                password,
                policy,
                raise,
                reply,
            } => answer(reply, self.unlock(password, policy, raise)),
            Command::OpenUnlocked { node, reply } => {
                answer(reply, self.hand_unlocked(Some(node)));
            }
            Command::ReadStateAgain(reply) => answer(reply, self.read_state_again()),
            Command::OpenToRead(reply) => answer(reply, self.hand_unlocked(None)),
            Command::CloseUnlocked(reply) => {
                self.close_unlocked();
                answer(reply, ());
            }
            Command::ReadSeed { typed, reply } => answer(reply, self.read_seed(typed)),
            Command::FindAccount {
                node,
                choice,
                reply,
            } => answer_if_ended(reply, self.find_account(&node, choice)),
            Command::Restore(reply) => answer_if_ended(reply, self.restore()),
            Command::AskToGiveUp { cause, reply } => answer(reply, self.ask_to_give_up(cause)),
            Command::GiveUp { password, reply } => {
                answer_if_ended(reply, self.give_up(&password));
            }
            Command::DiscardRestoreSeed(reply) => {
                self.custody.restore = RestoreHeld::Nothing;
                answer(reply, ());
            }
        }
    }

    /// Asks the node `entry` names for its id, until `end` comes. Nothing is
    /// stored and no node is typed for later dials: that is the person's next
    /// step.
    fn reach_node(
        &self,
        entry: &NodeEntry,
        kept: Option<&SavedNode>,
        end: &End,
    ) -> Option<Result<ReachedNode, NodeRefusal>> {
        let probe = connector::probe();
        let check = node::reach(&probe, &self.profile_dir, kept, entry);
        self.runtime.block_on(end.or(check))
    }

    /// Whether `node` has the account the unlock opened, asked until `end` comes.
    /// The unlock found no node of this account that it could read, so there is
    /// no other one to ask. Nothing is written, and no node is typed for later
    /// dials.
    fn account_at(&self, node: &ReachedNode, end: &End) -> Option<AccountAt> {
        let Some(unlocked) = &self.unlocked else {
            return Some(AccountAt::NotChecked);
        };
        let asked = account_at::ask(node.address().text(), key_of(&unlocked.own.id));
        let says = self.runtime.block_on(end.or(asked))?;
        Some(match says {
            NodeSays::Held => AccountAt::Held,
            NodeSays::NotHeld => AccountAt::NotHeld(Elsewhere::NoneKnown),
            NodeSays::NoAnswer => AccountAt::NotChecked,
        })
    }

    /// Saves `node` in the settings file, then in the account the unlock
    /// opened, while it waits here. An account that is not published yet gets
    /// its record from the publication.
    fn save_node(&self, node: &ReachedNode) -> Result<(), NodeRefusal> {
        node::save(&self.profile_dir, node)?;
        self.unlocked.as_ref().map_or(Ok(()), |unlocked| {
            self.runtime.block_on(node::keep(&unlocked.handle, node))
        })
    }

    /// Saves `node` for a restore, when the folder still takes one. The person
    /// chose the restore a while ago, and another program can have made an
    /// account since: its settings file stays as it is.
    fn save_node_of_a_restore(&self, node: &ReachedNode) -> Result<(), RestoreNodeFault> {
        match self.folder() {
            ProfileStart::Fresh => self.save_node(node).map_err(RestoreNodeFault::Node),
            taken @ (ProfileStart::ProfileExists { .. }
            | ProfileStart::KeyFileAlone
            | ProfileStart::UnusableKeyFile
            | ProfileStart::DatabaseAlone
            | ProfileStart::TargetRefused
            | ProfileStart::FolderMissing
            | ProfileStart::Unclassified) => Err(RestoreNodeFault::Folder(taken)),
        }
    }

    /// What the folder holds, for the first screen of the window. The window
    /// asks at its start and after every lock, so an account that only the
    /// notices still hold has no owner left: its app closed it, or ended
    /// without that. It is closed here, and the lock of the profile is free.
    /// The flow begins again too, so a recovery seed of the flow before it is
    /// dropped, and so is the password of a restore that stopped.
    fn profile_start(&mut self) -> ProfileStart {
        self.custody.restore = RestoreHeld::Nothing;
        self.forget_the_stopped_restore();
        if !self.holds_an_account() {
            self.close_what_is_left();
        }
        self.folder()
    }

    /// What the folder holds. It changes nothing.
    fn folder(&self) -> ProfileStart {
        // `main` made the folder and judged it at the start; a folder that was
        // taken away since then is reported, never made here.
        if !self.profile_dir.is_dir() {
            return ProfileStart::FolderMissing;
        }
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        let stored = Profile::stored_in(&self.database, &environment);
        // The label is read only for a folder that holds a profile; it takes
        // no lock and asks no key store.
        let hint = matches!(stored, Ok(StoredProfile::Profile))
            .then(|| Profile::unlock_hint_in(&self.database, &environment));
        // Asked before a new account is offered, so none is refused after the
        // person chose it. With no password the check ends before any key store.
        let new = matches!(stored, Ok(StoredProfile::Nothing))
            .then(|| Profile::check_new_in(&self.database, &[], &environment));
        mapping::profile_start(&stored, hint.as_ref(), new.as_ref())
    }

    /// What this device offers a new profile. It writes nothing and keeps
    /// nothing: the creation runs the selection again.
    fn protection_offer(&self) -> Result<Tier, ProtectRefusal> {
        Profile::protection_offer_in(&base_environment(
            self.environment_maker,
            self.unlock_budget,
        ))
        .map_err(|error| mapping::protect_refusal(&error))
        .and_then(|offer| mapping::offered_tier(offer.tiers()))
    }

    /// Checks the password before any seed is shown. A password that passes
    /// is kept; one that does not is dropped, and so is an earlier one.
    fn set_password(
        &mut self,
        password: SecretText,
        choice: LowerTierChoice,
    ) -> Result<(), ProtectRefusal> {
        self.custody.password = None;
        Profile::check_new_in(
            &self.database,
            password.as_bytes(),
            &environment(self.environment_maker, self.unlock_budget, choice),
        )
        .map_err(|error| mapping::protect_refusal(&error))?;
        self.custody.password = Some(password);
        Ok(())
    }

    /// Makes the profile from the confirmed seed. The library takes the seed
    /// by value: it is gone after this call, whatever the outcome.
    fn create_profile(&mut self, choice: LowerTierChoice) -> Result<Tier, CreateFault> {
        let confirmed = self
            .custody
            .confirmed
            .take()
            .ok_or(CreateFault::NotConfirmed)?;
        let password = self
            .custody
            .password
            .as_ref()
            .ok_or(CreateFault::Unclassified)?;
        let identity = confirmed
            .open_profile_in(
                &self.database,
                password.as_bytes(),
                &environment(self.environment_maker, self.unlock_budget, choice),
            )
            .map_err(|error| mapping::create_fault(&error))?;
        let tier = mapping::tier(identity.key_protection().level());
        self.custody.identity = Some(identity);
        Ok(tier)
    }

    /// Publishes the account. A fault before the first records are signed (no
    /// node, a node that is not the peer of its address) leaves the identity
    /// able to publish here or at another node, and it is kept. From the
    /// moment they are signed this identity can publish no more: what is left
    /// is read from the disk. A publication that the end of the backend cut
    /// reads nothing: that would derive a key for a window that is closed.
    fn publish(&mut self, node: String) -> Option<Result<(), PublishFailure>> {
        let Some(identity) = self.custody.identity.as_mut() else {
            self.custody.password = None;
            return Some(Err(PublishFailure::UNKNOWN));
        };
        let request = connector::publish_request(&node);
        self.reach.connector.type_node(&node);
        let published = self.runtime.block_on(self.reach.gone.or(identity.publish(
            &self.reach.directories,
            &request,
            self.reach.clock.as_ref(),
        )))?;
        let Err(error) = published else {
            self.custody.node = Some(node);
            return Some(Ok(()));
        };
        let left = if identity.can_sign_first_records() {
            AfterPublish::CanPublish
        } else {
            self.read_what_is_left(node)
        };
        Some(Err(PublishFailure {
            fault: mapping::publish_fault(&error),
            left,
        }))
    }

    /// Opens the account again after a publication at `node` that failed and
    /// can sign no more, and reads what the disk holds. The identity is
    /// dropped first: it holds the lock of the profile. The password is
    /// dropped after this one open, whatever it answers.
    fn read_what_is_left(&mut self, node: String) -> AfterPublish {
        self.custody.identity = None;
        let Some(password) = self.custody.password.take() else {
            return AfterPublish::NotRead(UnlockFault::Unclassified);
        };
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        let opened = opening::open(&self.database, &password, &environment, None);
        drop(password);
        match opened {
            Ok(Found::Confirmed(profile)) => {
                self.custody.confirmed_late = Some(profile);
                self.custody.node = Some(node);
                AfterPublish::Confirmed
            }
            Ok(Found::Unfinished { profile, state, .. }) => {
                self.custody.unfinished = Some(profile);
                AfterPublish::Unfinished(state)
            }
            Err(refused) => {
                let fault = refused.unlock_fault();
                self.custody.try_anyway = refused.try_anyway();
                AfterPublish::NotRead(fault)
            }
        }
    }

    /// Sends the kept first records of the held account to `node` again. The
    /// node is typed in the connector here and never before: only the press of
    /// the person leads to it. A send that the end of the backend cut closes the
    /// account, and its records are as they were.
    fn send_again(&mut self, node: String) -> Option<Result<Tier, SendAgainFault>> {
        let Some(profile) = self.custody.unfinished.take() else {
            return Some(Err(SendAgainFault::Closed));
        };
        self.reach.connector.type_node(&node);
        let sent = opening::send_again(
            &self.reach.directories,
            self.reach.clock.as_ref(),
            profile,
            &node,
        );
        Some(match self.runtime.block_on(self.reach.gone.or(sent))? {
            Sent::Confirmed { profile, tier } => {
                self.custody.confirmed_late = Some(profile);
                self.custody.node = Some(node);
                Ok(tier)
            }
            Sent::Unfinished { profile, fault } => {
                self.custody.unfinished = Some(profile);
                Err(fault)
            }
        })
    }

    /// Removes the held account that was never signed, and says what the
    /// folder holds afterwards. The account library asks again whether it was
    /// signed, under the lock the account holds since its open, and removes no
    /// other. Without a held account nothing is removed.
    fn remove_unfinished(&mut self) -> Result<(), Leftover> {
        let removed = self
            .custody
            .unfinished
            .take()
            .map(UnfinishedProfile::remove_never_signed);
        let stored = Profile::stored_in(
            &self.database,
            &base_environment(self.environment_maker, self.unlock_budget),
        );
        mapping::after_removal(&stored, removed.as_ref())
    }

    /// Deletes the key file that is alone in the folder, with what belongs to
    /// it. The library looks under the lock of the profile: a look made here
    /// would leave a moment in which a database can come back and be deleted.
    fn delete_remains(&self) -> Result<(), RemainsFault> {
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        mapping::after_the_remains(&Profile::remove_key_file_alone_in(
            &self.database,
            &environment,
        ))
    }

    /// Starts the session of the account that was published: the one a late
    /// confirmation left open, or the one in the folder, opened with the kept
    /// password. The password is dropped once the session runs. A device that
    /// is not known to belong to the account is closed again: the next unlock
    /// says what it is.
    fn open_session(&mut self) -> Result<AccountNumber, SessionFault> {
        self.custody.identity = None;
        self.close_session();
        let profile = match self.custody.confirmed_late.take() {
            Some(profile) => profile,
            None => self.open_published()?,
        };
        let started = opening::start(self.runtime, &self.reach.connector, profile);
        let Started {
            handle,
            number,
            own,
            ..
        } = started.map_err(|NotStarted| SessionFault::Unclassified)?;
        let standing = self.runtime.block_on(standing::of_this_device(&handle));
        if let Err(fault) = self.only_in_the_account(standing.ok()) {
            // The account is closed whatever the close answers.
            let _ = self.runtime.block_on(handle.close());
            return Err(fault);
        }
        self.notices.hold(&handle);
        self.custody.session = Some(handle);
        self.custody.own = Some(own);
        self.custody.password = None;
        Ok(number)
    }

    /// Opens the account a publication confirmed, with the kept password. An
    /// account the disk calls unfinished is closed again and the password goes:
    /// the next unlock shows its screen.
    fn open_published(&mut self) -> Result<ConfirmedProfile, SessionFault> {
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        let opened = match self.custody.password.as_ref() {
            Some(password) => opening::open(&self.database, password, &environment, None),
            None => return Err(self.only_an_unlock_helps()),
        };
        match opened {
            Ok(Found::Confirmed(profile)) => Ok(profile),
            Ok(Found::Unfinished { .. }) => Err(self.only_an_unlock_helps()),
            Err(refused) => Err(refused.session_fault()),
        }
    }

    /// Refuses a session of a device that is not known to belong to the account.
    /// `None` is a standing that could not be asked for.
    fn only_in_the_account(&mut self, standing: Option<Standing>) -> Result<(), SessionFault> {
        match standing {
            Some(Standing::InAccount) => Ok(()),
            Some(Standing::Removed | Standing::NotRead) | None => Err(self.only_an_unlock_helps()),
        }
    }

    /// Drops the kept password and says so. The two are one step: a screen that
    /// offered the same try again would find no password for ever.
    fn only_an_unlock_helps(&mut self) -> SessionFault {
        self.custody.password = None;
        SessionFault::PasswordGone
    }

    /// The node roles of the node the account was published on.
    fn roles(&self) -> Option<NodeRoles> {
        let node = self.custody.node.clone()?;
        NodeRoles::choose(&[node]).ok()
    }

    fn publish_display_name(&self, name: String) -> Option<Result<(), NamesFault>> {
        let (Some(handle), Some(roles)) = (self.custody.session.as_ref(), self.roles()) else {
            return Some(Err(NamesFault::Unclassified));
        };
        let published =
            handle.publish_own_profile(&NetworkId::public(), &roles, ProfileEdit::new(name, ""));
        let answer = self.runtime.block_on(self.reach.gone.or(published))?;
        Some(
            answer
                .map(drop)
                .map_err(|error| mapping::display_name_fault(&error)),
        )
    }

    fn publish_username(
        &self,
        name: &str,
        findable: Findable,
    ) -> Option<Result<Option<OwnName>, NameRefused<NamesFault>>> {
        let (Some(handle), Some(roles), Some(network)) = (
            self.custody.session.as_ref(),
            self.roles(),
            connector::public_network(),
        ) else {
            return Some(Err(NamesFault::Unclassified.into()));
        };
        let state = mapping::publication_state(findable);
        let published = handle.publish_username(&network, &roles, name, state);
        if let Err(error) = self.runtime.block_on(self.reach.gone.or(published))? {
            let refused = change_refused(&error, now_s()).map(NamesFault::Username);
            return Some(Err(refused));
        }
        let held = held_after_the_first(handle, &network);
        self.runtime.block_on(self.reach.gone.or(held)).map(Ok)
    }

    /// Moves the open account and its node to the chat runtime, and answers
    /// once the runtime holds them. Afterwards this worker holds no account.
    /// An account the runtime could not take stays here, so the end of the
    /// worker closes it and frees the lock of the profile.
    fn hand_over(&mut self) -> Result<(), OpenAppFault> {
        if self.outlets.chat.is_none() {
            return Err(OpenAppFault::Unclassified);
        }
        let (Some(node), Some(own)) = (self.custody.node.clone(), self.custody.own.clone()) else {
            return Err(OpenAppFault::NotOpen);
        };
        let Some(handle) = self.custody.session.take() else {
            return Err(OpenAppFault::NotOpen);
        };
        if let Err(kept) = self.give_to_the_app(handle, Some(node), own) {
            self.custody.session = kept;
            return Err(OpenAppFault::Unclassified);
        }
        self.custody.node = None;
        self.custody.own = None;
        Ok(())
    }

    /// Gives the open account to the chat runtime and answers once the runtime
    /// holds it. `Err` is the account, when the runtime did not take it; `None`
    /// when the runtime ended with it, and then the account is closed.
    fn give_to_the_app(
        &self,
        handle: Handle,
        node: Option<String>,
        own: Own,
    ) -> Result<(), Option<Handle>> {
        let Some(chat) = self.outlets.chat.as_ref() else {
            return Err(Some(handle));
        };
        let Ok(taken) = self.runtime.block_on(chat.adopt(handle, node, own)?) else {
            // The runtime ended before it answered. The account went with its
            // command, and the notices hold the last way to its session.
            self.close_what_is_left();
            return Err(None);
        };
        taken.map_err(Some)
    }

    /// Closes the session the notices still hold, and waits until its owner
    /// thread ended. One that is closed already stays so.
    fn close_what_is_left(&self) {
        if let Some(handle) = self.notices.forget() {
            // As for the session: the account is closed either way.
            let _ = self.runtime.block_on(handle.close());
        }
    }

    /// `true` while this worker holds an open account or the lock of the
    /// profile, from either path.
    const fn holds_an_account(&self) -> bool {
        self.unlocked.is_some()
            || self.custody.session.is_some()
            || self.custody.identity.is_some()
            || self.custody.unfinished.is_some()
            || self.custody.confirmed_late.is_some()
    }

    /// Opens the account in the folder. The password is wiped when the open
    /// ends, whatever came of it, but for a restore that stopped half way: that
    /// one is finished with it. A confirmed account starts its session; one
    /// that is not finished is held for its screen. A second unlock while an
    /// account is held is refused, and the held account stays as it is.
    fn unlock(
        &mut self,
        password: SecretText,
        policy: UnlockPolicy,
        raise: UnboundedSender<()>,
    ) -> Result<UnlockAnswer, UnlockFault> {
        // A choice kept from an earlier refusal is for the very next attempt
        // only: every unlock takes it, whatever it answers.
        let kept = self.custody.try_anyway.take();
        if self.holds_an_account() {
            drop(password);
            return Err(UnlockFault::Busy);
        }
        self.forget_the_stopped_restore();
        let anyway = match policy {
            UnlockPolicy::Checked => None,
            UnlockPolicy::TryAnyway => {
                let Some(token) = kept else {
                    // Nothing refused for memory before this attempt.
                    drop(password);
                    return Err(UnlockFault::Unclassified);
                };
                Some(token)
            }
        };
        // The library tells, with no value, when the raise of the key
        // parameters starts.
        let environment = base_environment(self.environment_maker, self.unlock_budget)
            .with_raise_starts(move || {
                // The screen may have stopped listening: nothing is lost.
                let _ = raise.send(());
            });
        let opened = opening::open(&self.database, &password, &environment, anyway);
        if let Err(NotOpened::RestoreStopped(next)) = opened {
            self.custody.password = Some(password);
            self.custody.stopped = Some(next);
            return Ok(UnlockAnswer::RestoreStopped {
                listed: node::first_listed(&self.profile_dir),
            });
        }
        drop(password);
        let profile = match opened {
            Ok(Found::Confirmed(profile)) => profile,
            Ok(Found::Unfinished {
                profile,
                state,
                tier,
            }) => {
                self.custody.unfinished = Some(profile);
                return Ok(UnlockAnswer::Unfinished { found: state, tier });
            }
            Err(refused) => {
                let fault = refused.unlock_fault();
                // Only a refusal for memory leaves the choice; it waits for
                // the next submit.
                self.custody.try_anyway = refused.try_anyway();
                return Err(fault);
            }
        };
        let Started {
            handle,
            number,
            own,
            tier,
        } = opening::start(self.runtime, &self.reach.connector, profile)
            .map_err(|NotStarted| UnlockFault::Stopped(OpenStop::Session))?;
        self.notices.hold(&handle);
        let held = self.unlocked.insert(Unlocked {
            read: self.runtime.block_on(self.notices.read()),
            handle,
            own,
            shown: HeldAccount {
                account_number: number,
                tier,
            },
        });
        Ok(held.answer(self.runtime, &self.profile_dir))
    }

    /// Reads the own devices of the unlocked account and their changes again.
    /// Without an unlocked account there is nothing to read.
    fn read_state_again(&mut self) -> Result<UnlockAnswer, UnlockFault> {
        let held = self.unlocked.as_mut().ok_or(UnlockFault::Unclassified)?;
        held.read = self.runtime.block_on(self.notices.read());
        Ok(held.answer(self.runtime, &self.profile_dir))
    }

    /// Moves the unlocked account, its key and `node` to the chat runtime,
    /// and answers once the runtime holds them. A device of the account goes
    /// with a node, a removed one without, and no other goes. An account the
    /// runtime could not take stays here, with its key, so a close or the end
    /// of the worker closes it and frees the lock of the profile.
    fn hand_unlocked(&mut self, node: Option<String>) -> Result<(), OpenAppFault> {
        if self.outlets.chat.is_none() {
            return Err(OpenAppFault::Unclassified);
        }
        let fits = |held: &mut Unlocked| match way_of(&held.read) {
            Way::WithNode(_) => node.is_some(),
            Way::ToRead => node.is_none(),
            Way::Nowhere(_) => false,
        };
        let Some(Unlocked {
            handle,
            own,
            shown,
            read,
        }) = self.unlocked.take_if(fits)
        else {
            return Err(OpenAppFault::NotOpen);
        };
        let goes_along = own.clone();
        let kept = |handle| Unlocked {
            handle,
            own,
            shown,
            read,
        };
        // The account was opened before its node was known: the library holds a clone of this
        // connector, and the node counts as typed in it from here on.
        if let Some(node) = &node {
            self.reach.connector.type_node(node);
        }
        self.give_to_the_app(handle, node, goes_along)
            .map_err(|back| {
                self.unlocked = back.map(kept);
                OpenAppFault::Unclassified
            })
    }

    /// Reads a typed recovery seed: no node is asked and no file is touched. An
    /// earlier seed is dropped first.
    fn read_seed(&mut self, typed: SecretText) -> Result<AccountNumber, SeedProblem> {
        self.custody.restore = RestoreHeld::Nothing;
        let seed = RecoverySeed::parse(typed.as_str())
            .map_err(|refused| mapping::seed_problem(&refused))?;
        // Moved, not copied: the port wipes it. Without a port it is wiped
        // here.
        if let Some(pasteboard) = &self.outlets.pasted_seed {
            pasteboard.clear_if_still_held(typed);
        }
        let number = CheckCode::of(&seed.account_id()).to_display_text();
        self.custody.restore = RestoreHeld::Seed(Box::new(seed));
        Ok(AccountNumber::new(number))
    }

    /// Asks `node` for the account of the held seed. The library takes the seed
    /// and gives it back with every refusal, so it can be asked for again. A
    /// found account holds the seed from then on.
    ///
    /// `None` is a lookup that the end of the backend cut. The seed goes with it,
    /// and nothing was written.
    fn find_account(
        &mut self,
        node: &str,
        choice: LowerTierChoice,
    ) -> Option<Result<Lookup, FindFault>> {
        let RestoreHeld::Seed(seed) = std::mem::take(&mut self.custody.restore) else {
            return Some(Err(FindFault::Unclassified));
        };
        self.reach.connector.type_node(node);
        let environment = environment(self.environment_maker, self.unlock_budget, choice);
        let looking = seed.find(&self.reach.directories, node, environment);
        Some(match self.runtime.block_on(self.reach.gone.or(looking))? {
            Ok(candidate) => {
                self.custody.restore = RestoreHeld::Found(Box::new(candidate));
                Ok(Lookup::Found)
            }
            Err(refused) => {
                let answer = mapping::lookup_failure(&refused.error);
                self.custody.restore = RestoreHeld::Seed(Box::new(refused.seed));
                answer
            }
        })
    }

    /// Closes the open account and waits until its owner thread ended: the
    /// lock of the profile is free afterwards.
    fn close_session(&mut self) {
        self.custody.own = None;
        if let Some(handle) = self.custody.session.take() {
            let _ = self.notices.forget();
            // The close fails only when the owner thread ended by a panic;
            // the account is closed either way.
            let _ = self.runtime.block_on(handle.close());
        }
    }

    /// Closes the account the unlock opened and waits until its owner thread
    /// ended. An account that is not finished is closed too.
    ///
    /// An account that a late send confirmed stays open in
    /// `custody.confirmed_late`: only the start of its session, a cancel and
    /// the end of the worker take it.
    fn close_unlocked(&mut self) {
        self.custody.unfinished = None;
        if let Some(Unlocked { handle, .. }) = self.unlocked.take() {
            let _ = self.notices.forget();
            // As for the session: the account is closed either way.
            let _ = self.runtime.block_on(handle.close());
        }
    }

    /// Cancel setup: the password, the seed, the identity and the open
    /// account go. No file is deleted.
    fn cancel(&mut self) {
        self.close_session();
        self.custody = Custody::default();
    }
}

/// Sends `value` as the answer of a command. The UI half may have stopped
/// waiting: the answer is then dropped.
fn answer<T>(reply: Sender<T>, value: T) {
    let _ = reply.send(value);
}

/// As [`answer`], for a call to a node. `None` is a call that was cut: its
/// `reply` is dropped, and the UI half has the answer of a worker that is gone.
fn answer_if_ended<T>(reply: Sender<T>, value: Option<T>) {
    if let Some(value) = value {
        answer(reply, value);
    }
}

#[cfg(test)]
mod tests;
