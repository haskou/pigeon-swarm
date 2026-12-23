// SPDX-License-Identifier: AGPL-3.0-only
//! The account worker: one thread that does every call of the backend that
//! takes time, and holds what must outlive a call.
//!
//! The worker takes one [`Command`] at a time, runs it to its end and answers.
//! So the calls of one flow never overlap, and the order in which the UI sent
//! them is the order in which they happen.
//!
//! [`Custody`] is the one place that holds the password, the confirmed seed,
//! the identity of the new device and the open account. Each is dropped as
//! soon as the flow no longer needs it, on a cancel, and when the worker ends.
//!
//! An unlock has a path of its own: its password is gone when the open ends,
//! and the account it opened waits in [`Unlocked`] until the app takes it, or
//! until the person goes back and it is closed. The unlock first reads whether
//! this device belongs to the account ([`standing`]). Only then it reads the node
//! of the account, from its record in the encrypted profile, and the answer
//! carries it. The settings file gives a start value for the node step only when
//! there is no record. A device that was removed goes to the app with no node, for
//! reading only, and one whose state cannot be read goes nowhere.
//!
//! An account that no node confirmed starts no session ([`opening`]). It waits
//! in [`Custody`], open and with the lock of its folder, while its screen
//! stands; no password is kept for it. The one-use
//! choice of "Try anyway" that a refusal for memory gives waits in
//! [`Custody`] until the next unlock takes it: that unlock spends it if the
//! person asked for "Try anyway", and drops it otherwise.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use pigeon_platform::clock::Clock;
use pigeon_sdk::{
    ConfirmedIdentity, ConfirmedProfile, DeviceIdentity, Handle, NodeRoles, Profile, ProfileEdit,
    UnfinishedProfile, UnlockBudget, new_device_draft::ProfileEnvironment,
    port::DirectoryConnector, profile::TryAnyway,
};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot::Sender;

use super::chat::ChatInbox;
use super::connector::Connector;
use super::opening::{self, Found, NotStarted, Sent, Started};
use super::sdk_first_run::node;
use super::standing::{self, Standing};
use super::{connector, mapping};
use crate::port::chat::AccountKey;
use crate::port::first_run;
use crate::port::first_run::{
    AccountNumber, AfterPublish, CreateFault, Findability, HeldAccount, LowerTierChoice,
    NamesFault, NodeEntry, NodeRefusal, OpenAppFault, ProfileStart, ProtectRefusal, PublishFailure,
    ReachedNode, SavedNode, SendAgainFault, SessionFault, Tier, UnlockAnswer, UnlockFault,
    UnlockPolicy,
};
use crate::secret::SecretText;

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
        /// Where the answer goes.
        reply: Sender<Result<ReachedNode, NodeRefusal>>,
    },
    /// Save a node a handshake proved in the settings file, and in the account
    /// the unlock opened.
    SaveNode {
        /// The node that was reached.
        node: ReachedNode,
        /// Where the answer goes.
        reply: Sender<Result<(), NodeRefusal>>,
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
        findable: Findability,
        /// Where the answer goes.
        reply: Sender<Result<(), NamesFault>>,
    },
    /// Close the open account.
    CloseSession(Sender<()>),
    /// Hand the open account and its node to the chat runtime.
    HandOver(Sender<Result<(), OpenAppFault>>),
    /// Cancel setup: drop everything that is held.
    Cancel(Sender<()>),
    /// Open the account that is already in the folder, under this password.
    /// The answer is its account number and its protection, or what is not
    /// finished about it.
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
}

/// What the worker holds between two calls.
#[derive(Default)]
struct Custody {
    /// The password, from the protect step until the account is open, or until
    /// the disk says that it is not finished.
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
    /// The key of the open account, which goes over with it.
    own: Option<AccountKey>,
    /// The choice of "Try anyway" that the last refusal for memory gave, until
    /// the next attempt takes it or drops it. It opens once and is kept
    /// nowhere else.
    try_anyway: Option<TryAnyway>,
}

/// An account the unlock opened, until the app takes it.
struct Unlocked {
    /// The open account. It holds the lock of the profile.
    handle: Handle,
    /// The key of the open account, which goes over with it.
    own: AccountKey,
    /// What the screens show of it.
    shown: HeldAccount,
    /// What the own device list says about this device. Only
    /// [`Standing::InAccount`] goes over with a node.
    standing: Standing,
}

impl Unlocked {
    /// What the unlock says about this account. Its node is read, from the
    /// profile or `profile_dir`, only for a device that belongs to it.
    fn answer(&self, runtime: &Runtime, profile_dir: &Path) -> UnlockAnswer {
        let shown = self.shown.clone();
        match self.standing {
            Standing::InAccount => UnlockAnswer::Opened(first_run::Unlocked {
                account_number: shown.account_number,
                tier: shown.tier,
                node: node::of_account(runtime.block_on(self.handle.stored_node()), profile_dir),
            }),
            Standing::Removed => UnlockAnswer::Removed(shown),
            Standing::NotRead => UnlockAnswer::StateNotRead(shown),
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
}

impl Reach<Connector> {
    /// The one of the product: every dial goes through the one connector, at
    /// the time of the system.
    pub(super) fn of_the_product() -> Self {
        let connector = Connector::new();
        Self {
            directories: connector.clone(),
            connector,
            clock: connector::clock(),
        }
    }
}

/// The state of the worker thread.
pub(super) struct Worker<D> {
    /// The runtime the calls of the library that talk to a node run on.
    runtime: Runtime,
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
    /// The way to the chat runtime, which takes the open account when the
    /// person opens the app; `None` for a worker with no app behind it.
    chat: Option<ChatInbox>,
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

impl<D: DirectoryConnector> Worker<D> {
    /// A worker for the profile in `profile_dir`, whose database is
    /// `database`.
    pub(super) fn new(
        runtime: Runtime,
        profile_dir: PathBuf,
        database: PathBuf,
        chat: Option<ChatInbox>,
        unlock_budget: UnlockBudget,
        environment_maker: fn() -> ProfileEnvironment,
        reach: Reach<D>,
    ) -> Self {
        Self {
            runtime,
            profile_dir,
            database,
            custody: Custody::default(),
            unlock_budget,
            environment_maker,
            unlocked: None,
            reach,
            chat,
        }
    }

    /// Serves commands until the UI half is gone, then closes an open account
    /// and drops what is held.
    pub(super) fn run(mut self, commands: &Receiver<Command>) {
        while let Ok(command) = commands.recv() {
            self.serve(command);
        }
        self.close_session();
        self.close_unlocked();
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
            Command::ReachNode { entry, kept, reply } => {
                answer(reply, self.reach_node(&entry, kept.as_ref()));
            }
            Command::SaveNode { node, reply } => answer(reply, self.save_node(&node)),
            Command::Publish { node, reply } => answer(reply, self.publish(node)),
            Command::SendAgain { node, reply } => answer(reply, self.send_again(node)),
            Command::OpenSession(reply) => answer(reply, self.open_session()),
            Command::PublishDisplayName { name, reply } => {
                answer(reply, self.publish_display_name(name));
            }
            Command::PublishUsername {
                name,
                findable,
                reply,
            } => answer(reply, self.publish_username(&name, findable)),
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
        }
    }

    /// Asks the node `entry` names for its id. Nothing is stored and no node
    /// is typed for later dials: that is the person's next step.
    fn reach_node(
        &self,
        entry: &NodeEntry,
        kept: Option<&SavedNode>,
    ) -> Result<ReachedNode, NodeRefusal> {
        let probe = connector::probe();
        self.runtime
            .block_on(node::reach(&probe, &self.profile_dir, kept, entry))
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

    fn profile_start(&self) -> ProfileStart {
        // `main` made the folder and judged it at the start; a folder that was
        // taken away since then is reported, never made here.
        if !self.profile_dir.is_dir() {
            return ProfileStart::FolderMissing;
        }
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        let exists = Profile::exists_in(&self.database, &environment);
        // The label is read only for a folder that holds a profile; it takes
        // no lock and asks no key store.
        let hint = matches!(exists, Ok(true))
            .then(|| Profile::unlock_hint_in(&self.database, &environment));
        mapping::profile_start(&exists, hint.as_ref())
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
    /// is read from the disk.
    fn publish(&mut self, node: String) -> Result<(), PublishFailure> {
        let Some(identity) = self.custody.identity.as_mut() else {
            self.custody.password = None;
            return Err(PublishFailure::UNKNOWN);
        };
        let request = connector::publish_request(&node);
        self.reach.connector.type_node(&node);
        let published = self.runtime.block_on(identity.publish(
            &self.reach.directories,
            &request,
            self.reach.clock.as_ref(),
        ));
        let Err(error) = published else {
            self.custody.node = Some(node);
            return Ok(());
        };
        let left = if identity.can_sign_first_records() {
            AfterPublish::CanPublish
        } else {
            self.read_what_is_left(node)
        };
        Err(PublishFailure {
            fault: mapping::publish_fault(&error),
            left,
        })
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
    /// the person leads to it.
    fn send_again(&mut self, node: String) -> Result<Tier, SendAgainFault> {
        let profile = self
            .custody
            .unfinished
            .take()
            .ok_or(SendAgainFault::Closed)?;
        self.reach.connector.type_node(&node);
        let sent = opening::send_again(
            &self.runtime,
            &self.reach.directories,
            self.reach.clock.as_ref(),
            profile,
            &node,
        );
        match sent {
            Sent::Confirmed { profile, tier } => {
                self.custody.confirmed_late = Some(profile);
                self.custody.node = Some(node);
                Ok(tier)
            }
            Sent::Unfinished { profile, fault } => {
                self.custody.unfinished = Some(profile);
                Err(fault)
            }
        }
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
        let started = opening::start(&self.runtime, &self.reach.connector, profile);
        let Started {
            handle,
            number,
            own,
            ..
        } = started.map_err(|NotStarted| SessionFault::Unclassified)?;
        match standing::of_this_device(&self.runtime, &handle) {
            Standing::InAccount => {}
            Standing::Removed | Standing::NotRead => {
                self.custody.password = None;
                // The account is closed whatever the close answers.
                let _ = self.runtime.block_on(handle.close());
                return Err(SessionFault::Unclassified);
            }
        }
        self.custody.session = Some(handle);
        self.custody.own = Some(own);
        self.custody.password = None;
        Ok(number)
    }

    /// Opens the account a publication confirmed, with the kept password. An
    /// account the disk calls unfinished is closed again and the password goes:
    /// the next unlock shows its screen.
    fn open_published(&mut self) -> Result<ConfirmedProfile, SessionFault> {
        let password = self
            .custody
            .password
            .as_ref()
            .ok_or(SessionFault::Unclassified)?;
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        match opening::open(&self.database, password, &environment, None) {
            Ok(Found::Confirmed(profile)) => Ok(profile),
            Ok(Found::Unfinished { .. }) => {
                self.custody.password = None;
                Err(SessionFault::Unclassified)
            }
            Err(refused) => Err(refused.session_fault()),
        }
    }

    /// The node roles of the node the account was published on.
    fn roles(&self) -> Option<NodeRoles> {
        let node = self.custody.node.clone()?;
        NodeRoles::choose(&[node]).ok()
    }

    fn publish_display_name(&self, name: String) -> Result<(), NamesFault> {
        let (Some(handle), Some(roles)) = (self.custody.session.as_ref(), self.roles()) else {
            return Err(NamesFault::Unclassified);
        };
        self.runtime
            .block_on(handle.publish_own_profile(&roles, ProfileEdit::new(name, "")))
            .map(drop)
            .map_err(|error| mapping::names_fault(&error))
    }

    fn publish_username(&self, name: &str, findable: Findability) -> Result<(), NamesFault> {
        let (Some(handle), Some(roles), Some(network)) = (
            self.custody.session.as_ref(),
            self.roles(),
            connector::public_network(),
        ) else {
            return Err(NamesFault::Unclassified);
        };
        let state = mapping::publication_state(findable);
        self.runtime
            .block_on(handle.publish_username(&network, &roles, name, state))
            .map(drop)
            .map_err(|error| mapping::names_fault(&error))
    }

    /// Moves the open account and its node to the chat runtime, and answers
    /// once the runtime holds them. Afterwards this worker holds no account.
    /// An account the runtime could not take stays here, so the end of the
    /// worker closes it and frees the lock of the profile.
    fn hand_over(&mut self) -> Result<(), OpenAppFault> {
        let Some(chat) = self.chat.as_ref() else {
            return Err(OpenAppFault::Unclassified);
        };
        let (Some(node), Some(own)) = (self.custody.node.clone(), self.custody.own) else {
            return Err(OpenAppFault::NotOpen);
        };
        let Some(handle) = self.custody.session.take() else {
            return Err(OpenAppFault::NotOpen);
        };
        let taken = match chat.adopt(handle, Some(node), own) {
            Ok(answer) => self.runtime.block_on(answer),
            Err(given_back) => {
                self.custody.session = given_back;
                return Err(OpenAppFault::Unclassified);
            }
        };
        match taken {
            Ok(Ok(())) => {
                self.custody.node = None;
                self.custody.own = None;
                Ok(())
            }
            Ok(Err(handle)) => {
                self.custody.session = Some(handle);
                Err(OpenAppFault::Unclassified)
            }
            // The runtime ended before it answered; the account went with
            // its command.
            Err(_) => Err(OpenAppFault::Unclassified),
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
    /// ends, whatever came of it. A confirmed account starts its session; one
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
        } = opening::start(&self.runtime, &self.reach.connector, profile)
            .map_err(|NotStarted| UnlockFault::Unclassified)?;
        let held = self.unlocked.insert(Unlocked {
            standing: standing::of_this_device(&self.runtime, &handle),
            handle,
            own,
            shown: HeldAccount {
                account_number: number,
                tier,
            },
        });
        Ok(held.answer(&self.runtime, &self.profile_dir))
    }

    /// Reads the own device list of the unlocked account again. Without an
    /// unlocked account there is nothing to read.
    fn read_state_again(&mut self) -> Result<UnlockAnswer, UnlockFault> {
        let held = self.unlocked.as_mut().ok_or(UnlockFault::Unclassified)?;
        held.standing = standing::of_this_device(&self.runtime, &held.handle);
        Ok(held.answer(&self.runtime, &self.profile_dir))
    }

    /// Moves the unlocked account, its key and `node` to the chat runtime,
    /// and answers once the runtime holds them. A device of the account goes
    /// with a node, a removed one without, and no other goes. An account the
    /// runtime could not take stays here, with its key, so a close or the end
    /// of the worker closes it and frees the lock of the profile.
    fn hand_unlocked(&mut self, node: Option<String>) -> Result<(), OpenAppFault> {
        let wanted = if node.is_some() {
            Standing::InAccount
        } else {
            Standing::Removed
        };
        let Some(chat) = self.chat.as_ref() else {
            return Err(OpenAppFault::Unclassified);
        };
        let Some(Unlocked {
            handle,
            own,
            shown,
            standing,
        }) = self.unlocked.take_if(|held| held.standing == wanted)
        else {
            return Err(OpenAppFault::NotOpen);
        };
        let kept = |handle| Unlocked {
            handle,
            own,
            shown,
            standing,
        };
        // The account was opened before its node was known: the library holds a clone of this
        // connector, and the node counts as typed in it from here on.
        if let Some(node) = &node {
            self.reach.connector.type_node(node);
        }
        let taken = match chat.adopt(handle, node, own) {
            Ok(answer) => self.runtime.block_on(answer),
            Err(given_back) => {
                self.unlocked = given_back.map(kept);
                return Err(OpenAppFault::Unclassified);
            }
        };
        match taken {
            Ok(Ok(())) => Ok(()),
            Ok(Err(handle)) => {
                self.unlocked = Some(kept(handle));
                Err(OpenAppFault::Unclassified)
            }
            // The runtime ended before it answered; the account went with
            // its command.
            Err(_) => Err(OpenAppFault::Unclassified),
        }
    }

    /// Closes the open account and waits until its owner thread ended: the
    /// lock of the profile is free afterwards.
    fn close_session(&mut self) {
        self.custody.own = None;
        if let Some(handle) = self.custody.session.take() {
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

#[cfg(test)]
mod tests;
