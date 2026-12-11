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
//! An unlock has a path of its own: its password moves into the call that
//! opens the account and is gone when that call ends, and the account it
//! opened waits in [`Unlocked`] until the app takes it with the node the
//! person named, or until the person goes back and it is closed.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use pigeon_sdk::{
    ConfirmedIdentity, DeviceIdentity, Handle, HandleLimits, NodeRoles, Profile, ProfileEdit,
    linking_code::CheckCode, new_device_draft::ProfileEnvironment,
};
use tokio::runtime::Runtime;
use tokio::sync::oneshot::Sender;

use super::chat::ChatInbox;
use super::{connector, mapping};
use crate::port::chat::AccountKey;
use crate::port::first_run::{
    CreateFault, Findability, LowerTierChoice, NamesFault, OpenAppFault, ProfileStart,
    ProtectRefusal, PublishFault, SessionFault, Tier, UnlockFault, UnlockPolicy,
};
use crate::secret::SecretText;

/// One request of the UI half of the backend.
pub(super) enum Command {
    /// What does the profile folder hold?
    ProfileStart(Sender<ProfileStart>),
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
    /// Publish the account on this node.
    Publish {
        /// The address, checked.
        node: String,
        /// Where the answer goes.
        reply: Sender<Result<(), PublishFault>>,
    },
    /// Open the account. The answer is its account number, as the library
    /// writes it.
    OpenSession(Sender<Result<String, SessionFault>>),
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
    /// The answer is its account number, as the library writes it, and its
    /// protection.
    Unlock {
        /// The typed password.
        password: SecretText,
        /// Whether the memory check of the derivation holds.
        policy: UnlockPolicy,
        /// Where the answer goes.
        reply: Sender<Result<(String, Tier), UnlockFault>>,
    },
    /// Hand the unlocked account and this node to the chat runtime.
    OpenUnlocked {
        /// The address the person named after the unlock, checked.
        node: String,
        /// Where the answer goes.
        reply: Sender<Result<(), OpenAppFault>>,
    },
    /// Close the unlocked account.
    CloseUnlocked(Sender<()>),
}

/// What the worker holds between two calls.
#[derive(Default)]
struct Custody {
    /// The password, from the protect step until the account is open. The
    /// closure that opens the account takes a second handle of it across to
    /// the owner thread of the library; the text is wiped when both are gone.
    password: Option<Arc<SecretText>>,
    /// The seed the person confirmed, until the creation takes it.
    confirmed: Option<Box<ConfirmedIdentity>>,
    /// The identity of the new device, from the creation until the account is
    /// opened. It holds the lock of the profile.
    identity: Option<DeviceIdentity>,
    /// The node the account was published on.
    node: Option<String>,
    /// The open account, for the last step.
    session: Option<Handle>,
    /// The key of the open account, which goes over with it.
    own: Option<AccountKey>,
}

/// An account the unlock opened, until the app takes it.
struct Unlocked {
    /// The open account. It holds the lock of the profile.
    handle: Handle,
    /// The key of the open account, which goes over with it.
    own: AccountKey,
}

/// The state of the worker thread.
pub(super) struct Worker {
    /// The runtime the calls of the library that talk to a node run on.
    runtime: Runtime,
    /// The profile folder.
    profile_dir: PathBuf,
    /// The database of the profile, inside the folder.
    database: PathBuf,
    /// What is held between two calls.
    custody: Custody,
    /// The account the unlock opened, until the app takes it.
    unlocked: Option<Unlocked>,
    /// The way to the chat runtime, which takes the open account when the
    /// person opens the app; `None` for a worker with no app behind it.
    chat: Option<ChatInbox>,
}

/// The environment of every profile call: that of the default entries of the
/// library, so key files are read and written at the product cost and no
/// other. The client names no cost of its own.
fn environment(choice: LowerTierChoice) -> ProfileEnvironment {
    ProfileEnvironment::for_open().with_first_run_choice(mapping::first_run_choice(choice))
}

impl Worker {
    /// A worker for the profile in `profile_dir`, whose database is
    /// `database`.
    pub(super) fn new(
        runtime: Runtime,
        profile_dir: PathBuf,
        database: PathBuf,
        chat: Option<ChatInbox>,
    ) -> Self {
        Self {
            runtime,
            profile_dir,
            database,
            custody: Custody::default(),
            unlocked: None,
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
            Command::Publish { node, reply } => answer(reply, self.publish(node)),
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
                reply,
            } => answer(reply, self.unlock(password, policy)),
            Command::OpenUnlocked { node, reply } => answer(reply, self.open_unlocked(node)),
            Command::CloseUnlocked(reply) => {
                self.close_unlocked();
                answer(reply, ());
            }
        }
    }

    fn profile_start(&self) -> ProfileStart {
        // The client creates no folder.
        // TODO(PS-1813): create the profile folder for its owner only.
        if !self.profile_dir.is_dir() {
            return ProfileStart::FolderMissing;
        }
        let exists = Profile::exists_in(&self.database, &ProfileEnvironment::for_open());
        mapping::profile_start(&exists)
    }

    /// Checks the password before any seed is shown. A password that passes
    /// is kept; one that does not is dropped, and so is an earlier one.
    fn set_password(
        &mut self,
        password: SecretText,
        choice: LowerTierChoice,
    ) -> Result<(), ProtectRefusal> {
        self.custody.password = None;
        Profile::check_new_in(&self.database, password.as_bytes(), &environment(choice))
            .map_err(|error| mapping::protect_refusal(&error))?;
        self.custody.password = Some(Arc::new(password));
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
            .clone()
            .ok_or(CreateFault::Unclassified)?;
        let identity = confirmed
            .open_profile_in(&self.database, password.as_bytes(), &environment(choice))
            .map_err(|error| mapping::create_fault(&error))?;
        let tier = mapping::tier(identity.key_protection().level());
        self.custody.identity = Some(identity);
        Ok(tier)
    }

    /// Publishes the account. The identity is kept, so a second try after a
    /// fault works while the program runs.
    fn publish(&mut self, node: String) -> Result<(), PublishFault> {
        let identity = self
            .custody
            .identity
            .as_ref()
            .ok_or(PublishFault::Unclassified)?;
        let request = connector::publish_request(&node);
        let clock = connector::clock();
        self.runtime
            .block_on(identity.publish(&connector::connector(), &request, clock.as_ref()))
            .map_err(|error| mapping::publish_fault(&error))?;
        self.custody.node = Some(node);
        Ok(())
    }

    /// Opens the account on the owner thread of the library and reads its
    /// account number there. The identity is dropped first: it holds the lock
    /// of the profile. The password is dropped once the account is open.
    fn open_session(&mut self) -> Result<String, SessionFault> {
        self.custody.identity = None;
        self.close_session();
        let password = self
            .custody
            .password
            .clone()
            .ok_or(SessionFault::Unclassified)?;
        let (number_out, number_in) = std::sync::mpsc::channel();
        let database = self.database.clone();
        let open = move || {
            let profile = Profile::open_existing_in(
                &database,
                password.as_bytes(),
                &ProfileEnvironment::for_open(),
            )?;
            if let Some(read) = account_read(&profile) {
                // The worker reads it after the open; a worker that is gone
                // needs no number.
                let _ = number_out.send(read);
            }
            Ok(profile)
        };
        let handle = self
            .runtime
            .block_on(Handle::spawn(
                HandleLimits::default(),
                connector::clock(),
                connector::connector(),
                open,
            ))
            .map_err(|error| mapping::session_fault(&error))?;
        self.custody.session = Some(handle);
        let Ok((number, own)) = number_in.try_recv() else {
            // An account whose number cannot be read is not shown as ready:
            // no number is made up.
            self.close_session();
            return Err(SessionFault::Unclassified);
        };
        self.custody.own = Some(own);
        self.custody.password = None;
        Ok(number)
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
        let taken = match chat.adopt(handle, node, own) {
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
        self.unlocked.is_some() || self.custody.session.is_some() || self.custody.identity.is_some()
    }

    /// Opens the account in the folder on the owner thread of the library,
    /// and reads its account number and protection there. The password moves
    /// into the call that opens the account and is wiped when that call ends,
    /// whatever came of it. A second unlock while an account is held is
    /// refused, and the held account stays open.
    fn unlock(
        &mut self,
        password: SecretText,
        policy: UnlockPolicy,
    ) -> Result<(String, Tier), UnlockFault> {
        if self.holds_an_account() {
            drop(password);
            return Err(UnlockFault::Busy);
        }
        match policy {
            UnlockPolicy::Checked => {}
            // TODO(PS-1837): an open that runs the derivation with less free
            // memory than it asks for (G2).
            UnlockPolicy::TryAnyway => {
                drop(password);
                return Err(UnlockFault::NotBuilt);
            }
        }
        let (read_out, read_in) = std::sync::mpsc::channel();
        let database = self.database.clone();
        let open = move || {
            let opened = Profile::open_existing_in(
                &database,
                password.as_bytes(),
                &ProfileEnvironment::for_open(),
            );
            drop(password);
            let profile = opened?;
            if let Some((number, own)) = account_read(&profile) {
                let tier = mapping::tier(profile.protection().level());
                // The worker reads it after the open; a worker that is gone
                // needs no number.
                let _ = read_out.send((number, tier, own));
            }
            Ok(profile)
        };
        let handle = self
            .runtime
            .block_on(Handle::spawn(
                HandleLimits::default(),
                connector::clock(),
                connector::connector(),
                open,
            ))
            .map_err(|error| mapping::unlock_fault(&error))?;
        let Ok((number, tier, own)) = read_in.try_recv() else {
            // An account whose number cannot be read is not shown as open:
            // no number is made up.
            let _ = self.runtime.block_on(handle.close());
            return Err(UnlockFault::Unclassified);
        };
        self.unlocked = Some(Unlocked { handle, own });
        Ok((number, tier))
    }

    /// Moves the unlocked account, its key and `node` to the chat runtime,
    /// and answers once the runtime holds them. An account the runtime could
    /// not take stays here, with its key, so a close or the end of the worker
    /// closes it and frees the lock of the profile.
    // TODO(PS-1813): save the node, so the next unlock does not ask for it.
    fn open_unlocked(&mut self, node: String) -> Result<(), OpenAppFault> {
        let Some(chat) = self.chat.as_ref() else {
            return Err(OpenAppFault::Unclassified);
        };
        let Some(Unlocked { handle, own }) = self.unlocked.take() else {
            return Err(OpenAppFault::NotOpen);
        };
        let taken = match chat.adopt(handle, node, own) {
            Ok(answer) => self.runtime.block_on(answer),
            Err(given_back) => {
                self.unlocked = given_back.map(|handle| Unlocked { handle, own });
                return Err(OpenAppFault::Unclassified);
            }
        };
        match taken {
            Ok(Ok(())) => Ok(()),
            Ok(Err(handle)) => {
                self.unlocked = Some(Unlocked { handle, own });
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
    /// ended.
    fn close_unlocked(&mut self) {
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

/// The account number of `profile`, as the library writes it, and the key of
/// its account, or `None` when the profile cannot give its account.
fn account_read(profile: &Profile) -> Option<(String, AccountKey)> {
    let account = profile.device_account().ok()?;
    let id = account.account_id().ok()?;
    Some((
        CheckCode::of(&id).to_display_text(),
        AccountKey::new(*id.as_bytes()),
    ))
}
