// SPDX-License-Identifier: AGPL-3.0-only
//! The first-run port, served by the account library.
//!
//! [`SdkFirstRunBackend`] has two halves.
//!
//! The UI half is this type. It lives on the thread of the UI and holds the
//! seed that waits for its check. The three seed calls of the library answer
//! at once, so they run here: the seed text is shown inside the one call of
//! the library that exposes it, on the thread that builds the screen, and
//! never crosses a thread.
//!
//! The other half is the account worker, a thread of its own. Every call that
//! reads key files, derives a key (about a second, 256 MiB) or talks to a node
//! is a command to the worker, and its answer comes back through a one-shot
//! channel that the UI awaits. A command is sent when its call is made, so the
//! order of the calls is the order of the work. When this type is dropped the
//! worker ends and drops what it holds, and the drop waits until it has. It does
//! not wait for a node: two signals end the calls to one
//! (the module `node_calls`).
//!
//! After a matched group the confirmed seed moves to the worker, which makes
//! the profile from it. It holds no text.

use std::cell::RefCell;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use pigeon_platform::clock::Clock;
use pigeon_sdk::{
    Confirmation, PendingIdentity, begin_identity, new_device_draft::ProfileEnvironment,
    port::DirectoryConnector,
};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::sync::oneshot;

use super::chat::ChatInbox;
use super::connector::Connector;
use super::mapping;
use super::node_calls::{Detached, End, Signal};
use super::notices::OwnNotices;
use super::pasted_seed;
use super::settings::{self, LibraryRefusal, LibrarySettings, LoadError};
use super::worker::{Command, Outlets, Reach, Worker};
use crate::model::settings::Settings;
use crate::port::account_at::AccountAt;
use crate::port::chat::Findable;
use crate::port::deletion::{RemainsEnd, RemainsFault};
use crate::port::first_run::{
    AccountNumber, CreateFault, DisplayName, FindFault, FirstRunBackend, GiveUpCause, GiveUpFault,
    GroupAsked, GroupCheck, Leftover, Lookup, LowerTierChoice, NamesFault, NodeAddress,
    NodeBackend, NodeEntry, NodeRefusal, NotRemoved, OpenAppFault, PortFuture, ProfileStart,
    ProtectRefusal, PublishFailure, ReachedNode, RestoreEnd, RestoreFailure, RestoreNodeFault,
    SavedNode, SeedFault, SeedProblem, SeedSheet, SendAgainFault, SessionFault, Tier, UnlockAnswer,
    UnlockFault, UnlockPolicy, UsernameText,
};
use crate::port::notices::{AnswerFault, NoticesBackend, OwnAnswer, OwnChangeId, OwnChanges};
use crate::port::pasted_seed::PastedCopy;
use crate::port::username::{NameRefused, OwnName};
use crate::secret::SecretText;

/// The name of the database file inside the profile folder. The profile of an
/// instance is `profile.db` in the folder of its start (design rule 22), and no
/// setting moves the database.
pub const PROFILE_DATABASE_FILE: &str = "profile.db";

/// The name of the account worker thread.
const WORKER_THREAD_NAME: &str = "first-run";

/// Why the backend could not start. `main` prints it and opens no window of the
/// app; a refused settings file is also told in a window of its own.
#[derive(Debug)]
pub enum BackendStartError {
    /// The runtime of the account worker could not be built.
    Runtime(std::io::Error),
    /// The thread of the account worker could not be started.
    Thread(std::io::Error),
    /// The runtime of the chat could not be built.
    ChatRuntime(std::io::Error),
    /// The thread of the chat runtime could not be started.
    ChatThread(std::io::Error),
    /// The settings file of the profile was refused or breaks a rule. Nothing
    /// replaces it with defaults.
    Settings(LoadError),
    /// The account library refused a value of the settings file.
    Library(LibraryRefusal),
}

impl fmt::Display for BackendStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(_) => write!(f, "cannot build the runtime of the account worker"),
            Self::Thread(_) => write!(f, "cannot start the account worker thread"),
            Self::ChatRuntime(_) => write!(f, "cannot build the runtime of the chat"),
            Self::ChatThread(_) => write!(f, "cannot start the chat thread"),
            Self::Settings(_) => write!(f, "cannot use the settings file of the profile"),
            Self::Library(_) => write!(f, "cannot use a value of the settings file"),
        }
    }
}

impl std::error::Error for BackendStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(error)
            | Self::Thread(error)
            | Self::ChatRuntime(error)
            | Self::ChatThread(error) => Some(error),
            Self::Settings(error) => Some(error),
            Self::Library(error) => Some(error),
        }
    }
}

/// The values of a profile with no settings file, as the library types them.
/// For the two entries that serve no file,
/// [`SdkFirstRunBackend::start_with_environment`] and
/// [`SdkFirstRunBackend::start_with_directories`]. The product starts through
/// [`read_settings`].
///
/// # Errors
/// [`BackendStartError::Library`] when the library refuses a default.
fn defaults_for_no_file() -> Result<LibrarySettings, BackendStartError> {
    LibrarySettings::defaults().map_err(BackendStartError::Library)
}

/// The settings of the profile in `profile_dir`, as the file has them and as
/// the library types them: every default when there is no file, the checked
/// file otherwise. The one read of the file at the start.
///
/// # Errors
/// [`BackendStartError::Settings`] when the file or its folder is refused or
/// the file breaks a rule; [`BackendStartError::Library`] when the library
/// refuses a value.
pub(super) fn read_settings(
    profile_dir: &Path,
) -> Result<(Settings, LibrarySettings), BackendStartError> {
    let settings = settings::load(profile_dir).map_err(BackendStartError::Settings)?;
    let library = LibrarySettings::of(&settings).map_err(BackendStartError::Library)?;
    Ok((settings, library))
}

/// The real backend of the first-run flow.
pub struct SdkFirstRunBackend {
    /// Its drop ends the call to a node that the worker waits for, whatever it
    /// is, and tells the worker to serve nothing more. The two signals are
    /// declared first: fields drop in this order, so no drop waits for a node.
    gone: Signal,
    /// Its drop ends the checks of a node that were asked under it. A step that
    /// makes them worthless puts a new one in its place.
    checks: RefCell<Signal>,
    /// The way to the account worker. Declared before `worker`, so the worker
    /// loop ends before its handle waits for it.
    commands: Sender<Command>,
    /// The seed that was made and waits for its check.
    pending: RefCell<Option<PendingIdentity>>,
    /// Where the notice of the raise of the last unlock arrives, until
    /// [`FirstRunBackend::raise_started`] takes it.
    raise: RefCell<Option<UnboundedReceiver<()>>>,
    /// The notices of the open account, which the worker fills.
    notices: OwnNotices,
    /// The profile folder, for the list of nodes of its settings file.
    profile_dir: PathBuf,
    /// What the worker does with a pasted copy of an accepted seed.
    pasted_copy: PastedCopy,
    /// The account worker thread.
    worker: Joined,
}

/// The handle of the account worker thread. Dropping it waits until the thread
/// has ended: the window closing and the app quitting both drop the page, the
/// page drops the backend, and so an open account is closed and the lock of
/// the profile is free before the process ends.
pub(super) struct Joined(pub(super) Option<JoinHandle<()>>);

impl Drop for Joined {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            // The join fails only when the worker panicked; it is gone either way.
            let _ = thread.join();
        }
    }
}

impl SdkFirstRunBackend {
    /// Starts the account worker for the profile in `profile_dir`; the
    /// account goes to the chat runtime of `chat` when the person opens the
    /// app. `environment_maker` makes the environment of every profile call,
    /// as [`super::start_with_environment`] got it.
    ///
    /// # Errors
    /// [`BackendStartError`] when the runtime or the thread cannot start.
    pub(super) fn start_with(
        profile_dir: PathBuf,
        library: LibrarySettings,
        chat: Option<ChatInbox>,
        environment_maker: fn() -> ProfileEnvironment,
    ) -> Result<Self, BackendStartError> {
        Self::start_all(
            profile_dir,
            library,
            Outlets {
                chat,
                pasted_seed: pasted_seed::for_this_system(),
            },
            environment_maker,
            Reach::of_the_product,
        )
    }

    /// Starts the account worker for the profile in `profile_dir`, with no
    /// app behind it: "Open Pigeon Swarm" answers that it could not hand the
    /// account over. Nothing is read or written yet, and no folder is made.
    /// It serves no settings file: every value is a default.
    ///
    /// `environment_maker` makes the environment of every profile call: a test
    /// passes one without a key store, so it leaves no item in the one of the
    /// user, or one that reads a fixed amount of free memory, so a refusal for
    /// memory can be had on any machine. The product passes the default one and
    /// nothing else.
    ///
    /// # Errors
    /// [`BackendStartError`] when the runtime or the thread cannot start.
    pub fn start_with_environment(
        profile_dir: PathBuf,
        environment_maker: fn() -> ProfileEnvironment,
    ) -> Result<Self, BackendStartError> {
        Self::start_all(
            profile_dir,
            defaults_for_no_file()?,
            Outlets::none(),
            environment_maker,
            Reach::of_the_product,
        )
    }

    /// As [`Self::start_with_environment`], with the first publication sent,
    /// and sent again, through `directories` at the time of `clock`: a test
    /// passes directories in memory, so every answer of a node can be had with
    /// no node. The product passes its one connector and the clock of the
    /// system. Which account counts as confirmed is still decided by the
    /// account library, from the profile.
    ///
    /// # Errors
    /// [`BackendStartError`] when the runtime or the thread cannot start.
    pub fn start_with_directories<D: DirectoryConnector + 'static>(
        profile_dir: PathBuf,
        environment_maker: fn() -> ProfileEnvironment,
        directories: D,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, BackendStartError> {
        Self::start_all(
            profile_dir,
            defaults_for_no_file()?,
            Outlets::none(),
            environment_maker,
            |gone| Reach {
                connector: Connector::new(),
                directories,
                clock,
                gone,
            },
        )
    }

    fn start_all<D: DirectoryConnector + 'static>(
        profile_dir: PathBuf,
        library: LibrarySettings,
        outlets: Outlets,
        environment_maker: fn() -> ProfileEnvironment,
        reach: impl FnOnce(End) -> Reach<D>,
    ) -> Result<Self, BackendStartError> {
        let pasted_copy = PastedCopy::of(outlets.pasted_seed.as_deref());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(BackendStartError::Runtime)?;
        let gone = Signal::new();
        let reach = reach(gone.end());
        let (commands, queue) = mpsc::channel();
        let running = outlets.chat.as_ref().map(ChatInbox::running);
        let notices = OwnNotices::counted_in(running.unwrap_or_default());
        let shared = notices.clone();
        let folder = profile_dir.clone();
        let worker = std::thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                // It outlives the worker, which borrows it, so everything the
                // worker holds is dropped before the runtime ends.
                let detached = Detached::new(runtime);
                let Some(runtime) = detached.runtime() else {
                    return;
                };
                Worker::new(
                    runtime,
                    profile_dir,
                    outlets,
                    library.unlock_budget,
                    environment_maker,
                    reach,
                    shared,
                )
                .run(&queue);
            })
            .map_err(BackendStartError::Thread)?;
        Ok(Self {
            gone,
            checks: RefCell::new(Signal::new()),
            commands,
            pending: RefCell::new(None),
            raise: RefCell::new(None),
            notices,
            profile_dir: folder,
            pasted_copy,
            worker: Joined(Some(worker)),
        })
    }

    /// Ends the backend and waits until the account worker is gone: an open
    /// account is closed, the lock of the profile is free and every secret the
    /// worker held is dropped. It waits for no node: a call to one that still
    /// runs is dropped, and a command that still waits in the queue is not
    /// served. It waits for the close of an open account.
    ///
    /// Dropping the backend does the same, in the same order.
    pub fn shut_down(self) {
        let Self {
            gone,
            checks,
            commands,
            pending,
            raise,
            notices,
            profile_dir: _,
            pasted_copy: _,
            worker,
        } = self;
        drop(gone);
        drop(checks);
        drop(pending);
        drop(raise);
        drop(notices);
        drop(commands);
        // Waits until the worker has ended.
        drop(worker);
    }

    /// Sends the command `build` makes around a reply channel, and gives the
    /// future of the answer. `lost` is the answer when the worker is gone: the
    /// generic state of the call. A command that cannot be sent is dropped
    /// here, with any secret it holds.
    fn ask<T: 'static>(
        &self,
        build: impl FnOnce(oneshot::Sender<T>) -> Command,
        lost: T,
    ) -> PortFuture<T> {
        let (reply, answer) = oneshot::channel();
        let sent = self.commands.send(build(reply)).is_ok();
        Box::pin(async move {
            if !sent {
                return lost;
            }
            answer.await.unwrap_or(lost)
        })
    }

    /// Ends every check of a node that was asked until now, running or still in
    /// the queue. It acts at once, so it goes before the command it makes room
    /// for; a check that is asked later is not touched.
    fn end_the_checks(&self) {
        *self.checks.borrow_mut() = Signal::new();
    }

    /// Tells the worker something that has no answer. A worker that is gone
    /// holds nothing to act on.
    fn tell(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    /// Makes a seed, reads the group to ask back and shows the seed once.
    fn make_and_show(
        show: &mut dyn FnMut(SeedSheet<'_>),
    ) -> Result<(PendingIdentity, GroupAsked), SeedFault> {
        let mut pending = begin_identity().map_err(|error| mapping::reveal_fault(&error))?;
        let group = GroupAsked::new(pending.confirmation_group()).ok_or(SeedFault::CouldNotMake)?;
        let shown = pending
            .expose_for_display(|text| {
                SeedSheet::new(text).is_some_and(|sheet| {
                    show(sheet);
                    true
                })
            })
            .map_err(|error| mapping::reveal_fault(&error))?;
        if shown {
            Ok((pending, group))
        } else {
            // A text this client cannot lay out is not shown in part.
            Err(SeedFault::CouldNotMake)
        }
    }
}

impl NodeBackend for SdkFirstRunBackend {
    fn reach_node(
        &self,
        typed: &NodeEntry,
        kept: Option<&SavedNode>,
    ) -> PortFuture<Result<ReachedNode, NodeRefusal>> {
        let entry = typed.clone();
        let kept = kept.cloned();
        let end = self.checks.borrow().end();
        self.ask(
            |reply| Command::ReachNode {
                entry,
                kept,
                end,
                reply,
            },
            Err(NodeRefusal::Unreachable),
        )
    }

    fn save_node(&self, node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>> {
        let node = node.clone();
        self.ask(
            |reply| Command::SaveNode { node, reply },
            Err(NodeRefusal::NotSaved),
        )
    }

    // The two calls on the list work on the settings file alone, so they run
    // here, as the language does: the worker may be in a call that waits for a
    // node.
    fn saved_nodes(&self) -> PortFuture<Option<Vec<SavedNode>>> {
        Box::pin(std::future::ready(node::all_listed(&self.profile_dir)))
    }

    fn remove_node(
        &self,
        node: &SavedNode,
        account: &SavedNode,
    ) -> PortFuture<Result<(), NotRemoved>> {
        Box::pin(std::future::ready(node::remove(
            &self.profile_dir,
            node,
            account,
        )))
    }
}

/// These calls run on the thread of the UI, through the open session: the
/// worker may be in a call that waits for a node, and a notice waits for none.
impl NoticesBackend for SdkFirstRunBackend {
    fn own_changes(&self) -> PortFuture<OwnChanges> {
        let notices = self.notices.clone();
        Box::pin(async move { notices.read().await })
    }

    fn next_changes(&self) -> PortFuture<Option<OwnChanges>> {
        let notices = self.notices.clone();
        Box::pin(async move { notices.next().await })
    }

    fn answer_change(
        &self,
        change: OwnChangeId,
        answer: OwnAnswer,
    ) -> PortFuture<Result<(), AnswerFault>> {
        let notices = self.notices.clone();
        Box::pin(async move { notices.answer(change, answer).await })
    }

    fn pause(&self, time: Duration) -> PortFuture<()> {
        Box::pin(async move { tokio::time::sleep(time).await })
    }
}

impl FirstRunBackend for SdkFirstRunBackend {
    fn profile_start(&self) -> PortFuture<ProfileStart> {
        self.end_the_checks();
        self.ask(Command::ProfileStart, ProfileStart::Unclassified)
    }

    fn protection_offer(&self) -> PortFuture<Result<Tier, ProtectRefusal>> {
        self.ask(Command::ProtectionOffer, Err(ProtectRefusal::Unclassified))
    }

    fn set_password(
        &self,
        password: SecretText,
        choice: LowerTierChoice,
    ) -> PortFuture<Result<(), ProtectRefusal>> {
        self.ask(
            |reply| Command::SetPassword {
                password,
                choice,
                reply,
            },
            Err(ProtectRefusal::Unclassified),
        )
    }

    fn reveal_seed(&self, show: &mut dyn FnMut(SeedSheet<'_>)) -> Result<GroupAsked, SeedFault> {
        // A new seed replaces every earlier one, shown or confirmed.
        self.discard_seed();
        let (pending, group) = Self::make_and_show(show)?;
        *self.pending.borrow_mut() = Some(pending);
        Ok(group)
    }

    fn confirm_group(&self, answer: SecretText) -> Result<GroupCheck, SeedFault> {
        let pending = self.pending.borrow_mut().take().ok_or(SeedFault::NoSeed)?;
        match pending.confirm(answer.as_str()) {
            Ok(Confirmation::Confirmed(confirmed)) => {
                self.tell(Command::Confirmed(confirmed));
                Ok(GroupCheck::Matched)
            }
            Ok(Confirmation::WrongAnswer) => Ok(GroupCheck::Mismatch),
            Err(error) => Err(mapping::confirm_fault(&error)),
        }
    }

    fn discard_seed(&self) {
        self.pending.borrow_mut().take();
        self.tell(Command::DiscardConfirmed);
    }

    fn create_profile(&self, choice: LowerTierChoice) -> PortFuture<Result<Tier, CreateFault>> {
        self.ask(
            |reply| Command::CreateProfile { choice, reply },
            Err(CreateFault::Unclassified),
        )
    }

    fn publish(&self, node: &NodeAddress) -> PortFuture<Result<(), PublishFailure>> {
        let node = node.text().to_owned();
        self.ask(
            |reply| Command::Publish { node, reply },
            Err(PublishFailure::UNKNOWN),
        )
    }

    fn send_again(&self, node: &NodeAddress) -> PortFuture<Result<Tier, SendAgainFault>> {
        let node = node.text().to_owned();
        self.ask(
            |reply| Command::SendAgain { node, reply },
            Err(SendAgainFault::Closed),
        )
    }

    fn remove_unfinished(&self) -> PortFuture<Result<(), Leftover>> {
        self.ask(Command::RemoveUnfinished, Err(Leftover::NotRead))
    }

    fn delete_remains(&self) -> PortFuture<Result<(), RemainsFault>> {
        self.ask(
            Command::DeleteRemains,
            Err(RemainsFault::Ended(RemainsEnd::NotFinished)),
        )
    }

    fn open_session(&self) -> PortFuture<Result<AccountNumber, SessionFault>> {
        self.ask(Command::OpenSession, Err(SessionFault::Unclassified))
    }

    fn publish_display_name(&self, name: &DisplayName) -> PortFuture<Result<(), NamesFault>> {
        let name = name.text().to_owned();
        self.ask(
            |reply| Command::PublishDisplayName { name, reply },
            Err(NamesFault::Unclassified),
        )
    }

    fn publish_username(
        &self,
        name: &UsernameText,
        findable: Findable,
    ) -> PortFuture<Result<Option<OwnName>, NameRefused<NamesFault>>> {
        let name = name.text().to_owned();
        self.ask(
            |reply| Command::PublishUsername {
                name,
                findable,
                reply,
            },
            Err(NamesFault::Unclassified.into()),
        )
    }

    fn close_session(&self) -> PortFuture<()> {
        self.ask(Command::CloseSession, ())
    }

    fn open_app(&self) -> PortFuture<Result<(), OpenAppFault>> {
        self.ask(Command::HandOver, Err(OpenAppFault::Unclassified))
    }

    fn cancel(&self) -> PortFuture<()> {
        self.pending.borrow_mut().take();
        self.ask(Command::Cancel, ())
    }

    fn unlock(
        &self,
        password: SecretText,
        policy: UnlockPolicy,
    ) -> PortFuture<Result<UnlockAnswer, UnlockFault>> {
        let (raise, raised) = unbounded_channel();
        *self.raise.borrow_mut() = Some(raised);
        self.ask(
            |reply| Command::Unlock {
                password,
                policy,
                raise,
                reply,
            },
            Err(UnlockFault::Unclassified),
        )
    }

    fn raise_started(&self) -> PortFuture<()> {
        let Some(mut raised) = self.raise.borrow_mut().take() else {
            return Box::pin(std::future::pending());
        };
        Box::pin(async move {
            // The channel closes when the unlock ends without a raise: the
            // notice never comes then, and the caller drops this future.
            if raised.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        })
    }

    fn open_unlocked(&self, node: &NodeAddress) -> PortFuture<Result<(), OpenAppFault>> {
        let node = node.text().to_owned();
        self.ask(
            |reply| Command::OpenUnlocked { node, reply },
            Err(OpenAppFault::Unclassified),
        )
    }

    fn read_state_again(&self) -> PortFuture<Result<UnlockAnswer, UnlockFault>> {
        self.ask(Command::ReadStateAgain, Err(UnlockFault::Unclassified))
    }

    fn open_to_read(&self) -> PortFuture<Result<(), OpenAppFault>> {
        self.ask(Command::OpenToRead, Err(OpenAppFault::Unclassified))
    }

    fn account_at(&self, node: &ReachedNode) -> PortFuture<AccountAt> {
        let node = node.clone();
        let end = self.checks.borrow().end();
        self.ask(
            |reply| Command::AccountAt { node, end, reply },
            AccountAt::NotChecked,
        )
    }

    fn close_unlocked(&self) -> PortFuture<()> {
        self.end_the_checks();
        self.ask(Command::CloseUnlocked, ())
    }

    fn pasted_copy(&self) -> PastedCopy {
        self.pasted_copy
    }

    fn read_seed(&self, typed: SecretText) -> PortFuture<Result<AccountNumber, SeedProblem>> {
        self.ask(
            |reply| Command::ReadSeed { typed, reply },
            Err(SeedProblem::Unclassified),
        )
    }

    fn find_account(
        &self,
        node: &NodeAddress,
        choice: LowerTierChoice,
    ) -> PortFuture<Result<Lookup, FindFault>> {
        let node = node.text().to_owned();
        self.ask(
            |reply| Command::FindAccount {
                node,
                choice,
                reply,
            },
            Err(FindFault::Unclassified),
        )
    }

    fn save_node_of_a_restore(
        &self,
        node: &ReachedNode,
    ) -> PortFuture<Result<(), RestoreNodeFault>> {
        let node = node.clone();
        self.ask(
            |reply| Command::SaveNodeOfARestore { node, reply },
            Err(RestoreNodeFault::Node(NodeRefusal::NotSaved)),
        )
    }

    fn restore(&self) -> PortFuture<Result<RestoreEnd, RestoreFailure>> {
        self.ask(Command::Restore, Err(RestoreFailure::UNKNOWN))
    }

    fn ask_to_give_up(&self, cause: GiveUpCause) -> PortFuture<Result<RestoreEnd, RestoreFailure>> {
        self.ask(
            |reply| Command::AskToGiveUp { cause, reply },
            Err(RestoreFailure::UNKNOWN),
        )
    }

    fn give_up(&self, password: SecretText) -> PortFuture<Result<RestoreEnd, GiveUpFault>> {
        self.ask(
            |reply| Command::GiveUp { password, reply },
            Err(GiveUpFault::Failed(RestoreFailure::UNKNOWN)),
        )
    }

    fn discard_restore_seed(&self) -> PortFuture<()> {
        self.ask(Command::DiscardRestoreSeed, ())
    }
}

pub(super) mod node;

pub use node::stored_node;

#[cfg(test)]
mod tests;
