// SPDX-License-Identifier: AGPL-3.0-only
//! The body of the chat runtime thread: one `current_thread` runtime and one
//! `LocalSet`, which serve the commands of the UI half one by one, each in a
//! task of its own, and run the inbox loop and the tick.
//!
//! The quit, on [`ChatCommand::Quit`] or when every sender is gone: every task
//! is aborted and has ended (a cut read parks its message in the library),
//! then the account is closed and the close is awaited: the re-check of the own
//! device list ends with it, the root key is wiped and the lock of the profile
//! is free when the thread ends. No other call of the account comes before the
//! close, for it would wait behind the command that runs, and none after it.
//!
//! The lock, on [`ChatCommand::Lock`], does the same and keeps the runtime: it
//! holds no account afterwards and takes the next one the first run hands over.
//!
//! The deletion, on [`ChatCommand::DeleteProfile`], runs here and in no task: no
//! lock, no quit and no other command comes between the password and its last
//! file. The account is closed after it as after a lock, unless it was refused.

use pigeon_sdk::Handle;
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio::task::{LocalSet, spawn_local};

use std::future::Future;
use std::sync::Arc;

use super::super::settings::LibrarySettings;
use super::account::Account;
use super::commands::{Commands, Running};
use super::reserved::Own;
use super::session::{ChatSession, Shared, SharedState};
use super::{
    account_at, adding, alike, chats, contact_devices, deletion, delivery, devices, list, naming,
    open, own_node, paper, password, profile, removal, requests, space, stored, talk, trust,
    username,
};
use crate::port::account_at::AccountAt;
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, AddAnswer, AddFault, AliasFault, CardFault, CardFound,
    CardText, ChatEvent, ChatPage, ContactPage, ContactsCursor, DeleteFault, DeleteUnsentFault,
    DeviceLine, DeviceLineId, DeviceLinesFault, FindFault, Found, HistoryFault, HistoryPosition,
    HistorySlice, KnownNames, ListFault, LocalNameText, Me, MessageText, NotEnded, NumberFault,
    PasteFault, PastedCard, RequestDeleteFault, RequestKey, RequestList, RequestSet, RequestTexts,
    RequestsDeleted, RowKey, SafetyNumber, SearchText, SendFault, SendOutcome, ShownFault,
    StartFault, StartReport, StoreFault, StoredRequests, StrangersFault, TextsFault, Told, Trust,
    TypedNumber,
};
use crate::port::deletion::DeletionFault;
use crate::port::devices::{DeviceNameFault, DevicesFault, OwnDeviceId, OwnDevices};
use crate::port::first_run::{NodeRefusal, ReachedNode, SavedNode};
use crate::port::paper::{PaperCopy, PaperFault};
use crate::port::password::{ChangeFault, PasswordChanged};
use crate::port::pasted_seed::PastedSeed;
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};
use crate::port::username::{OwnName, UsernameFault, UsernameWrite, Written};
use crate::secret::{ChangeEntry, SecretText};

/// Where the answer of a call goes.
pub(super) type Reply<T> = oneshot::Sender<T>;

/// One request to the runtime.
pub(super) enum ChatCommand {
    /// The first run hands over the open account and its node. The answer
    /// comes once the runtime holds it; a runtime that holds an account
    /// already gives the handle back.
    Adopt {
        /// The open account.
        handle: Handle,
        /// The node the account was published on; `None` for an account that is
        /// read only.
        node: Option<String>,
        /// The own account.
        own: Own,
        /// Where the answer goes.
        done: oneshot::Sender<Result<(), Handle>>,
    },
    /// The port call `start`.
    Start(oneshot::Sender<Result<StartReport, StartFault>>),
    /// The port call `contacts`.
    Contacts(
        Option<ContactsCursor>,
        usize,
        oneshot::Sender<Result<ContactPage, ListFault>>,
    ),
    /// The port call `chats`.
    Chats(
        Option<ContactsCursor>,
        usize,
        oneshot::Sender<Result<ChatPage, ListFault>>,
    ),
    /// The port call `own_card`.
    OwnCard(Reply<Result<CardText, CardFault>>),
    /// The port call `search`.
    Search(SearchText, Reply<Result<Vec<Found>, FindFault>>),
    /// The port call `add_found`.
    AddFound(AccountKey, Reply<Result<AddAnswer, AddFault>>),
    /// The port call `read_card`.
    ReadCard(PastedCard, Reply<Result<CardFound, PasteFault>>),
    /// The port call `add_card`.
    AddCard(AccountKey, Reply<Result<AddAnswer, AddFault>>),
    /// The port call `leave_add`.
    LeaveAdd(Reply<()>),
    /// The port call `safety_number`.
    SafetyNumber(AccountKey, Reply<Result<SafetyNumber, NumberFault>>),
    /// The port call `verify`.
    Verify(AccountKey, TypedNumber, Reply<Result<Trust, NumberFault>>),
    /// A port call on a conversation.
    Talk(TalkCommand),
    /// The port call `delete_history`.
    DeleteHistory(AccountKey, Reply<Result<(), ClearFault>>),
    /// The port call `delete_contact`.
    DeleteContact(AccountKey, Reply<Result<(), DeleteFault>>),
    /// A port call on the devices of a contact.
    ContactDevices(ContactDevicesCommand),
    /// The port call `set_alias`.
    SetAlias(AccountKey, LocalNameText, Reply<Result<(), AliasFault>>),
    /// The port call `clear_alias`.
    ClearAlias(AccountKey, Reply<Result<(), AliasFault>>),
    /// The port call `history_space`.
    HistorySpace(Reply<Result<Space, SpaceFault>>),
    /// The port call `set_keep`.
    SetKeep(Option<KeepNewest>, Reply<Result<(), KeepFault>>),
    /// The port call `own_devices`.
    OwnDevices(Reply<Result<OwnDevices, DevicesFault>>),
    /// The port call `name_own_device`.
    NameOwnDevice(
        OwnDeviceId,
        Option<LocalNameText>,
        Reply<Result<(), DeviceNameFault>>,
    ),
    /// A port call about the own account.
    Own(OwnCommand),
    /// The port call `contact_profile`.
    ContactProfile(AccountKey, Reply<Result<Option<ProfileView>, ProfileFault>>),
    /// The port call `known_names`.
    KnownNames(Reply<Arc<KnownNames>>),
    /// The port call `stored_requests`.
    StoredRequests(Reply<StoredRequests>),
    /// The port call `delete_profile`.
    DeleteProfile(SecretText, Reply<Result<(), DeletionFault>>),
    /// A port call on the message requests.
    Requests(RequestsCommand),
    /// The port call `lock`: stop everything and close the account, and keep
    /// the runtime for the next account.
    Lock(Reply<()>),
    /// The window closes: stop everything and close the account.
    Quit,
}

/// The port calls on a conversation: its messages and the sends.
pub(super) enum TalkCommand {
    /// The port call `page`.
    Page(
        AccountKey,
        Option<HistoryPosition>,
        Reply<Result<HistorySlice, HistoryFault>>,
    ),
    /// The port call `send`.
    Send(talk::Typed, Reply<Result<talk::Stored, StoreFault>>),
    /// The port call `send_unsent`.
    SendUnsent(AccountKey, RowKey, Reply<Result<SendOutcome, SendFault>>),
    /// The port call `send_again`.
    SendAgain(
        AccountKey,
        MessageText,
        Reply<Result<SendOutcome, SendFault>>,
    ),
    /// The port call `delete_unsent`.
    DeleteUnsent(RowKey, Reply<Result<(), DeleteUnsentFault>>),
    /// The port call `delivery`.
    Delivery(AccountKey, Vec<RowKey>, Reply<Vec<(RowKey, Told)>>),
    /// The port call `mark_shown`.
    MarkShown(AccountKey, RowKey, Reply<Result<(), ShownFault>>),
}

/// One port call about the own account: its person, the node it keeps, its
/// profile, its username, the paper copy of its seed and its password.
pub(super) enum OwnCommand {
    /// The port call `own_person`.
    Person(Reply<Option<Me>>),
    /// The port call `kept_node`.
    KeptNode(Reply<Result<Option<SavedNode>, NodeRefusal>>),
    /// The port call `keep_node`.
    KeepNode(ReachedNode, Reply<Result<(), NodeRefusal>>),
    /// The port call `account_at`.
    AccountAt(ReachedNode, Reply<AccountAt>),
    /// The port call `own_profile`.
    OwnProfile(Reply<Result<Option<ProfileView>, ProfileFault>>),
    /// The port call `publish_profile`.
    PublishProfile(ProfileEntry, Reply<Result<ProfileView, ProfileFault>>),
    /// The port call `own_username`.
    OwnUsername(Reply<Result<Option<OwnName>, UsernameFault>>),
    /// The port call `write_username`.
    WriteUsername(UsernameWrite, Reply<Written>),
    /// The port call `check_paper_copy`.
    CheckPaper(SecretText, Reply<Result<PaperCopy, PaperFault>>),
    /// The port call `change_password`.
    ChangePassword(ChangeEntry, Reply<Result<PasswordChanged, ChangeFault>>),
}

/// The port calls on the devices of a contact.
pub(super) enum ContactDevicesCommand {
    /// The port call `contact_devices`.
    List(AccountKey, Reply<Result<Vec<DeviceLine>, DeviceLinesFault>>),
    /// The port call `end_contact_devices`.
    End(DeviceLineId, Reply<Result<(), NotEnded>>),
}

/// The port calls on the message requests.
pub(super) enum RequestsCommand {
    /// The port call `requests`.
    List(Reply<Result<RequestList, ListFault>>),
    /// The port call `accept_request`.
    Accept(RequestKey, Reply<Result<Accepted, AcceptFault>>),
    /// The port call `delete_request`.
    Delete(RequestKey, Reply<Result<(), RequestDeleteFault>>),
    /// The port call `delete_requests`.
    DeleteMany(
        RequestSet,
        Reply<Result<RequestsDeleted, RequestDeleteFault>>,
    ),
    /// The port call `request_texts`.
    Texts(RequestKey, Reply<Result<RequestTexts, TextsFault>>),
    /// The port call `refuses_strangers`.
    RefusesStrangers(Reply<Result<bool, StrangersFault>>),
    /// The port call `set_refuse_strangers`.
    SetRefuseStrangers(bool, Reply<Result<(), StrangersFault>>),
}

impl ChatCommand {
    /// The account an `Adopt` carries, for a command that could not be sent.
    pub(super) fn into_handle(self) -> Option<Handle> {
        match self {
            Self::Adopt { handle, .. } => Some(handle),
            Self::Start(_)
            | Self::Contacts(..)
            | Self::Chats(..)
            | Self::OwnCard(_)
            | Self::Search(..)
            | Self::AddFound(..)
            | Self::ReadCard(..)
            | Self::AddCard(..)
            | Self::LeaveAdd(_)
            | Self::SafetyNumber(..)
            | Self::Verify(..)
            | Self::Talk(_)
            | Self::DeleteHistory(..)
            | Self::DeleteContact(..)
            | Self::ContactDevices(_)
            | Self::SetAlias(..)
            | Self::ClearAlias(..)
            | Self::HistorySpace(_)
            | Self::SetKeep(..)
            | Self::OwnDevices(_)
            | Self::NameOwnDevice(..)
            | Self::Own(_)
            | Self::ContactProfile(..)
            | Self::KnownNames(_)
            | Self::StoredRequests(_)
            | Self::DeleteProfile(..)
            | Self::Requests(_)
            | Self::Lock(_)
            | Self::Quit => None,
        }
    }
}

/// Runs the runtime on this thread until the quit. The commands of the person
/// are counted in `running`, and a paper copy that matched goes to
/// `pasted_seed`.
pub(super) fn run(
    runtime: &Runtime,
    commands: UnboundedReceiver<ChatCommand>,
    events: UnboundedSender<ChatEvent>,
    library: LibrarySettings,
    running: Commands,
    pasted_seed: Option<Box<dyn PastedSeed>>,
) {
    let shared = Shared::new(events, library);
    {
        let mut state = shared.borrow_mut();
        state.commands = running;
        state.pasted_seed = pasted_seed;
    }
    let local = LocalSet::new();
    local.block_on(runtime, serve(commands, shared));
}

/// Serves commands until the quit, then shuts down.
async fn serve(mut commands: UnboundedReceiver<ChatCommand>, shared: SharedState) {
    while let Some(command) = commands.recv().await {
        if serve_one(&shared, command).await == Served::Quit {
            break;
        }
    }
    shut_down(&shared).await;
    // An account handed over after the quit was sent is closed too: no
    // command is dropped with an open account in it.
    commands.close();
    while let Ok(command) = commands.try_recv() {
        if let Some(handle) = command.into_handle() {
            let _ = handle.close().await;
        }
    }
}

/// What the loop does after a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Served {
    /// Reads the next command.
    Next,
    /// Stops.
    Quit,
}

/// Serves `command`: the handover of the account here, a port call in a task
/// of its own.
pub(super) async fn serve_one(shared: &SharedState, command: ChatCommand) -> Served {
    match command {
        ChatCommand::Adopt {
            handle,
            node,
            own,
            done,
        } => adopt(shared, handle, node, own, done).await,
        ChatCommand::Quit => return Served::Quit,
        ChatCommand::Lock(reply) => lock(shared, reply).await,
        ChatCommand::Start(reply) => {
            spawn(
                shared,
                reply,
                |state| async move { open::start(&state).await },
            );
        }
        ChatCommand::Contacts(after, at_least, reply) => spawn(shared, reply, |state| async move {
            list::contacts(&state, after, at_least).await
        }),
        ChatCommand::Chats(after, at_least, reply) => spawn(shared, reply, |state| async move {
            chats::chats(&state, after, at_least).await
        }),
        ChatCommand::OwnCard(reply) => spawn(shared, reply, |state| async move {
            adding::own_card(&state).await
        }),
        ChatCommand::Search(typed, reply) => spawn(shared, reply, |state| async move {
            adding::search(&state, &typed).await
        }),
        ChatCommand::AddFound(key, reply) => {
            spawn_answering(shared, reply, |state, answer| async move {
                adding::add_found(&state, key, answer).await;
            });
        }
        ChatCommand::ReadCard(pasted, reply) => {
            let _ = reply.send(adding::read_card(shared, &pasted));
        }
        ChatCommand::AddCard(key, reply) => {
            spawn_answering(shared, reply, |state, answer| async move {
                adding::add_card(&state, key, answer).await;
            });
        }
        ChatCommand::LeaveAdd(reply) => {
            adding::leave(shared);
            let _ = reply.send(());
        }
        ChatCommand::SafetyNumber(key, reply) => spawn(shared, reply, |state| async move {
            trust::safety_number(&state, key).await
        }),
        ChatCommand::Verify(key, typed, reply) => spawn(shared, reply, |state| async move {
            trust::verify(&state, key, &typed).await
        }),
        ChatCommand::Talk(command) => serve_talk(shared, command),
        ChatCommand::DeleteHistory(key, reply) => spawn(shared, reply, |state| async move {
            space::delete_history(&state, key).await
        }),
        ChatCommand::DeleteContact(key, reply) => spawn(shared, reply, |state| async move {
            removal::delete_contact(&state, key).await
        }),
        ChatCommand::ContactDevices(command) => serve_contact_devices(shared, command),
        ChatCommand::SetAlias(key, name, reply) => spawn(shared, reply, |state| async move {
            naming::set_alias(&state, key, &name).await
        }),
        ChatCommand::ClearAlias(key, reply) => spawn(shared, reply, |state| async move {
            naming::clear_alias(&state, key).await
        }),
        ChatCommand::HistorySpace(reply) => spawn(shared, reply, |state| async move {
            space::history_space(&state).await
        }),
        ChatCommand::SetKeep(keep, reply) => spawn(shared, reply, |state| async move {
            space::set_keep(&state, keep).await
        }),
        ChatCommand::OwnDevices(reply) => spawn(shared, reply, |state| async move {
            devices::own_devices(&state).await
        }),
        ChatCommand::NameOwnDevice(device, name, reply) => {
            spawn(shared, reply, |state| async move {
                devices::name_own_device(&state, device, name.as_ref()).await
            });
        }
        ChatCommand::Own(command) => serve_own(shared, command),
        ChatCommand::ContactProfile(key, reply) => spawn(shared, reply, |state| async move {
            profile::contact_profile(&state, key).await
        }),
        ChatCommand::KnownNames(reply) => spawn(shared, reply, |state| async move {
            alike::known_names(&state).await
        }),
        ChatCommand::StoredRequests(reply) => spawn(shared, reply, |state| async move {
            stored::requests(&state).await
        }),
        ChatCommand::DeleteProfile(password, reply) => {
            let _ = reply.send(deletion::delete_profile(shared, password).await);
        }
        ChatCommand::Requests(command) => serve_requests(shared, command),
    }
    Served::Next
}

/// Serves `command`, a port call on a conversation, in a task of its own. The text
/// of a send is given to the account library here, before its task begins.
fn serve_talk(shared: &SharedState, command: TalkCommand) {
    match command {
        TalkCommand::Page(key, older, reply) => spawn(shared, reply, |state| async move {
            talk::page(&state, key, older).await
        }),
        TalkCommand::Send(typed, reply) => {
            let key = typed.key;
            talk::send(shared, typed, reply, move |state, row| async move {
                talk::send_unsent(&state, key, row).await
            });
        }
        TalkCommand::SendUnsent(key, row, reply) => spawn(shared, reply, |state| async move {
            talk::send_unsent(&state, key, row).await
        }),
        TalkCommand::SendAgain(key, text, reply) => spawn(shared, reply, |state| async move {
            talk::send_again(&state, key, text).await
        }),
        TalkCommand::DeleteUnsent(row, reply) => spawn(shared, reply, |state| async move {
            talk::delete_unsent(&state, row).await
        }),
        TalkCommand::Delivery(key, rows, reply) => spawn(shared, reply, |state| async move {
            delivery::delivery(&state, key, rows).await
        }),
        TalkCommand::MarkShown(key, row, reply) => spawn(shared, reply, |state| async move {
            talk::mark_shown(&state, key, row).await
        }),
    }
}

/// Serves `command`, a port call about the own account, in a task of its own.
fn serve_own(shared: &SharedState, command: OwnCommand) {
    match command {
        OwnCommand::Person(reply) => spawn(shared, reply, |state| async move {
            stored::own_person(&state).await
        }),
        OwnCommand::KeptNode(reply) => spawn(shared, reply, |state| async move {
            own_node::kept_node(&state).await
        }),
        OwnCommand::KeepNode(node, reply) => spawn(shared, reply, |state| async move {
            own_node::keep_node(&state, &node).await
        }),
        OwnCommand::AccountAt(node, reply) => {
            spawn_beside(shared, reply, |state| async move {
                account_at::account_at(&state, &node).await
            });
        }
        OwnCommand::OwnProfile(reply) => spawn(shared, reply, |state| async move {
            profile::own_profile(&state).await
        }),
        OwnCommand::PublishProfile(entry, reply) => spawn(shared, reply, |state| async move {
            let answer = profile::publish_profile(&state, &entry).await;
            let _ = stored::own_person(&state).await;
            answer
        }),
        OwnCommand::OwnUsername(reply) => spawn(shared, reply, |state| async move {
            username::own_username(&state).await
        }),
        OwnCommand::WriteUsername(write, reply) => spawn(shared, reply, |state| async move {
            let written = username::write_username(&state, &write).await;
            let _ = stored::own_person(&state).await;
            written
        }),
        OwnCommand::CheckPaper(typed, reply) => spawn(shared, reply, |state| async move {
            paper::check_paper_copy(&state, typed).await
        }),
        OwnCommand::ChangePassword(entry, reply) => spawn(shared, reply, |state| async move {
            password::change_password(&state, entry).await
        }),
    }
}

/// Serves `command` in a task of its own.
fn serve_contact_devices(shared: &SharedState, command: ContactDevicesCommand) {
    match command {
        ContactDevicesCommand::List(key, reply) => spawn(shared, reply, |state| async move {
            contact_devices::contact_devices(&state, key).await
        }),
        ContactDevicesCommand::End(line, reply) => spawn(shared, reply, |state| async move {
            contact_devices::end_contact_devices(&state, line).await
        }),
    }
}

/// Serves a port call on the message requests, in a task of its own.
pub(super) fn serve_requests(shared: &SharedState, command: RequestsCommand) {
    match command {
        RequestsCommand::List(reply) => spawn(shared, reply, |state| async move {
            requests::requests(&state).await
        }),
        RequestsCommand::Accept(request, reply) => {
            spawn_answering(shared, reply, |state, answer| async move {
                requests::accept(&state, request, answer).await;
            });
        }
        RequestsCommand::Delete(request, reply) => spawn(shared, reply, |state| async move {
            requests::delete(&state, request).await
        }),
        RequestsCommand::DeleteMany(asked, reply) => spawn(shared, reply, |state| async move {
            requests::delete_many(&state, asked).await
        }),
        RequestsCommand::Texts(request, reply) => spawn(shared, reply, |state| async move {
            requests::texts(&state, request).await
        }),
        RequestsCommand::RefusesStrangers(reply) => spawn(shared, reply, |state| async move {
            requests::refuses_strangers(&state).await
        }),
        RequestsCommand::SetRefuseStrangers(on, reply) => {
            spawn(shared, reply, |state| async move {
                requests::set_refuse_strangers(&state, on).await
            });
        }
    }
}

/// The answer of a command of the person that runs. The command is counted
/// until it is sent, or dropped.
pub(super) struct Answer<T> {
    /// Where the answer goes.
    reply: Reply<T>,
    /// The count of the command.
    running: Running,
}

impl<T> Answer<T> {
    /// Sends `value`. An answer nobody waits for is dropped. What the task does
    /// after it is work of the app, not of the person.
    pub(super) fn send(self, value: T) {
        let _ = self.reply.send(value);
        drop(self.running);
    }
}

/// Runs `work`, a command of the person, in a task of its own, tracked for the
/// quit, and sends its answer to `reply`. The command is counted from now to its
/// end, so no quiet read of the inbox holds it up.
pub(super) fn spawn<A, T, F>(
    shared: &SharedState<A>,
    reply: Reply<T>,
    work: impl FnOnce(SharedState<A>) -> F,
) where
    A: Account,
    T: 'static,
    F: Future<Output = T> + 'static,
{
    spawn_answering(shared, reply, |state, answer| {
        let work = work(state);
        async move { answer.send(work.await) }
    });
}

/// As [`spawn`], for a command that goes on after its answer: `work` sends the
/// answer itself. The task is tracked to its end, so a lock and the quit stop
/// what follows the answer too.
pub(super) fn spawn_answering<A, T, F>(
    shared: &SharedState<A>,
    reply: Reply<T>,
    work: impl FnOnce(SharedState<A>, Answer<T>) -> F,
) where
    A: Account,
    F: Future<Output = ()> + 'static,
{
    let running = shared.borrow().commands.begin();
    let work = work(std::rc::Rc::clone(shared), Answer { reply, running });
    let task = spawn_local(work);
    shared.borrow_mut().track(task);
}

/// As [`spawn`], for work that waits for nodes beside the library: it is not
/// counted, so the quiet reads of the inbox go on, and it ends when nobody waits
/// for the answer any more.
fn spawn_beside<A, T, F>(
    shared: &SharedState<A>,
    mut reply: Reply<T>,
    work: impl FnOnce(SharedState<A>) -> F,
) where
    A: Account,
    T: 'static,
    F: Future<Output = T> + 'static,
{
    let work = work(std::rc::Rc::clone(shared));
    let task = spawn_local(async move {
        let answer = tokio::select! {
            answer = work => answer,
            () = reply.closed() => return,
        };
        let _ = reply.send(answer);
    });
    shared.borrow_mut().track(task);
}

/// Takes the account `own` that the first run hands over. A runtime
/// that holds one already gives the new one back. An answer nobody waits for
/// any more leaves no account behind: one given back is closed here.
async fn adopt(
    shared: &SharedState,
    handle: Handle,
    node: Option<String>,
    own: Own,
    done: oneshot::Sender<Result<(), Handle>>,
) {
    let answer = {
        let mut state = shared.borrow_mut();
        if state.session.is_some() {
            Err(handle)
        } else {
            let wake = handle.contact_device_notice_wake();
            let told = contact_devices::tell_changes(wake, state.events.clone());
            let id = own.id;
            let mut session = ChatSession::new(handle, node, own);
            session.names.own_account(&id);
            state.session = Some(session);
            // From here and not from the start: an account with no node has
            // such changes too.
            state.track(spawn_local(told));
            Ok(())
        }
    };
    if let Err(Err(handle)) = done.send(answer) {
        let _ = handle.close().await;
    }
}

/// Closes the account and answers `reply`. An answer nobody waits for needs no
/// more: the account is closed.
async fn lock(shared: &SharedState, reply: Reply<()>) {
    shut_down(shared).await;
    let _ = reply.send(());
}

/// Stops every task, then closes the account. The re-check ends with it.
pub(super) async fn shut_down<A: Account>(shared: &SharedState<A>) {
    let tasks = std::mem::take(&mut shared.borrow_mut().tasks);
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        // An aborted task ends with a cancel; one that ended by itself is
        // fine too.
        let _ = task.await;
    }
    let session = shared.borrow_mut().session.take();
    if let Some(session) = session {
        // The close fails only when the owner thread ended by a panic; the
        // account is closed either way.
        let _ = session.handle.close().await;
    }
}
