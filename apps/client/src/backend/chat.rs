// SPDX-License-Identifier: AGPL-3.0-only
//! The chat port, served by the account library.
//!
//! [`SdkChatBackend`] has two halves. The UI half is this type: it sends each
//! call as a `ChatCommand` to the runtime thread and hands back a future of
//! the answer, and it reads the events of the runtime. The other half is the
//! runtime thread (`thread`): a `current_thread` runtime of its own, which
//! holds the open account once the first run handed it over ([`ChatInbox`]).
//!
//! The account never crosses the port: the first-run worker moves it to the
//! runtime thread, and the UI sees only client types.
//!
//! Dropping the backend is the quit: it tells the runtime to stop, and waits
//! until the thread has stopped its tasks and closed the account. The window
//! drops the page, and with it this backend, when it closes.

mod account;
mod account_at;
mod adding;
mod alike;
mod calls;
mod chats;
mod commands;
mod contact_devices;
mod deletion;
mod delivery;
mod devices;
mod inbox;
mod list;
mod mapping;
mod naming;
mod open;
mod own_node;
mod paper;
mod password;
mod profile;
mod removal;
mod reopen;
mod requests;
pub(super) mod reserved;
mod retry;
mod session;
mod space;
mod stored;
mod talk;
mod thread;
mod tick;
mod timing;
mod trust;
pub(super) mod username;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use pigeon_sdk::Handle;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

use self::reserved::Own;
use super::sdk_first_run::{BackendStartError, Joined};
use super::settings::LibrarySettings;
use crate::port::account_at::AccountAt;
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, AddAnswer, AddFault, AliasFault, CardFault, CardFound,
    CardText, ChatEvent, ChatPage, ContactDevicesPort, ContactPage, ContactsCursor, ContactsPort,
    DeleteFault, DeleteUnsentFault, DeviceLine, DeviceLineId, DeviceLinesFault, FindFault, Found,
    HistoryFault, HistoryPort, HistoryPosition, HistorySlice, KnownNames, ListFault, LocalNameText,
    Me, MessageText, NotEnded, NumberFault, PasteFault, PastedCard, PortFuture, RequestDeleteFault,
    RequestKey, RequestList, RequestSet, RequestTexts, RequestsDeleted, RequestsPort, RowKey,
    SafetyNumber, SearchText, SendFault, SendOutcome, SessionPort, ShownFault, StartFault,
    StartReport, StoreFault, StoredPort, StoredRequests, StoredText, StrangersFault, TalkPort,
    TextsFault, Told, Trust, TypedNumber,
};
use crate::port::deletion::{DeletionEnd, DeletionFault};
use crate::port::devices::{DeviceNameFault, DevicesFault, OwnDeviceId, OwnDevices};
use crate::port::first_run::{NodeRefusal, ReachedNode, SavedNode};
use crate::port::paper::{PaperCopy, PaperFault};
use crate::port::password::{ChangeFault, PasswordChanged};
use crate::port::pasted_seed::{PastedCopy, PastedSeed};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};
use crate::port::username::{OwnName, UsernameFault, UsernameWrite, Written};
use crate::secret::{ChangeEntry, SecretText};
use thread::{ChatCommand, ContactDevicesCommand, OwnCommand, RequestsCommand, TalkCommand};

pub(super) use commands::Commands;
pub(super) use session::key_of;
pub(super) use timing::BUSY_PAUSE;

/// The name of the chat runtime thread.
const THREAD_NAME: &str = "pigeon-chat";

/// The way from the first-run worker to the chat runtime: the one door
/// through which the open account goes over.
pub struct ChatInbox {
    /// The way to the runtime.
    commands: UnboundedSender<ChatCommand>,
    /// The commands of the person that the runtime runs now.
    running: Commands,
}

impl ChatInbox {
    /// The count of the commands of the person, which end a quiet read of the
    /// inbox: for the calls of the person that go to the account and not
    /// through the runtime.
    pub(super) fn running(&self) -> Commands {
        self.running.clone()
    }

    /// Whether the runtime is gone: it closed its account, or ended without
    /// that.
    pub(super) fn has_ended(&self) -> bool {
        self.commands.is_closed()
    }

    /// Hands `handle`, the account `own` open on `node`, to the
    /// runtime; without a node the account is read only. The answer arrives
    /// once the runtime holds it, or gives the handle back.
    ///
    /// # Errors
    /// The handle, when the runtime is gone.
    pub(super) fn adopt(
        &self,
        handle: Handle,
        node: Option<String>,
        own: Own,
    ) -> Result<oneshot::Receiver<Result<(), Handle>>, Option<Handle>> {
        let (done, answer) = oneshot::channel();
        self.commands
            .send(ChatCommand::Adopt {
                handle,
                node,
                own,
                done,
            })
            .map(|()| answer)
            .map_err(|mpsc::error::SendError(command)| command.into_handle())
    }
}

#[cfg(test)]
impl ChatInbox {
    /// The way to a runtime that ends with the account it is given: right after
    /// it `took` the account, or before it answered.
    pub(super) fn of_a_runtime_that_ends(took: bool) -> Self {
        let (commands, mut queue) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            let command = queue.blocking_recv();
            // It is gone before anyone hears of it.
            drop(queue);
            if let Some(ChatCommand::Adopt { handle, done, .. }) = command {
                drop(handle);
                if took {
                    let _ = done.send(Ok(()));
                }
            }
        });
        Self {
            commands,
            running: Commands::default(),
        }
    }
}

/// The real backend of the chat port.
pub struct SdkChatBackend {
    /// The way to the runtime.
    commands: UnboundedSender<ChatCommand>,
    /// The events of the runtime. One caller reads them; the borrow lasts one
    /// poll.
    events: Rc<RefCell<UnboundedReceiver<ChatEvent>>>,
    /// Sends the quit when it drops. Declared before `thread`: fields drop in
    /// this order, so the runtime is told to stop before its thread is joined.
    quit: QuitOnDrop,
    /// The runtime thread. Dropping it waits until the thread has ended.
    thread: Joined,
    /// What the runtime does with a pasted copy of a seed that matched.
    pasted_copy: PastedCopy,
}

/// Tells the runtime to stop when it drops. The first-run worker holds a
/// sender too, so a closed channel alone would not stop the runtime.
struct QuitOnDrop(UnboundedSender<ChatCommand>);

impl Drop for QuitOnDrop {
    fn drop(&mut self) {
        // A runtime that is gone has nothing to stop.
        let _ = self.0.send(ChatCommand::Quit);
    }
}

/// Starts the runtime thread, which uses the page size of the history and the
/// re-check bounds of `library`, and hands a paper copy that matched to
/// `pasted_seed`. It holds no account until the first run hands one over
/// through the [`ChatInbox`].
///
/// # Errors
/// [`BackendStartError`] when the runtime or the thread cannot start.
pub(super) fn start(
    library: LibrarySettings,
    pasted_seed: Option<Box<dyn PastedSeed>>,
) -> Result<(SdkChatBackend, ChatInbox), BackendStartError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(BackendStartError::ChatRuntime)?;
    let (commands, queue) = mpsc::unbounded_channel();
    let (events_out, events_in) = mpsc::unbounded_channel();
    let running = Commands::default();
    let counted = running.clone();
    let pasted_copy = PastedCopy::of(pasted_seed.as_deref());
    let thread = std::thread::Builder::new()
        .name(THREAD_NAME.to_owned())
        .spawn(move || thread::run(&runtime, queue, events_out, library, counted, pasted_seed))
        .map_err(BackendStartError::ChatThread)?;
    let backend = SdkChatBackend {
        commands: commands.clone(),
        events: Rc::new(RefCell::new(events_in)),
        quit: QuitOnDrop(commands.clone()),
        thread: Joined(Some(thread)),
        pasted_copy,
    };
    Ok((backend, ChatInbox { commands, running }))
}

impl SdkChatBackend {
    /// Ends the runtime and waits until its thread is gone: every task is
    /// stopped and an account it holds is closed, so the lock of the profile
    /// is free. Dropping the backend does the same, in the same order.
    pub fn shut_down(self) {
        let Self {
            commands,
            events,
            quit,
            thread,
            pasted_copy: _,
        } = self;
        drop(commands);
        drop(events);
        drop(quit);
        // Waits until the thread has ended.
        drop(thread);
    }

    /// Sends the command `build` makes around a reply channel and gives the
    /// future of the answer; `lost` when the runtime is gone.
    fn ask<T: 'static>(
        &self,
        build: impl FnOnce(oneshot::Sender<T>) -> ChatCommand,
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
}

impl SessionPort for SdkChatBackend {
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>> {
        self.ask(ChatCommand::Start, Err(StartFault::Closed))
    }

    fn next_event(&self) -> PortFuture<Option<ChatEvent>> {
        let events = Rc::clone(&self.events);
        Box::pin(std::future::poll_fn(move |context| {
            events.borrow_mut().poll_recv(context)
        }))
    }

    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>> {
        self.ask(ChatCommand::OwnCard, Err(CardFault::Closed))
    }

    fn own_devices(&self) -> PortFuture<Result<OwnDevices, DevicesFault>> {
        self.ask(ChatCommand::OwnDevices, Err(DevicesFault::Closed))
    }

    fn name_own_device(
        &self,
        device: OwnDeviceId,
        name: Option<LocalNameText>,
    ) -> PortFuture<Result<(), DeviceNameFault>> {
        self.ask(
            |reply| ChatCommand::NameOwnDevice(device, name, reply),
            Err(DeviceNameFault::Closed),
        )
    }

    fn kept_node(&self) -> PortFuture<Result<Option<SavedNode>, NodeRefusal>> {
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::KeptNode(reply)),
            Err(NodeRefusal::Malformed),
        )
    }

    fn keep_node(&self, node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>> {
        let node = node.clone();
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::KeepNode(node, reply)),
            Err(NodeRefusal::NotSaved),
        )
    }

    fn account_at(&self, node: &ReachedNode) -> PortFuture<AccountAt> {
        let node = node.clone();
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::AccountAt(node, reply)),
            AccountAt::NotChecked,
        )
    }

    fn own_profile(&self) -> PortFuture<Result<Option<ProfileView>, ProfileFault>> {
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::OwnProfile(reply)),
            Err(ProfileFault::Closed),
        )
    }

    fn publish_profile(
        &self,
        entry: &ProfileEntry,
    ) -> PortFuture<Result<ProfileView, ProfileFault>> {
        let entry = entry.clone();
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::PublishProfile(entry, reply)),
            Err(ProfileFault::Closed),
        )
    }

    fn own_username(&self) -> PortFuture<Result<Option<OwnName>, UsernameFault>> {
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::OwnUsername(reply)),
            Err(UsernameFault::Closed),
        )
    }

    fn write_username(&self, write: &UsernameWrite) -> PortFuture<Written> {
        let write = write.clone();
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::WriteUsername(write, reply)),
            Written::CLOSED,
        )
    }

    fn pasted_copy(&self) -> PastedCopy {
        self.pasted_copy
    }

    fn check_paper_copy(&self, typed: SecretText) -> PortFuture<Result<PaperCopy, PaperFault>> {
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::CheckPaper(typed, reply)),
            Err(PaperFault::Closed),
        )
    }

    fn change_password(
        &self,
        entry: ChangeEntry,
    ) -> PortFuture<Result<PasswordChanged, ChangeFault>> {
        self.ask(
            |reply| ChatCommand::Own(OwnCommand::ChangePassword(entry, reply)),
            Err(ChangeFault::Closed),
        )
    }

    fn lock(&self) -> PortFuture<()> {
        let events = Rc::clone(&self.events);
        let locked = self.ask(ChatCommand::Lock, ());
        Box::pin(async move {
            locked.await;
            // Every event of the closed account was sent before the answer.
            drop_queued(&events);
        })
    }
}

impl ContactsPort for SdkChatBackend {
    fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>> {
        self.ask(
            |reply| ChatCommand::Contacts(after, at_least, reply),
            Err(ListFault::Closed),
        )
    }

    fn chats(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ChatPage, ListFault>> {
        self.ask(
            |reply| ChatCommand::Chats(after, at_least, reply),
            Err(ListFault::Closed),
        )
    }

    fn search(&self, typed: &SearchText) -> PortFuture<Result<Vec<Found>, FindFault>> {
        let typed = typed.clone();
        self.ask(
            |reply| ChatCommand::Search(typed, reply),
            Err(FindFault::Closed),
        )
    }

    fn add_found(&self, account: AccountKey) -> PortFuture<Result<AddAnswer, AddFault>> {
        self.ask(
            |reply| ChatCommand::AddFound(account, reply),
            Err(AddFault::Closed),
        )
    }

    fn read_card(&self, pasted: &PastedCard) -> PortFuture<Result<CardFound, PasteFault>> {
        let pasted = pasted.clone();
        self.ask(
            |reply| ChatCommand::ReadCard(pasted, reply),
            Err(PasteFault::Closed),
        )
    }

    fn add_card(&self, account: AccountKey) -> PortFuture<Result<AddAnswer, AddFault>> {
        self.ask(
            |reply| ChatCommand::AddCard(account, reply),
            Err(AddFault::Closed),
        )
    }

    fn leave_add(&self) -> PortFuture<()> {
        self.ask(ChatCommand::LeaveAdd, ())
    }

    fn safety_number(&self, account: AccountKey) -> PortFuture<Result<SafetyNumber, NumberFault>> {
        self.ask(
            |reply| ChatCommand::SafetyNumber(account, reply),
            Err(NumberFault::Closed),
        )
    }

    fn verify(
        &self,
        account: AccountKey,
        typed: &TypedNumber,
    ) -> PortFuture<Result<Trust, NumberFault>> {
        let typed = typed.clone();
        self.ask(
            |reply| ChatCommand::Verify(account, typed, reply),
            Err(NumberFault::Closed),
        )
    }

    fn delete_contact(&self, account: AccountKey) -> PortFuture<Result<(), DeleteFault>> {
        self.ask(
            |reply| ChatCommand::DeleteContact(account, reply),
            Err(DeleteFault::Closed),
        )
    }

    fn set_alias(
        &self,
        account: AccountKey,
        name: &LocalNameText,
    ) -> PortFuture<Result<(), AliasFault>> {
        let name = name.clone();
        self.ask(
            |reply| ChatCommand::SetAlias(account, name, reply),
            Err(AliasFault::Closed),
        )
    }

    fn clear_alias(&self, account: AccountKey) -> PortFuture<Result<(), AliasFault>> {
        self.ask(
            |reply| ChatCommand::ClearAlias(account, reply),
            Err(AliasFault::Closed),
        )
    }

    fn contact_profile(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Option<ProfileView>, ProfileFault>> {
        self.ask(
            |reply| ChatCommand::ContactProfile(account, reply),
            Err(ProfileFault::Closed),
        )
    }
}

impl ContactDevicesPort for SdkChatBackend {
    fn contact_devices(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Vec<DeviceLine>, DeviceLinesFault>> {
        self.ask(
            |reply| ChatCommand::ContactDevices(ContactDevicesCommand::List(account, reply)),
            Err(DeviceLinesFault::Closed),
        )
    }

    fn end_contact_devices(&self, line: DeviceLineId) -> PortFuture<Result<(), NotEnded>> {
        self.ask(
            |reply| ChatCommand::ContactDevices(ContactDevicesCommand::End(line, reply)),
            Err(NotEnded),
        )
    }
}

impl RequestsPort for SdkChatBackend {
    fn requests(&self) -> PortFuture<Result<RequestList, ListFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::List(reply)),
            Err(ListFault::Closed),
        )
    }

    fn accept_request(&self, request: RequestKey) -> PortFuture<Result<Accepted, AcceptFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::Accept(request, reply)),
            Err(AcceptFault::Closed),
        )
    }

    fn delete_request(&self, request: RequestKey) -> PortFuture<Result<(), RequestDeleteFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::Delete(request, reply)),
            Err(RequestDeleteFault::Closed),
        )
    }

    fn delete_requests(
        &self,
        requests: RequestSet,
    ) -> PortFuture<Result<RequestsDeleted, RequestDeleteFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::DeleteMany(requests, reply)),
            Err(RequestDeleteFault::Closed),
        )
    }

    fn request_texts(&self, request: RequestKey) -> PortFuture<Result<RequestTexts, TextsFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::Texts(request, reply)),
            Err(TextsFault::Closed),
        )
    }

    fn refuses_strangers(&self) -> PortFuture<Result<bool, StrangersFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::RefusesStrangers(reply)),
            Err(StrangersFault::Closed),
        )
    }

    fn set_refuse_strangers(&self, on: bool) -> PortFuture<Result<(), StrangersFault>> {
        self.ask(
            |reply| ChatCommand::Requests(RequestsCommand::SetRefuseStrangers(on, reply)),
            Err(StrangersFault::Closed),
        )
    }
}

impl TalkPort for SdkChatBackend {
    fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>> {
        self.ask(
            |reply| ChatCommand::Talk(TalkCommand::Page(account, older, reply)),
            Err(HistoryFault::Closed),
        )
    }

    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
        replaces: Option<RowKey>,
    ) -> PortFuture<Result<StoredText, StoreFault>> {
        let typed = talk::Typed {
            key: account,
            text,
            replaces,
        };
        let stored = self.ask(
            |reply| ChatCommand::Talk(TalkCommand::Send(typed, reply)),
            Err(StoreFault::Refused(SendFault::Closed)),
        );
        Box::pin(async move {
            let talk::Stored { row, sent } = stored.await?;
            let sent = async move { sent.await.unwrap_or(Err(SendFault::Closed)) };
            Ok(StoredText {
                row,
                sent: Box::pin(sent),
            })
        })
    }

    fn send_unsent(
        &self,
        account: AccountKey,
        row: RowKey,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        self.ask(
            |reply| ChatCommand::Talk(TalkCommand::SendUnsent(account, row, reply)),
            Err(SendFault::Closed),
        )
    }

    fn send_again(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        self.ask(
            |reply| ChatCommand::Talk(TalkCommand::SendAgain(account, text, reply)),
            Err(SendFault::Closed),
        )
    }

    fn delete_unsent(&self, row: RowKey) -> PortFuture<Result<(), DeleteUnsentFault>> {
        self.ask(
            |reply| ChatCommand::Talk(TalkCommand::DeleteUnsent(row, reply)),
            Err(DeleteUnsentFault::Failed),
        )
    }

    fn delivery(&self, account: AccountKey, rows: Vec<RowKey>) -> PortFuture<Vec<(RowKey, Told)>> {
        self.ask(
            |reply| ChatCommand::Talk(TalkCommand::Delivery(account, rows, reply)),
            Vec::new(),
        )
    }

    fn mark_shown(&self, account: AccountKey, row: RowKey) -> PortFuture<Result<(), ShownFault>> {
        self.ask(
            |reply| ChatCommand::Talk(TalkCommand::MarkShown(account, row, reply)),
            Err(ShownFault::Unclassified),
        )
    }

    fn pause(&self, time: Duration) -> PortFuture<()> {
        Box::pin(async move { tokio::time::sleep(time).await })
    }
}

impl HistoryPort for SdkChatBackend {
    fn delete_history(&self, account: AccountKey) -> PortFuture<Result<(), ClearFault>> {
        self.ask(
            |reply| ChatCommand::DeleteHistory(account, reply),
            Err(ClearFault::Closed),
        )
    }

    fn history_space(&self) -> PortFuture<Result<Space, SpaceFault>> {
        self.ask(ChatCommand::HistorySpace, Err(SpaceFault::Closed))
    }

    fn set_keep(&self, keep: Option<KeepNewest>) -> PortFuture<Result<(), KeepFault>> {
        self.ask(
            |reply| ChatCommand::SetKeep(keep, reply),
            Err(KeepFault::Closed),
        )
    }
}

impl StoredPort for SdkChatBackend {
    fn own_person(&self) -> PortFuture<Option<Me>> {
        self.ask(|reply| ChatCommand::Own(OwnCommand::Person(reply)), None)
    }

    fn known_names(&self) -> PortFuture<Arc<KnownNames>> {
        self.ask(ChatCommand::KnownNames, Arc::default())
    }

    fn stored_requests(&self) -> PortFuture<StoredRequests> {
        self.ask(ChatCommand::StoredRequests, StoredRequests::Perhaps)
    }

    fn delete_profile(&self, password: SecretText) -> PortFuture<Result<(), DeletionFault>> {
        let events = Rc::clone(&self.events);
        let deleted = self.ask(
            |reply| ChatCommand::DeleteProfile(password, reply),
            Err(DeletionFault::Ended(DeletionEnd::NotFinished)),
        );
        Box::pin(async move {
            let answer = deleted.await;
            if !matches!(answer, Err(DeletionFault::Refused(_))) {
                // Every event of the closed account was sent before the answer.
                drop_queued(&events);
            }
            answer
        })
    }
}

/// Drops the events nobody read: none of the account that was closed may
/// reach the account that is unlocked next.
fn drop_queued(events: &RefCell<UnboundedReceiver<ChatEvent>>) {
    while events.borrow_mut().try_recv().is_ok() {}
}

#[cfg(test)]
mod tests;
