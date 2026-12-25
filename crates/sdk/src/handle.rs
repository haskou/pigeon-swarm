// SPDX-License-Identifier: AGPL-3.0-only
//! An owned, `'static` handle on one profile for a front end that cannot borrow it (a Node.js
//! binding, a Dioxus client): [`Handle`] is `Send`, `Sync`, `Clone` and not generic.
//!
//! [`Profile`] is not `Sync` and a [`Messenger`](crate::Messenger) borrows it, so one dedicated
//! thread owns the profile, the messenger and every [`Receiver`](crate::Receiver) as locals and
//! serves a closed set of commands and a closed set of reads, each over a bounded queue of its own
//! (ADR 0028 section 2.9). The handle holds no key, offers no accessor to the profile and no closure
//! to run on it. Only types classed in `wire.rs` cross a queue, and message plaintext is classed
//! secret: it has no `Debug`, `Display` or `Serialize`.
//!
//! A call queues its command when it is made, not when its future is first polled; a full queue
//! answers [`HandleError::Busy`] and queues nothing. A read that asks no node has a queue of its own
//! and is answered also while a command waits for a node. It shows what the commands that answered
//! have stored; a command that has not answered yet may come after it, and the state of a message is
//! final only after its send answered. [`Handle::close`] has its own signal and never
//! waits behind the queue; dropping the last clone does the same without waiting for the end.

mod call;
mod classes;
mod command;
mod contact_calls;
mod contact_device_notices;
mod contact_list;
mod contact_names;
mod conversations;
mod deletion;
mod delivery;
mod error;
mod history;
mod interrupts;
mod lifecycle;
mod limits;
mod linking;
mod local_contact_name;
mod local_name_calls;
mod local_read;
mod message_requests;
mod new_password;
mod outbox;
mod own_device_notices;
mod owner;
mod paper_check_calls;
mod password_calls;
mod payload;
mod profile_calls;
mod receivers;
mod session;
mod shared;
mod target_calls;
#[cfg(test)]
mod tests;
mod trust_calls;
mod typed_number;
mod typed_seed;
mod typed_text;
mod unsent;
mod username_calls;
mod username_command;
mod username_status;
mod wire;

use std::{future::Future, sync::Arc, time::Duration};

use pigeon_crypto::clock::Clock;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

pub use self::contact_device_notices::ContactDeviceNoticeWake;
pub use self::contact_list::{
    ContactAddedBy, ContactHasWritten, ContactListCursor, ContactListPage, ContactRow,
    ContactTrustState, draws_nothing,
};
pub use self::contact_names::{ContactNameChange, ContactNameChanges, ContactNames};
pub use self::conversations::{ConversationListCursor, ConversationPage, ConversationRow};
pub use self::error::HandleError;
pub use self::history::{
    HistoryCursor, HistoryDirection, HistoryMessage, HistoryPage, MessagePlace,
};
pub use self::limits::{
    ContactListPageSize, ContactListPageSizeError, ConversationListPageSize,
    ConversationListPageSizeError, DEFAULT_CONTACT_LIST_PAGE_SIZE,
    DEFAULT_CONVERSATION_LIST_PAGE_SIZE, DEFAULT_HISTORY_PAGE_SIZE, DEFAULT_PREVIEW_LENGTH,
    DEFAULT_QUEUE_DEPTH, HandleLimits, HandleLimitsError, HistoryPageSize, HistoryPageSizeError,
    MAX_CONTACT_LIST_PAGE_SIZE, MAX_CONVERSATION_LIST_PAGE_SIZE, MAX_HISTORY_PAGE_SIZE,
    MAX_MESSAGE_REQUEST_PAGE_SIZE, MAX_PREVIEW_LENGTH, MAX_QUEUE_DEPTH, MAX_RECEIVE_WAIT,
    MIN_CONTACT_LIST_PAGE_SIZE, MIN_CONVERSATION_LIST_PAGE_SIZE, MIN_HISTORY_PAGE_SIZE,
    MIN_MESSAGE_REQUEST_PAGE_SIZE, MIN_PREVIEW_LENGTH, MIN_QUEUE_DEPTH, MessageRequestPageSize,
    MessageRequestPageSizeError, PreviewLength, PreviewLengthError,
};
pub use self::linking::{
    CheckCodeText, CheckCodeTextError, GatePassword, GatePasswordError, LinkConfirmation,
    LinkedView, LinkingCodeText, LinkingCodeTextError, OfferId, OfferStarted,
};
pub use self::local_contact_name::{LocalContactName, LocalContactNameError};
pub use self::message_requests::{
    DeletedMessageRequests, MessageRequestCursor, MessageRequestName, MessageRequestPage,
    MessageRequestRow,
};
pub use self::new_password::NewPassword;
pub use self::outbox::{ToSendCursor, ToSendPage, ToSendRow};
pub use self::own_device_notices::{OwnDeviceChange, OwnDeviceChangeId, OwnDeviceNoticeWake};
pub use self::paper_check_calls::PaperSeedCheck;
pub use self::payload::{LinkingStatus, OutgoingText, OutgoingTextError};
pub use self::receivers::ReceiverId;
pub use self::typed_number::{TypedSafetyNumber, TypedSafetyNumberError};
pub use self::typed_seed::{TypedSeed, TypedSeedError};
pub use self::unsent::{AccountsWithUnsent, StoredUnsentText, UnsentText, UnsentTextList};
pub use self::username_status::UsernameStatus;
use self::{
    call::{Back, Call, Taking},
    command::{Command, Reply},
    deletion::DeletionRequest,
    delivery::{Handed, Returned, unnamed, unnamed_offer},
    lifecycle::{Shared, lifecycle},
    local_read::LocalRead,
    owner::{OwnerParts, Signals},
    unsent::UnsentRequest,
    wire::{Slot, Wire},
};
use crate::{
    AsMessagingTarget, ConfirmedProfile, ContactCard, InboxOutcome, InboxReads, NetworkId,
    NodeRoles, PendingRotation, RecheckSettings,
    error::TransportError,
    identifiers::AccountId,
    linking::{ProvisioningReceipt, ReplyEvent},
    messenger::{
        AcceptReport, AddedContact, HistoryRowId, KeptText, RotationRunReport, SendReport,
    },
    own_recheck::NetworkNodes,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{Profile, ProfileError},
};
pub use pigeon_core::full_handle::{FullHandle, FullHandleError};
pub use pigeon_core::handle_publication::{PublicationRefusal, PublicationState};
pub use pigeon_core::history::retention::{
    MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, RetentionError, RetentionSetting,
};
pub use pigeon_crypto::handle::index_key::{HandleSuffix, IndexKind};
pub use pigeon_crypto::handle::name::HandleNameError;
pub use pigeon_proto::directory::{HandlePublishOutcome, HandleRefusedStep};

/// The name of the owner thread: fixed, so no profile detail shows in a process listing.
const OWNER_THREAD_NAME: &str = "pigeon-sdk-owner";

/// The stack of the owner thread: 2.7 times the 1127 KiB that the deepest command, the first text to
/// a contact, takes over a real connection in a build without optimisation.
const OWNER_STACK_BYTES: usize = 3 * 1024 * 1024;

/// The stack the owner thread starts with: the product's, and half of it (1536 KiB) in the tests of this
/// crate, so a command that grows ends these tests while it still fits the product.
#[cfg(not(test))]
const STARTED_STACK_BYTES: usize = OWNER_STACK_BYTES;
#[cfg(test)]
const STARTED_STACK_BYTES: usize = 1_572_864;

/// One profile, owned by a thread of its own, reached by commands. Cloning shares the thread.
#[derive(Clone)]
pub struct Handle {
    commands: mpsc::Sender<Command>,
    /// The way back to the owner thread of what a caller left unread (module `delivery`).
    returns: mpsc::UnboundedSender<Returned>,
    /// The requests to delete the profile, which do not wait behind the commands.
    deletions: mpsc::Sender<DeletionRequest>,
    /// The requests to store and to delete an unsent text, which wait behind no command.
    unsent: mpsc::Sender<UnsentRequest>,
    /// The reads of the profile, which wait behind no command that waits for a node.
    reads: mpsc::Sender<LocalRead>,
    shared: Arc<Shared>,
    /// The wake of the own-device notices (module `own_device_notices`): it holds no part of the
    /// owner thread, which it outlives only as a closed signal.
    wake: watch::Receiver<()>,
    /// The wake of the lines about the devices of contacts (module `contact_device_notices`).
    contact_wake: watch::Receiver<()>,
    /// The changes of the names of contacts (module `contact_names`), which nobody reads here:
    /// each reader starts from it, and it ends as the wake does.
    name_changes: Arc<broadcast::Receiver<AccountId>>,
}

impl Handle {
    /// Starts the owner thread for the profile that `open` returns, and waits until it is open. The
    /// connector and `open` move into the thread; `open` runs there, so the profile never crosses
    /// a thread. A password that `open` holds moves with it once, so the caller keeps it in a
    /// wiping type.
    ///
    /// Nothing here reads whether the first publication of the account is confirmed: a front
    /// end starts through [`Handle::spawn_confirmed`], which takes only the type that says so.
    ///
    /// The bound names [`LinkingConnector`]: the commands `link_offer` and `link_apply_reply`
    /// dial the node of a code and the directory of step four with the one connector.
    ///
    /// # Errors
    /// [`HandleError::UsernameConfig`] when the standard configuration of the usernames is not
    /// valid (nothing started); [`HandleError::Spawn`] when the thread or its runtime cannot
    /// start;
    /// [`HandleError::OpenFailed`] when `open` fails (the thread ended, nothing leaks);
    /// [`HandleError::Sdk`] when no messenger can be made over the profile;
    /// [`HandleError::ActorPanicked`] when `open` or the connector panicked before the answer.
    /// Each of the three last errors comes after the thread ended: the file lock is free. A
    /// caller that drops the future before it completes leaves the thread to end by itself, and
    /// nothing joins it before the process exits (ADR 0028 section 2.9, "Shutdown and drop order").
    pub async fn spawn<C, F>(
        limits: HandleLimits,
        clock: Arc<dyn Clock>,
        connector: C,
        open: F,
    ) -> Result<Self, HandleError>
    where
        C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
        F: FnOnce() -> Result<Profile, ProfileError> + Send + 'static,
    {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        runtime.enable_all();
        Self::spawn_on(runtime, limits, clock, connector, open).await
    }

    /// Starts the owner thread over a profile that is already open and whose first publication is
    /// confirmed: [`Handle::spawn`] with an opener that hands the profile over. This is the start a
    /// front end uses; an [`UnfinishedProfile`](crate::UnfinishedProfile) or a restore whose keys
    /// are not published has no way to it, so it does not compile.
    ///
    /// The profile was opened on the thread of the caller and moves into the owner thread once;
    /// that thread ends before the error of any failed start arrives, so the lock of the profile
    /// is free then, except in the one case named under Errors.
    ///
    /// # Errors
    /// As [`Handle::spawn`], except [`HandleError::OpenFailed`], which cannot happen here: every
    /// refusal of an open came from [`OpenedAccount::open_in`](crate::OpenedAccount::open_in) as a
    /// [`ProfileError`]. On [`HandleError::UsernameConfig`], [`HandleError::Sdk`] and
    /// [`HandleError::ActorPanicked`] the profile is gone and its lock is free; on
    /// [`HandleError::Spawn`] it is free too, except when only the reaper thread could not start:
    /// then it is free shortly after.
    pub async fn spawn_confirmed<C>(
        limits: HandleLimits,
        clock: Arc<dyn Clock>,
        connector: C,
        profile: ConfirmedProfile,
    ) -> Result<Self, HandleError>
    where
        C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
    {
        Self::spawn(limits, clock, connector, move || Ok(profile.into_profile())).await
    }

    /// As [`Handle::spawn`] on the runtime `runtime` builds; the tests of this crate pass a runtime
    /// with a paused clock.
    pub(crate) async fn spawn_on<C, F>(
        runtime: tokio::runtime::Builder,
        limits: HandleLimits,
        clock: Arc<dyn Clock>,
        connector: C,
        open: F,
    ) -> Result<Self, HandleError>
    where
        C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
        F: FnOnce() -> Result<Profile, ProfileError> + Send + 'static,
    {
        let usernames = limits.resolve_usernames()?;
        let (commands, queue) = mpsc::channel(limits.queue_depth());
        let (returns, returned) = mpsc::unbounded_channel();
        let (deletions, asked) = deletion::requests();
        let (unsent, unsent_requests) = unsent::requests();
        let (reads, waiting_reads) = local_read::queue(&limits);
        let (shared, shutdown, end) = lifecycle();
        // A test of this crate waits, at the end of its `within`, until every owner thread it
        // started was joined, the thread of a spawn it dropped before the answer included.
        #[cfg(test)]
        tests::fixture::track(shared.wait_ended());
        let (opened, opening) = oneshot::channel();
        let parts = OwnerParts {
            connector,
            clock,
            commands: queue,
            returned,
            shutdown,
            deletions: asked,
            unsent: unsent_requests,
            reads: waiting_reads,
            opened,
            usernames,
        };
        let owner = std::thread::Builder::new()
            .name(OWNER_THREAD_NAME.to_owned())
            .stack_size(STARTED_STACK_BYTES)
            .spawn(move || owner::run(parts, open, runtime))
            .map_err(HandleError::Spawn)?;
        // The owner thread's `JoinHandle` moves to the reaper: every end of the thread, whoever
        // holds the handle by then, is signalled after the join. When the reaper cannot start the
        // owner thread is left to end by itself: `shared` drops here, which requests the shutdown.
        end.reap(owner).map_err(HandleError::Spawn)?;
        let shared = Arc::new(shared);
        match opening.await {
            Ok(Ok(Signals {
                own_device_notices,
                contact_device_notices,
                name_changes,
            })) => Ok(Self {
                commands,
                returns,
                deletions,
                unsent,
                reads,
                shared,
                wake: own_device_notices,
                contact_wake: contact_device_notices,
                name_changes: Arc::new(name_changes),
            }),
            // The thread is ending: wait for it, so "the profile is not open" is true when the
            // error arrives and a new open of the same file does not find the lock held.
            Ok(Err(error)) => {
                let _ = shared.wait_ended().await;
                Err(error)
            }
            Err(_) => {
                let _ = shared.wait_ended().await;
                Err(HandleError::ActorPanicked)
            }
        }
    }

    /// Ends the owner thread and waits until it did: the receivers, the messenger, the profile and
    /// its file lock are gone when this completes. Shutdown is requested when this is called, not
    /// when the future is polled, and does not wait behind the queue.
    ///
    /// It does not wait for a node: a read or a rotation run is dropped (a message it opened is
    /// handed to the waiting call, and with none waiting it is dropped with the receiver, as the
    /// library does), and the requests of any other running command end as if the node were gone.
    /// An add stores nothing, unless a node of the card had already served the records of the
    /// account: then the contact is stored whole. A text for an accepted contact that no node took waits in the outbox
    /// when the answer of the send says so
    /// ([`Delivery::Queued`](crate::messenger::Delivery::Queued)); a send that answers an error
    /// stored no text. A queued command never runs. A request to store or delete an unsent text
    /// that is waiting still runs. A running delete of many message requests is taken back whole,
    /// unless it had reached its last request.
    ///
    /// What remains is work on this device, a running change of the password with its two key
    /// derivations included. At most 5 s, and 20 s more for a [`Handle::link_send`] that waits after
    /// a full queue. The drop of the last handle ends the requests the same way. Every clone may
    /// call this; later calls complete at once.
    ///
    /// # Errors
    /// [`HandleError::ActorPanicked`] when the thread ended by a panic.
    pub fn close(&self) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.shared.request_shutdown();
        self.shared.wait_ended()
    }

    /// Queues the command `build` makes for a reply, or refuses at once.
    fn call<T: Wire>(&self, build: impl FnOnce(Reply<T>) -> Command) -> Call<T> {
        self.call_back(build, None)
    }

    /// Queues the read `build` makes for a reply, or refuses at once. The reads have places of
    /// their own, so neither queue fills the other.
    fn read<T: Wire>(&self, build: impl FnOnce(Reply<T>) -> LocalRead) -> Call<T> {
        let (reply, answer) = Reply::channel();
        Call::queue(&self.reads, build(reply), answer, None)
    }

    /// [`Handle::call`] for an answer that must reach the owner again when the caller never reads
    /// it: `undo` says what the owner is told.
    fn call_back<T: Wire>(
        &self,
        build: impl FnOnce(Reply<T>) -> Command,
        undo: Option<fn(T) -> Option<Returned>>,
    ) -> Call<T> {
        let (reply, answer) = Reply::channel();
        let back = undo.map(|undo| Back {
            returns: self.returns.clone(),
            undo,
        });
        Call::queue(&self.commands, build(reply), answer, back)
    }

    /// Queues a read whose answer is a message: its reading is told to the owner, and so is its
    /// dropping unread.
    fn taking(&self, build: impl FnOnce(Reply<Handed>) -> Command) -> Taking {
        Taking {
            call: self.call_back(build, Some(Handed::returned)),
            returns: self.returns.clone(),
        }
    }

    /// A read that was refused at the call.
    fn refused_taking(&self, error: HandleError) -> Taking {
        Taking {
            call: Call::Refused(Some(error)),
            returns: self.returns.clone(),
        }
    }

    /// The card that lets others reach this device at `roles`: [`Messenger::contact_card`].
    ///
    /// [`Messenger::contact_card`]: crate::Messenger::contact_card
    pub fn contact_card(
        &self,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<ContactCard, HandleError>> + Send + use<> {
        self.call(|reply| Command::ContactCard {
            roles: Slot::new(roles.clone()),
            reply,
        })
    }

    /// Opens the receiver of the own mailbox in `network` and returns its id:
    /// [`Messenger::publish_inbox`]. A network has one live receiver, and a handle at most
    /// `MAX_NETWORKS` (64); both are checked before any node is asked.
    ///
    /// [`Messenger::publish_inbox`]: crate::Messenger::publish_inbox
    pub fn publish_inbox(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<ReceiverId, HandleError>> + Send + use<> {
        self.call_back(
            |reply| Command::PublishInbox {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                reply,
            },
            Some(unnamed),
        )
    }

    /// Adds the contact of `card`: [`Messenger::add_contact`].
    ///
    /// [`Messenger::add_contact`]: crate::Messenger::add_contact
    pub fn add_contact(
        &self,
        card: &ContactCard,
    ) -> impl Future<Output = Result<AddedContact, HandleError>> + Send + use<> {
        self.call(|reply| Command::AddContact {
            card: Slot::new(card.clone()),
            reply,
        })
    }

    /// Sends `text` to the account of `target` from the mailbox `receiver` names:
    /// [`Messenger::send`]. `target` is a [`ContactCard`] the recipient issued or a
    /// [`MessagingTarget`](crate::MessagingTarget) ([`Handle::target_of_contact`]).
    ///
    /// [`Messenger::send`]: crate::Messenger::send
    pub fn send<T: AsMessagingTarget + ?Sized>(
        &self,
        receiver: ReceiverId,
        target: &T,
        network: &NetworkId,
        text: OutgoingText,
    ) -> impl Future<Output = Result<SendReport, HandleError>> + Send + use<T> {
        self.call(|reply| Command::Send {
            receiver: Slot::new(receiver),
            target: Slot::new(target.messaging_target()),
            network: Slot::new(network.clone()),
            text: Slot::new(text),
            reply,
        })
    }

    /// Keeps the unsent text of `row`, stored for `account`, until an inbox of its network is open:
    /// its message is in the chat history under the same id and waits for its keys, and
    /// [`Handle::resend_queued`] sends it once the inbox is open. It is for a front end that has no
    /// receiver of the network, because the own node was not reached since the start. It asks no
    /// node and seals nothing. The text and its network come from the unsent text, and the time of
    /// the message is the time of this call.
    ///
    /// A call that is dropped can still keep the text, also after a read showed it as unsent. Call
    /// again with the same `row`, which is kept once and is then refused as not there; never store
    /// the text as a new one.
    ///
    /// # Errors
    /// After every error but [`HandleError::Closed`] and [`HandleError::ActorPanicked`] the unsent
    /// text is there as it was; after those two, [`Handle::unsent_texts`] says whether it was kept.
    /// [`HandleError::ReceiverExists`] when a receiver of the network is live: the text goes out by
    /// [`Handle::send_unsent`]. [`HandleError::Sdk`] with
    /// [`SdkError::UnsentRefused`](crate::error::SdkError::UnsentRefused) when `account` has no
    /// unsent text of `row`;
    /// [`SdkError::OwnDeviceRemoved`](crate::error::SdkError::OwnDeviceRemoved);
    /// [`SdkError::NotKept`](crate::error::SdkError::NotKept) with why the text may not wait;
    /// [`SdkError::NoActiveDevice`](crate::error::SdkError::NoActiveDevice);
    /// [`SdkError::VerifiedIdentityChanged`](crate::error::SdkError::VerifiedIdentityChanged);
    /// [`SdkError::HistoryWrite`](crate::error::SdkError::HistoryWrite) and
    /// [`SdkError::OutboxFull`](crate::error::SdkError::OutboxFull) for a bound that is reached;
    /// and for a failure of the database.
    pub fn keep_text(
        &self,
        account: &AccountId,
        row: HistoryRowId,
    ) -> impl Future<Output = Result<KeptText, HandleError>> + Send + use<> {
        self.call(|reply| Command::KeepText {
            account: Slot::new(*account),
            row: Slot::new(row),
            reply,
        })
    }

    /// Accepts the message request of the account of `target`: [`Messenger::accept`]. An error
    /// means that nobody was accepted, except [`HandleError::Closed`], which says nothing about
    /// it; a reply that could not be made is in the answer ([`AcceptReport::reply`]).
    ///
    /// [`Messenger::accept`]: crate::Messenger::accept
    pub fn accept<T: AsMessagingTarget + ?Sized>(
        &self,
        receiver: ReceiverId,
        target: &T,
        network: &NetworkId,
    ) -> impl Future<Output = Result<AcceptReport, HandleError>> + Send + use<T> {
        self.call(|reply| Command::Accept {
            receiver: Slot::new(receiver),
            target: Slot::new(target.messaging_target()),
            network: Slot::new(network.clone()),
            reply,
        })
    }

    /// Fetches the device list of the account of `target` and sends nothing:
    /// [`Messenger::confirm_senders`].
    ///
    /// [`Messenger::confirm_senders`]: crate::Messenger::confirm_senders
    pub fn confirm_senders<T: AsMessagingTarget + ?Sized>(
        &self,
        target: &T,
    ) -> impl Future<Output = Result<AccountId, HandleError>> + Send + use<T> {
        self.call(|reply| Command::ConfirmSenders {
            target: Slot::new(target.messaging_target()),
            reply,
        })
    }

    /// Runs the rotation rounds of `network` that are due and tells the contacts and the other
    /// devices that wait to be told of the mailbox grant: [`Messenger::run_due_rotations`]. A front
    /// end calls it at the open and every [`ROTATION_TICK`](crate::messenger::ROTATION_TICK) while
    /// unlocked.
    ///
    /// [`Messenger::run_due_rotations`]: crate::Messenger::run_due_rotations
    pub fn run_due_rotations(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<RotationRunReport, HandleError>> + Send + use<> {
        self.call(|reply| Command::RunDueRotations {
            network: Slot::new(network.clone()),
            roles: Slot::new(roles.clone()),
            reply,
        })
    }

    /// The rotations that wait for a node: [`Messenger::rotation_status`].
    ///
    /// [`Messenger::rotation_status`]: crate::Messenger::rotation_status
    pub fn rotation_status(
        &self,
    ) -> impl Future<Output = Result<Vec<PendingRotation>, HandleError>> + Send + use<> {
        self.call(|reply| Command::RotationStatus { reply })
    }

    /// Starts the re-check of the own device list over `networks`, beside the commands and while
    /// this handle lives: [`Messenger::own_list_recheck`] run until
    /// [`Handle::stop_own_list_recheck`]. It is not held up by a long read.
    ///
    /// # Errors
    /// The future gives [`HandleError::RecheckRunning`] when one already runs.
    ///
    /// [`Messenger::own_list_recheck`]: crate::Messenger::own_list_recheck
    pub fn start_own_list_recheck(
        &self,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::StartRecheck {
            networks: Slot::new(networks),
            settings: Slot::new(settings),
            reply,
        })
    }

    /// Stops the re-check; nothing happens when none runs.
    pub fn stop_own_list_recheck(
        &self,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::StopRecheck { reply })
    }

    /// Fetches and checks the offer of a code (E1 to E7) and gives the check code to compare with
    /// the new device's. Refused with `LinkingInProgress` while another offer is live or its
    /// account was sent and the linking runs; nothing is dialled then.
    pub fn link_offer(
        &self,
        code: LinkingCodeText,
    ) -> impl Future<Output = Result<OfferStarted, HandleError>> + Send + use<> {
        self.call_back(
            |reply| Command::LinkOffer {
                code: Slot::new(code),
                reply,
            },
            Some(unnamed_offer),
        )
    }

    /// Records the user's answer to the check code of `offer` (E8).
    pub fn link_confirm(
        &self,
        offer: OfferId,
        how: LinkConfirmation,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::LinkConfirm {
            offer: Slot::new(offer),
            how: Slot::new(how),
            reply,
        })
    }

    /// Asks the gate for `password` and, when it is right, sends the account to the new device of
    /// `offer` (E9). The password is spent here: a refusal ends the offer.
    ///
    /// The account leaves only for a caller that still waits and a handle that still runs: a call
    /// that was dropped while it waited in the queue, or a [`close`](Self::close) that arrived
    /// before the send began (the check comes after the gate), puts nothing, ends the offer and
    /// answers `Closed`. Once the send began it runs to its end: it makes at most nine puts, 20 s
    /// apart, each with a reservation and a request of up to 30 s, so the bound is nine tries of
    /// 60 s and eight waits of 20 s, about 12 minutes. A `close` ends its requests and waits for one
    /// pause of 20 s at most.
    pub fn link_send(
        &self,
        offer: OfferId,
        password: GatePassword,
    ) -> impl Future<Output = Result<ProvisioningReceipt, HandleError>> + Send + use<> {
        self.call(|reply| Command::LinkSend {
            offer: Slot::new(offer),
            password: Slot::new(password),
            reply,
        })
    }

    /// Records the user's yes to the account number of the linking whose account `offer` sent
    /// (A6); `false` when the linking is over.
    pub fn link_confirm_account_number(
        &self,
        offer: OfferId,
    ) -> impl Future<Output = Result<bool, HandleError>> + Send + use<> {
        self.call(|reply| Command::LinkConfirmAccountNumber {
            offer: Slot::new(offer),
            reply,
        })
    }

    /// Lists the new device that answered the account of `offer` (step four), through the
    /// directory of the node `roles` names for it ([`NodeRoles::named`], class N). The node of the
    /// own mailbox is never asked: it must not learn which account the mailbox belongs to. `None`
    /// while no confirmed reply is held.
    pub fn link_apply_reply(
        &self,
        offer: OfferId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<Option<LinkedView>, HandleError>> + Send + use<> {
        self.call(|reply| Command::LinkApplyReply {
            offer: Slot::new(offer),
            roles: Slot::new(roles.clone()),
            reply,
        })
    }

    /// The linking in progress on this device, if any: [`Messenger::linking`] reduced to a view.
    ///
    /// [`Messenger::linking`]: crate::Messenger::linking
    pub fn linking_status(
        &self,
    ) -> impl Future<Output = Result<Option<LinkingStatus>, HandleError>> + Send + use<> {
        self.call(|reply| Command::LinkingStatus { reply })
    }

    /// Ends the linking in progress and wipes it.
    pub fn cancel_linking(&self) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::CancelLinking { reply })
    }

    /// Reads the own mailbox and intro queue once: [`Receiver::poll`]. A receiver whose directory
    /// connection could not be dialled dials it first, at most once every 24 hours.
    ///
    /// [`Receiver::poll`]: crate::Receiver::poll
    pub fn poll(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<Option<InboxOutcome>, HandleError>> + Send + use<> {
        self.taking(|reply| Command::Poll {
            receiver: Slot::new(receiver),
            reply,
        })
    }

    /// Reads once for the blob the linking handler takes: [`Receiver::poll_linking`].
    ///
    /// [`Receiver::poll_linking`]: crate::Receiver::poll_linking
    pub fn poll_linking(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<Option<ReplyEvent>, HandleError>> + Send + use<> {
        self.call(|reply| Command::PollLinking {
            receiver: Slot::new(receiver),
            reply,
        })
    }

    /// Polls every `interval` until a message opens or `timeout` passes: [`Receiver::receive`].
    /// A receiver whose directory connection could not be dialled dials it first, at most once
    /// every 24 hours and for at most `timeout`; the polls then have a `timeout` of their own.
    /// Dropping the future, or closing the handle, ends the wait at once; a message that was opened
    /// by then is not lost: the next call returns it, and a close hands it to the waiting call.
    ///
    /// # Errors
    /// The future gives [`HandleError::ReceiveWaitTooLong`] for a `timeout` above
    /// [`MAX_RECEIVE_WAIT`] (60 s): a longer wait would hold up the commands behind it, and with
    /// them the rotation of the write keys. Nothing is queued then.
    ///
    /// [`Receiver::receive`]: crate::Receiver::receive
    pub fn receive(
        &self,
        receiver: ReceiverId,
        timeout: Duration,
        interval: Duration,
    ) -> impl Future<Output = Result<InboxOutcome, HandleError>> + Send + use<> {
        let taking = if timeout > MAX_RECEIVE_WAIT {
            self.refused_taking(HandleError::ReceiveWaitTooLong)
        } else {
            self.taking(|reply| Command::Receive {
                receiver: Slot::new(receiver),
                timeout: Slot::new(timeout),
                interval: Slot::new(interval),
                reply,
            })
        };
        async move { taking.await?.ok_or(HandleError::Closed) }
    }

    /// Confirms to the nodes what the caller took: [`Receiver::confirm_delivered`].
    ///
    /// [`Receiver::confirm_delivered`]: crate::Receiver::confirm_delivered
    pub fn confirm_delivered(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::ConfirmDelivered {
            receiver: Slot::new(receiver),
            reply,
        })
    }

    /// The error of the last read of the own mailbox: [`Receiver::last_mailbox_error`].
    ///
    /// [`Receiver::last_mailbox_error`]: crate::Receiver::last_mailbox_error
    pub fn last_mailbox_error(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<Option<TransportError>, HandleError>> + Send + use<> {
        self.call(|reply| Command::LastMailboxError {
            receiver: Slot::new(receiver),
            reply,
        })
    }

    /// The error of the last read of the own intro queue: [`Receiver::last_intro_error`].
    ///
    /// [`Receiver::last_intro_error`]: crate::Receiver::last_intro_error
    pub fn last_intro_error(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<Option<TransportError>, HandleError>> + Send + use<> {
        self.call(|reply| Command::LastIntroError {
            receiver: Slot::new(receiver),
            reply,
        })
    }

    /// What the reads of the own mailbox and of the own intro queue ended with, a read that the
    /// node left without an answer included: [`Receiver::inbox_reads`].
    ///
    /// [`Receiver::inbox_reads`]: crate::Receiver::inbox_reads
    pub fn inbox_reads(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<InboxReads, HandleError>> + Send + use<> {
        self.call(|reply| Command::InboxReads {
            receiver: Slot::new(receiver),
            reply,
        })
    }

    /// Ends the receiver `receiver` names: its mailbox key is wiped and its network is free again.
    pub fn close_receiver(
        &self,
        receiver: ReceiverId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::CloseReceiver {
            receiver: Slot::new(receiver),
            reply,
        })
    }
}

/// The handle crosses threads and outlives every borrow, and so does everything that rides the
/// queue.
const _: () = {
    const fn handle_is_send_sync_clone_static<T: Send + Sync + Clone + 'static>() {}
    const fn rides_the_queue<T: Send + 'static>() {}
    handle_is_send_sync_clone_static::<Handle>();
    rides_the_queue::<Command>();
    rides_the_queue::<LocalRead>();
};
