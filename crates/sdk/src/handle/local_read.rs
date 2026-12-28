// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the profile beside the commands (ADR 0028 section 2.9, "Reads beside every
//! command"): the closed set of the calls that ask no node, write no row and take no async lock.
//!
//! They are no [`Command`](super::command::Command)s: they have a queue of their own, and the owner
//! thread answers one with no await while it drives a command and between two commands. So a read
//! waits for no node, and a command cannot come in beside another one: it is another type on
//! another queue. The one door to the server is
//! [`Interrupts::serve`](super::interrupts::Interrupts::serve).

mod reader;

use pigeon_core::history::retention::RetentionSetting;
use tokio::sync::mpsc;

pub(super) use self::reader::Reader;
use super::{
    command::Reply,
    contact_list::{ContactListCursor, ContactListPage, ContactRow},
    contact_names::ContactNames,
    conversations::{ConversationListCursor, ConversationPage},
    error::HandleError,
    history::{HistoryCursor, HistoryPage},
    limits::{
        ContactListPageSize, ConversationListPageSize, HandleLimits, HistoryPageSize,
        MessageRequestPageSize, PreviewLength,
    },
    local_contact_name::LocalContactName,
    message_requests::{MessageRequestCursor, MessageRequestPage},
    own_device_notices::OwnDeviceChange,
    paper_check_calls::PaperSeedCheck,
    trust_calls::ClaimedAccount,
    typed_seed::TypedSeed,
    unsent::{AccountsWithUnsent, UnsentTextList},
    username_status::UsernameStatus,
    wire::commands,
};
use crate::{
    ContactDeviceChange, ContactTrust, MessagingTarget, NetworkId, NodeRoles, OwnDeviceRow,
    OwnProfile, PublicProfile, SafetyNumber, StoredNode,
    identifiers::AccountId,
    messenger::{DeliveryState, HistoryRowId, MessageId, MessageRequestTexts, RowDelivery},
    profile::HistoryUsage,
};

commands! {
    /// One read of the profile. A call that deletes, repairs or marks a row is a command, whatever
    /// its name says. No `Debug`: a read may hold a typed seed.
    pub(super) enum LocalRead {
        TargetOfContact { account: AccountId, roles: NodeRoles } -> MessagingTarget,
        OwnProfile {} -> Option<OwnProfile>,
        StoredNode {} -> Option<StoredNode>,
        OwnDevices {} -> Vec<OwnDeviceRow>,
        OwnDeviceNotices {} -> Vec<OwnDeviceChange>,
        ContactDeviceChanges { account: AccountId } -> Vec<ContactDeviceChange>,
        ContactProfile { account: AccountId } -> Option<PublicProfile>,
        ContactLocalName { account: AccountId } -> Option<LocalContactName>,
        ContactRow { account: AccountId } -> Option<ContactRow>,
        ContactList {
            cursor: Option<ContactListCursor>,
            size: ContactListPageSize,
        } -> ContactListPage,
        ContactNames {} -> ContactNames,
        Conversations {
            cursor: Option<ConversationListCursor>,
            size: ConversationListPageSize,
            preview: PreviewLength,
        } -> ConversationPage,
        MessageRequests {
            cursor: Option<MessageRequestCursor>,
            size: MessageRequestPageSize,
        } -> MessageRequestPage,
        MessageRequestTexts { account: AccountId } -> MessageRequestTexts,
        RefusesStrangers {} -> bool,
        HeldAccountOfClaim { claim: ClaimedAccount } -> Option<AccountId>,
        ContactTrust { peer: AccountId } -> ContactTrust,
        ContactSafetyNumber { peer: AccountId } -> SafetyNumber,
        CheckPaperSeed { typed: TypedSeed } -> PaperSeedCheck,
        HistoryPage {
            account: AccountId,
            cursor: Option<HistoryCursor>,
            size: HistoryPageSize,
        } -> HistoryPage,
        HistoryUsage { account: AccountId } -> HistoryUsage,
        HistoryRetention {} -> Option<RetentionSetting>,
        OutboxState { id: MessageId } -> Option<DeliveryState>,
        OutboxStates { ids: Vec<MessageId> } -> Vec<Result<Option<DeliveryState>, HandleError>>,
        DeliveryOfRows { ids: Vec<HistoryRowId> } -> Vec<Result<RowDelivery, HandleError>>,
        UnsentTexts { account: AccountId } -> UnsentTextList,
        AccountsWithUnsent {} -> AccountsWithUnsent,
        UsernameStatus { network: NetworkId } -> Option<UsernameStatus>,
    }
}

/// The queue of the reads: as deep as the one of the commands, with places of its own.
pub(super) fn queue(limits: &HandleLimits) -> (mpsc::Sender<LocalRead>, mpsc::Receiver<LocalRead>) {
    mpsc::channel(limits.queue_depth())
}

/// The owner side of the reads: what waits, and what answers. The server is synchronous by its
/// type, so a read that awaits does not compile.
pub(super) struct LocalReads<'messenger> {
    waiting: mpsc::Receiver<LocalRead>,
    server: Box<dyn FnMut(LocalRead) + 'messenger>,
}

impl<'messenger> LocalReads<'messenger> {
    /// The owner side of the queue `waiting`, answered by `server`.
    pub(super) fn new(
        waiting: mpsc::Receiver<LocalRead>,
        server: impl FnMut(LocalRead) + 'messenger,
    ) -> Self {
        Self {
            waiting,
            server: Box::new(server),
        }
    }

    /// No queue: no read ever arrives.
    pub(super) fn none() -> Self {
        Self::new(mpsc::channel(1).1, drop)
    }

    /// The next read, or `None` once every handle is gone.
    pub(super) async fn asked(&mut self) -> Option<LocalRead> {
        self.waiting.recv().await
    }

    /// A read that waits now, if any.
    pub(super) fn waiting(&mut self) -> Option<LocalRead> {
        self.waiting.try_recv().ok()
    }

    /// Runs `read` and gives its answer. Asked by the door only.
    pub(super) fn run(&mut self, read: LocalRead) {
        (self.server)(read);
    }
}
