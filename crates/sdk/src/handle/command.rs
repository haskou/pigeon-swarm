// SPDX-License-Identifier: AGPL-3.0-only
//! The closed set of commands that the handle sends to the owner thread, each with the channel of
//! its one answer. Every field and every answer sits in a [`Slot`], so only a classed type fits:
//! the `commands!` macro of `wire.rs` writes the enum and adds the `Slot` itself, so a raw field
//! cannot be written.

use std::time::Duration;

use pigeon_core::history::retention::RetentionSetting;
use tokio::sync::oneshot;

use super::{
    contact_list::{ContactListCursor, ContactListPage, ContactRow},
    contact_names::ContactNames,
    conversations::{ConversationListCursor, ConversationPage},
    delivery::Handed,
    error::HandleError,
    history::{HistoryCursor, HistoryPage, MessagePlace},
    interrupts::Care,
    limits::{
        ContactListPageSize, ConversationListPageSize, HistoryPageSize, MessageRequestPageSize,
        PreviewLength,
    },
    linking::{GatePassword, LinkConfirmation, LinkedView, LinkingCodeText, OfferId, OfferStarted},
    local_contact_name::LocalContactName,
    message_requests::{
        DeletedMessageRequests, MessageRequestCursor, MessageRequestName, MessageRequestPage,
    },
    new_password::NewPassword,
    outbox::{ToSendCursor, ToSendPage},
    own_device_notices::{OwnDeviceChange, OwnDeviceChangeId},
    paper_check_calls::PaperSeedCheck,
    payload::{LinkingStatus, OutgoingText},
    receivers::ReceiverId,
    trust_calls::ClaimedAccount,
    typed_number::TypedSafetyNumber,
    typed_seed::TypedSeed,
    unsent::{AccountsWithUnsent, UnsentTextList},
    username_command::UsernameCommand,
    wire::{Slot, Wire, commands},
};
use crate::{
    ContactCard, ContactDeviceChange, ContactProfileFetch, ContactTrust, InboxReads,
    MessagingTarget, NetworkId, NodeRoles, NoticeAnswer, OwnDeviceRow, OwnProfile, PendingRotation,
    ProfileEdit, PublicProfile, RecheckSettings, SafetyNumber, StoredNode,
    error::{SdkError, TransportError, TrustError},
    identifiers::AccountId,
    linking::{ProvisioningReceipt, ReplyEvent},
    messenger::{
        AcceptReport, AddedContact, DeliveryState, HistoryRowId, KeptText, MessageId,
        MessageRequestTexts, ResendReport, RotationRunReport, RowDelivery, SendReport,
    },
    node_address::KnownNode,
    own_recheck::NetworkNodes,
    profile::{HistoryUsage, PasswordChanged},
};

/// The answer of one command: sent once, by the owner thread.
pub(super) struct Reply<T: Wire>(oneshot::Sender<Slot<Result<T, HandleError>>>);

/// The receiving end of a [`Reply`], held by the caller.
pub(super) type Answer<T> = oneshot::Receiver<Slot<Result<T, HandleError>>>;

impl<T: Wire> Reply<T> {
    /// A reply and the end the caller waits on.
    pub(super) fn channel() -> (Self, Answer<T>) {
        let (sender, answer) = oneshot::channel();
        (Self(sender), answer)
    }

    /// Gives the answer. A caller that stopped waiting gets nothing, and the value drops here.
    pub(super) fn send(self, result: Result<T, HandleError>) {
        let _ = self.0.send(Slot::new(result));
    }

    /// Gives the answer, or gives it back when the caller stopped waiting: the owner thread then
    /// keeps what the answer carried (a message outcome, a receiver id).
    pub(super) fn offer(self, result: Result<T, HandleError>) -> Option<Result<T, HandleError>> {
        self.0.send(Slot::new(result)).err().map(Slot::into_inner)
    }

    /// Gives the result of an operation of the messenger: its error comes through unchanged.
    pub(super) fn send_sdk(self, result: Result<T, SdkError>) {
        self.send(result.map_err(HandleError::Sdk));
    }

    /// Gives the result of a trust operation of the profile: its refusal comes through as
    /// [`HandleError::Trust`].
    pub(super) fn send_trust(self, result: Result<T, TrustError>) {
        self.send(result.map_err(HandleError::Trust));
    }

    /// Gives the end of a driven operation whose error is already a [`HandleError`]: its result,
    /// or [`HandleError::Closed`] when it was cut short.
    pub(super) fn finish(self, driven: Option<Result<T, HandleError>>) {
        self.send(driven.unwrap_or(Err(HandleError::Closed)));
    }

    /// Gives the end of a driven operation of the messenger: its result, or [`HandleError::Closed`]
    /// when it was cut short.
    pub(super) fn conclude(self, driven: Option<Result<T, SdkError>>) {
        match driven {
            Some(result) => self.send_sdk(result),
            None => self.send(Err(HandleError::Closed)),
        }
    }

    /// Whether the caller stopped waiting, read now.
    pub(super) fn caller_gone(&self) -> bool {
        self.0.is_closed()
    }

    /// Completes when the caller stopped waiting.
    pub(super) async fn closed(&mut self) {
        self.0.closed().await;
    }
}

commands! {
    /// One request to the owner thread. No `Debug`: a command may hold message plaintext.
    pub(super) enum Command {
        ContactCard { roles: NodeRoles } -> ContactCard,
        PublishInbox { network: NetworkId, roles: NodeRoles } -> ReceiverId,
        AddContact { card: ContactCard } -> AddedContact,
        Send {
            receiver: ReceiverId,
            target: MessagingTarget,
            network: NetworkId,
            text: OutgoingText,
        } -> SendReport,
        SendUnsent {
            receiver: ReceiverId,
            target: MessagingTarget,
            row: HistoryRowId,
        } -> SendReport,
        KeepText { account: AccountId, row: HistoryRowId } -> KeptText,
        Accept { receiver: ReceiverId, target: MessagingTarget, network: NetworkId } -> AcceptReport,
        ConfirmSenders { target: MessagingTarget } -> AccountId,
        TargetOfContact { account: AccountId, roles: NodeRoles } -> MessagingTarget,
        OwnProfile {} -> Option<OwnProfile>,
        StoredNode {} -> Option<StoredNode>,
        KeepNode { node: KnownNode } -> (),
        OwnDevices {} -> Vec<OwnDeviceRow>,
        OwnDeviceNotices {} -> Vec<OwnDeviceChange>,
        AnswerOwnDeviceChange { change: OwnDeviceChangeId, answer: NoticeAnswer } -> (),
        ContactDeviceChanges { account: AccountId } -> Vec<ContactDeviceChange>,
        AcknowledgeContactDeviceChange { change: ContactDeviceChange } -> (),
        PublishOwnProfile { roles: NodeRoles, edit: ProfileEdit } -> OwnProfile,
        FetchContactProfile { target: MessagingTarget } -> ContactProfileFetch,
        ContactProfile { account: AccountId } -> Option<PublicProfile>,
        DeleteContact { account: AccountId } -> (),
        SetContactLocalName { account: AccountId, name: Option<LocalContactName> } -> (),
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
        DeleteMessageRequest { account: AccountId } -> (),
        DeleteMessageRequests { requests: Vec<MessageRequestName> } -> DeletedMessageRequests,
        RefusesStrangers {} -> bool,
        SetRefuseStrangers { refuse: bool } -> (),
        HeldAccountOfClaim { claim: ClaimedAccount } -> Option<AccountId>,
        ContactTrust { peer: AccountId } -> ContactTrust,
        ContactSafetyNumber { peer: AccountId } -> SafetyNumber,
        VerifyContact { peer: AccountId, typed: TypedSafetyNumber } -> (),
        ReconfirmContact { peer: AccountId, typed: TypedSafetyNumber } -> (),
        CheckPaperSeed { typed: TypedSeed } -> PaperSeedCheck,
        ChangePassword { current: GatePassword, new: NewPassword } -> PasswordChanged,
        RunDueRotations { network: NetworkId, roles: NodeRoles } -> RotationRunReport,
        RotationStatus {} -> Vec<PendingRotation>,
        StartRecheck { networks: Vec<NetworkNodes>, settings: RecheckSettings } -> (),
        StopRecheck {} -> (),
        LinkOffer { code: LinkingCodeText } -> OfferStarted,
        LinkConfirm { offer: OfferId, how: LinkConfirmation } -> (),
        LinkSend { offer: OfferId, password: GatePassword } -> ProvisioningReceipt,
        LinkConfirmAccountNumber { offer: OfferId } -> bool,
        LinkApplyReply { offer: OfferId, roles: NodeRoles } -> Option<LinkedView>,
        LinkingStatus {} -> Option<LinkingStatus>,
        CancelLinking {} -> (),
        Poll { receiver: ReceiverId } -> Handed,
        PollLinking { receiver: ReceiverId } -> Option<ReplyEvent>,
        Receive { receiver: ReceiverId, timeout: Duration, interval: Duration } -> Handed,
        ConfirmDelivered { receiver: ReceiverId } -> (),
        LastMailboxError { receiver: ReceiverId } -> Option<TransportError>,
        LastIntroError { receiver: ReceiverId } -> Option<TransportError>,
        InboxReads { receiver: ReceiverId } -> InboxReads,
        CloseReceiver { receiver: ReceiverId } -> (),
        HistoryPage {
            account: AccountId,
            cursor: Option<HistoryCursor>,
            size: HistoryPageSize,
        } -> HistoryPage,
        MarkConversationRead { account: AccountId, place: MessagePlace } -> (),
        DeleteConversation { account: AccountId } -> (),
        HistoryUsage { account: AccountId } -> HistoryUsage,
        SetHistoryRetention { retention: Option<RetentionSetting> } -> (),
        HistoryRetention {} -> Option<RetentionSetting>,
        OutboxState { id: MessageId } -> Option<DeliveryState>,
        OutboxStates { ids: Vec<MessageId> } -> Vec<Result<Option<DeliveryState>, HandleError>>,
        DeliveryOfRows { ids: Vec<HistoryRowId> } -> Vec<Result<RowDelivery, HandleError>>,
        ContactsToSend {
            cursor: Option<ToSendCursor>,
            size: ContactListPageSize,
        } -> ToSendPage,
        UnsentTexts { account: AccountId } -> UnsentTextList,
        AccountsWithUnsent {} -> AccountsWithUnsent,
        ResendQueued {
            receiver: ReceiverId,
            account: AccountId,
            target: MessagingTarget,
            network: NetworkId,
        } -> ResendReport,
    }
    groups {
        Username(UsernameCommand),
    }
}

impl Command {
    /// How far this command may be cut short once it runs: the one place that says so.
    ///
    /// - [`Care::Interruptible`]: cutting it leaves nothing half done, because the next call
    ///   resumes it or it has placed nothing yet (a read, a rotation run, the fetch of an offer).
    /// - [`Care::Whole`]: it has an effect at a node or in the state that must not stop half way,
    ///   or it makes no request at all.
    ///
    /// No wildcard: a new command must be classed here.
    pub(super) const fn care(&self) -> Care {
        match self {
            Self::Username(command) => command.care(),
            Self::Poll { .. }
            | Self::PollLinking { .. }
            | Self::Receive { .. }
            | Self::RunDueRotations { .. }
            | Self::FetchContactProfile { .. }
            | Self::LinkOffer { .. } => Care::Interruptible,
            Self::ContactCard { .. }
            | Self::PublishInbox { .. }
            | Self::AddContact { .. }
            | Self::Send { .. }
            | Self::SendUnsent { .. }
            | Self::KeepText { .. }
            | Self::Accept { .. }
            | Self::ConfirmSenders { .. }
            | Self::TargetOfContact { .. }
            | Self::OwnProfile { .. }
            | Self::StoredNode { .. }
            | Self::KeepNode { .. }
            | Self::OwnDevices { .. }
            | Self::OwnDeviceNotices { .. }
            | Self::AnswerOwnDeviceChange { .. }
            | Self::ContactDeviceChanges { .. }
            | Self::AcknowledgeContactDeviceChange { .. }
            | Self::PublishOwnProfile { .. }
            | Self::ContactProfile { .. }
            | Self::DeleteContact { .. }
            | Self::SetContactLocalName { .. }
            | Self::ContactLocalName { .. }
            | Self::ContactRow { .. }
            | Self::ContactList { .. }
            | Self::ContactNames { .. }
            | Self::Conversations { .. }
            | Self::MessageRequests { .. }
            | Self::MessageRequestTexts { .. }
            | Self::DeleteMessageRequest { .. }
            | Self::DeleteMessageRequests { .. }
            | Self::RefusesStrangers { .. }
            | Self::SetRefuseStrangers { .. }
            | Self::HeldAccountOfClaim { .. }
            | Self::ContactTrust { .. }
            | Self::ContactSafetyNumber { .. }
            | Self::VerifyContact { .. }
            | Self::ReconfirmContact { .. }
            | Self::CheckPaperSeed { .. }
            | Self::ChangePassword { .. }
            | Self::RotationStatus { .. }
            | Self::StartRecheck { .. }
            | Self::StopRecheck { .. }
            | Self::LinkConfirm { .. }
            | Self::LinkSend { .. }
            | Self::LinkConfirmAccountNumber { .. }
            | Self::LinkApplyReply { .. }
            | Self::LinkingStatus { .. }
            | Self::CancelLinking { .. }
            | Self::ConfirmDelivered { .. }
            | Self::LastMailboxError { .. }
            | Self::LastIntroError { .. }
            | Self::InboxReads { .. }
            | Self::CloseReceiver { .. }
            | Self::HistoryPage { .. }
            | Self::MarkConversationRead { .. }
            | Self::DeleteConversation { .. }
            | Self::HistoryUsage { .. }
            | Self::SetHistoryRetention { .. }
            | Self::HistoryRetention { .. }
            | Self::OutboxState { .. }
            | Self::OutboxStates { .. }
            | Self::DeliveryOfRows { .. }
            | Self::ContactsToSend { .. }
            | Self::UnsentTexts { .. }
            | Self::AccountsWithUnsent { .. }
            | Self::ResendQueued { .. } => Care::Whole,
        }
    }
}
