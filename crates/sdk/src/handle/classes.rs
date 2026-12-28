// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every type that crosses the channel of the handle: the one list the review holds.
//! A type that is not here cannot be put in a slot; the rules are in `wire.rs`.

use std::time::Duration;

use pigeon_core::handle_publication::Published as WantedUsername;
use pigeon_core::history::retention::RetentionSetting;
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};

use super::{
    contact_list::{ContactListCursor, ContactListPage, ContactRow},
    contact_names::ContactNames,
    conversations::{ConversationListCursor, ConversationPage},
    delivery::{Handed, Ticket},
    error::HandleError,
    history::{HistoryCursor, HistoryPage, MessagePlace},
    limits::{
        ContactListPageSize, ConversationListPageSize, HistoryPageSize, MessageRequestPageSize,
        PreviewLength,
    },
    linking::{GatePassword, LinkConfirmation, LinkedView, LinkingCodeText, OfferId, OfferStarted},
    local_name::LocalName,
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
    unsent::{AccountsWithUnsent, UnsentText, UnsentTextList},
    username_status::UsernameStatus,
    wire::{wire_public, wire_secret},
};
use crate::{
    ContactCard, ContactDeviceChange, ContactProfileFetch, ContactTrust, InboxOutcome, InboxReads,
    MessagingTarget, NetworkAtNode, NetworkId, NodeRoles, NoticeAnswer, OwnDeviceRow, OwnProfile,
    PendingRotation, ProfileEdit, PublicProfile, RecheckSettings, SafetyNumber, StoredNode,
    error::TransportError,
    identifiers::{AccountId, DeviceAuthPublicKey, DeviceId},
    linking::{ProvisioningReceipt, ReplyEvent},
    messenger::{
        AcceptReport, AddedContact, DeliveryState, HistoryRowId, KeptText, MessageId,
        MessageRequestTexts, ResendReport, RotationRunReport, RowDelivery, SendReport,
    },
    node_address::KnownNode,
    own_recheck::NetworkNodes,
    profile::{
        HistoryUsage, NetworkUse, NetworkUseEnded, PasswordChanged,
        username::{AccountHandle, HandleLookup, UsernameOutcome},
    },
};

// Public: each has `Debug`, which `wire_public!` asserts.
wire_public!(AcceptReport);
wire_public!(AccountHandle);
wire_public!(AccountId);
wire_public!(AddedContact);
wire_public!(DeliveryState);
wire_public!(DeviceAuthPublicKey);
wire_public!(DeviceId);
wire_public!(LinkConfirmation);
wire_public!(ContactCard);
wire_public!(ContactDeviceChange);
wire_public!(ContactListCursor);
wire_public!(ContactListPageSize);
wire_public!(ContactProfileFetch);
wire_public!(ContactTrust);
wire_public!(ConversationListCursor);
wire_public!(ConversationListPageSize);
wire_public!(DeletedMessageRequests);
wire_public!(Duration);
wire_public!(RetentionSetting);
wire_public!(HandleError);
wire_public!(HandleLookup);
wire_public!(HandleName);
wire_public!(HandleSuffix);
wire_public!(HistoryCursor);
wire_public!(HistoryPageSize);
wire_public!(HistoryRowId);
wire_public!(HistoryUsage);
wire_public!(InboxReads);
wire_public!(KeptText);
wire_public!(KnownNode);
wire_public!(LinkedView);
wire_public!(LinkingStatus);
wire_public!(MessageId);
wire_public!(MessagePlace);
wire_public!(MessageRequestCursor);
wire_public!(MessageRequestPageSize);
wire_public!(MessagingTarget);
wire_public!(NetworkAtNode);
wire_public!(NetworkId);
wire_public!(NetworkNodes);
wire_public!(NetworkUse);
wire_public!(NetworkUseEnded);
wire_public!(NodeRoles);
wire_public!(NoticeAnswer);
wire_public!(OfferId);
wire_public!(OfferStarted);
wire_public!(OwnDeviceChange);
wire_public!(OwnDeviceChangeId);
wire_public!(OwnProfile);
wire_public!(PaperSeedCheck);
wire_public!(PasswordChanged);
wire_public!(PendingRotation);
wire_public!(PreviewLength);
wire_public!(ProfileEdit);
wire_public!(ProvisioningReceipt);
wire_public!(PublicProfile);
wire_public!(ReceiverId);
wire_public!(RecheckSettings);
wire_public!(ReplyEvent);
wire_public!(ResendReport);
wire_public!(RotationRunReport);
wire_public!(RowDelivery);
wire_public!(SafetyNumber);
wire_public!(SendReport);
wire_public!(StoredNode);
wire_public!(ToSendCursor);
wire_public!(TransportError);
wire_public!(UnsentText);
wire_public!(UsernameOutcome);
wire_public!(UsernameStatus);
wire_public!(WantedUsername);
wire_public!(bool);

// Secret: message plaintext (a received message, a page of the history), what names an unconfirmed
// message, the account a card or an entry claims, the password of the gate, the code of a linking
// offer, the new password of a password change, the number a user typed, the seed a user typed, the
// contacts of the user (a page of the contact list, the row of one, or all of them), the names the
// user gave them and his own devices (the row of a device with its name), the contacts that have
// something to send, the contacts with a part of their newest message (a page of the conversation
// list), the strangers that wrote to the user (a page of the message requests, or the name of one),
// the texts that no send took yet and the contacts that have one.
// None has `Debug` or `Display`, which `wire_secret!` asserts.
wire_secret!(AccountsWithUnsent);
wire_secret!(ClaimedAccount);
wire_secret!(ContactListPage);
wire_secret!(ContactNames);
wire_secret!(ContactRow);
wire_secret!(ConversationPage);
wire_secret!(GatePassword);
wire_secret!(Handed);
wire_secret!(HistoryPage);
wire_secret!(InboxOutcome);
wire_secret!(LinkingCodeText);
wire_secret!(LocalName);
wire_secret!(MessageRequestName);
wire_secret!(MessageRequestPage);
wire_secret!(MessageRequestTexts);
wire_secret!(NewPassword);
wire_secret!(OutgoingText);
wire_secret!(OwnDeviceRow);
wire_secret!(Ticket);
wire_secret!(ToSendPage);
wire_secret!(TypedSafetyNumber);
wire_secret!(TypedSeed);
wire_secret!(UnsentTextList);
