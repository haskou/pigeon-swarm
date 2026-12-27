// SPDX-License-Identifier: AGPL-3.0-only
//! Stable public API and event stream.
//!
//! The use cases of a device over the ports of [`port`], on the rules of `pigeon-core`. Map:
//! account and device lists: [`identity`], [`recovery`], [`linking_code`], [`linking`],
//! [`new_device_draft`], [`revocation`], [`own_devices`], `own_list`, [`own_recheck`],
//! `device_account`; messages and contacts: [`messenger`], [`contacts`], [`contact_card`],
//! [`messaging_target`] (ADR 0021 section 2.16), the names that look equal: [`NameKey`],
//! `registration` (ADR 0021 section 2.3), `peer`; the owned `'static` handle for a binding or a
//! client, which runs a profile on a thread of its own: [`handle`] (ADR 0028 section 2.9); storage:
//! [`profile`] (spec section 3.3), `mailbox_vault` (ADR 0021 section 2.1); network: [`port`],
//! [`error`], [`directory`], the networks a node serves: [`NetworkAtNode`], [`node_roles`]
//! (ADR 0021 section 2.13), [`protocol_floor`] (ADR 0012 section 10.2, row V10). The adapters of
//! the node ports are a crate of their own (ADR 0028 section 2.4).
//!
//! The own mailbox is read only through `ProfileInbox::open_or_link` and [`Receiver::poll`], which
//! ask the linking state first (ADR 0025 section 2.8.4, rule A1). The witnesses of the port methods
//! ([`port::SendPermit`], [`port::PreActivationPermit`], [`port::ViaClient`]; ADR 0027 sections 2.2
//! and 2.4) are defined beside their only makers and re-exported by [`port`].

#![deny(missing_docs, clippy::exhaustive_enums, clippy::exhaustive_structs)]

// `faulty.rs` is also included by the integration tests, where this crate is `pigeon_sdk`; the
// alias lets the one file name its imports the same way in both.
#[cfg(test)]
extern crate self as pigeon_sdk;

mod closing;
pub mod contact_card;
pub mod contacts;
mod device_account;
pub mod directory;
pub mod error;
#[cfg(test)]
pub mod faulty;
#[cfg(test)]
#[path = "faulty/mailbox/tests.rs"]
mod faulty_mailbox_tests;
#[cfg(test)]
#[path = "faulty/tests.rs"]
mod faulty_tests;
pub(crate) mod grant_node;
pub mod handle;
#[cfg(test)]
mod hedge_probe;
#[cfg(test)]
mod hook_slot;
mod identifiers;
pub mod identity;
pub mod linking;
pub mod linking_code;
pub(crate) mod mailbox_vault;
pub mod messaging_target;
pub mod messenger;
mod name_key;
pub mod new_device_draft;
pub mod node_address;
mod node_networks;
pub mod node_roles;
pub mod own_devices;
mod own_doc;
pub(crate) mod own_list;
pub mod own_recheck;
mod peer;
pub mod port;
pub mod profile;
pub mod protocol_floor;
mod public_profile;
pub mod recovery;
pub(crate) mod registration;
pub mod revocation;
#[cfg(test)]
mod scripted;
mod size_class;
#[cfg(test)]
mod test_broken_records;
#[cfg(test)]
mod test_file_system;
#[cfg(test)]
mod test_files;
#[cfg(test)]
mod test_network;
#[cfg(test)]
mod test_open_files;
#[cfg(test)]
mod test_profile_net;
#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the unit tests of this crate use more of the module than the scene does"
    )
)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "a failed step of a test scene is a failed test; the module is compiled only for tests"
)]
pub mod test_support;
#[cfg(test)]
mod test_type_probes;
#[cfg(test)]
mod test_wait;
mod text_display;
mod verified_own_list;

/// The number of display groups the 64 seed characters are split into (ADR 0001 section 2.14,
/// "Seed confirmation"): the value of the account creation of `pigeon-crypto`.
pub const SEED_GROUP_COUNT: usize = pigeon_crypto::creation::GROUP_COUNT;
/// The seed characters per display group, before the check letter of the group (spec section
/// 3.13.1).
pub const SEED_GROUP_LEN: usize = pigeon_crypto::creation::GROUP_LEN;
/// The most one-time prekeys one publication carries (ADR 0014 section 2.8): the wire limit of
/// `pigeon-proto`.
pub const MAX_ONE_TIME_PREKEYS_PER_PUBLISH: usize =
    pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

/// The most bytes of the text of a public invitation, its line end included: a front end reads no
/// more than this from a file or from standard input before it hands the text to
/// [`Profile::keep_admission_token`].
pub const MAX_INVITATION_TEXT_BYTES: usize = pigeon_proto::invitation::MAX_TEXT_BYTES;

pub use pigeon_proto::identity_records::{MAX_BIO_CHARS, MAX_DISPLAY_NAME_BYTES};
pub use pigeon_proto::invitation::holds_invitation_prefix;

pub use contact_card::{ContactCard, ContactCardError};
pub use contacts::StoredContact;
pub use device_account::DeviceAccount;
pub use handle::{
    AccountsWithUnsent, CheckCodeText, CheckCodeTextError, ContactAddedBy, ContactHasWritten,
    ContactListCursor, ContactListPage, ContactListPageSize, ContactNameChange, ContactNameChanges,
    ContactNames, ContactRow, ContactTrustState, DeletedMessageRequests, GatePassword,
    GatePasswordError, Handle, HandleError, HandleLimits, LinkConfirmation, LinkedView,
    LinkingCodeText, LinkingCodeTextError, LinkingStatus, LocalContactName, LocalContactNameError,
    MessageRequestCursor, MessageRequestName, MessageRequestPage, MessageRequestPageSize,
    MessageRequestPageSizeError, MessageRequestRow, NewPassword, OfferId, OfferStarted,
    OutgoingText, OutgoingTextError, ReceiverId, StoredUnsentText, TypedSafetyNumber, UnsentText,
    UnsentTextList, draws_nothing,
};
pub use identifiers::{
    AccountId, AccountKeys, DeviceAuthPublicKey, DeviceFingerprint, DeviceId, DeviceSet,
    IdentityPqPublicKey, IdentityPublicKey, LinkingTemporaryId, NetworkId, RecordKind,
    RegistrationId, RemoteDevice, SafetyNumber, VerifiedDeviceList, VerifiedIdentityDoc,
};
pub use identity::{
    AccountCreation, Confirmation, ConfirmedIdentity, ConfirmedProfile, DeviceIdentity,
    JoinNetworkError, JoinedNetwork, OpenedAccount, PendingIdentity, PublishRequest, Published,
    ReconcileError, Reconciled, ResendOutcome, UnfinishedProfile, UnfinishedState, begin_identity,
};
pub use linking::{
    Invitation, LinkingError, OwnProfilePart, PollOutcome, SendError, connect_to_node,
};
pub use linking_code::{LinkingCode, LinkingCodeError};
pub use messaging_target::{AsMessagingTarget, KeptNodesChange, MessagingTarget, TargetProvenance};
pub use messenger::{
    CopyOfRow, DeliveryState, DeviceDelivery, DroppedReason, FailedReason, HistoryRowId,
    InboxReads, KeptText, MessageId, MessageRequestText, MessageRequestTexts, Messenger, OutboxCap,
    QueuedCopyRef, Receiver, ResendReport, RowDelivery, SourceRead, ToSendKinds,
};
pub use name_key::NameKey;
pub use node_networks::{NetworkAtNode, NetworkStanding};
pub use node_roles::NodeRoles;
pub use own_devices::{OwnDeviceRow, OwnDeviceState, refuse_signing_unless_allowed};
pub use own_recheck::{NetworkNodes, OwnListRecheck, RecheckSettings};
pub use pigeon_crypto::random::check_generator;
pub use pigeon_crypto::self_test::run as self_test;
pub use profile::{
    AuthorizationError, AuthorizationMethod, ContactTrust, InboxError, InboxOutcome,
    MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, MessageSender, NetworkUse, NetworkUseEnded,
    PasswordChanged, Profile, ProfileError, ProfileRemoved, RestoreStanding, RetentionError,
    RetentionSetting, RotationDelay, RotationDelayError, StoredNode, StoredProfile,
    UnreachedNetwork, UnreachedReason, UserAuthorization,
    contact_device_notices::{
        ContactDeviceChange, ContactDeviceChangeError, ContactDeviceChangeKind,
    },
    environment::UnlockBudget,
    own_exit::OwnExitError,
    own_observation::{
        AnswerError, ChangeId, NoticeAnswer, NoticeAnswerState, NoticeId, OwnDeviceEvent,
        OwnDeviceEvents, OwnDeviceNotice, OwnDeviceNoticeKind, StoredNotice,
    },
    pending_publication::FirstPublication,
    prekeys::PublicationStatus,
};
pub use public_profile::{
    ContactProfileFetch, OwnProfile, PictureView, ProfileEdit, ProfilePicture, PublicProfile,
};
pub use recovery::{
    FindRefused, Recovered, RecoveryCandidate, RecoveryError, RecoverySeed, begin_recovery,
};
pub use registration::{PendingRotation, RotationRetryCause};
pub use revocation::{RevocationError, RevocationReach, Revoked};
pub use size_class::SizeClass;
pub use text_display::{escape_for_terminal, lowercase_hex};
pub use verified_own_list::VerifiedOwnList;
