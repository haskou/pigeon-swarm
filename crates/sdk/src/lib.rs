// SPDX-License-Identifier: AGPL-3.0-only
//! Stable public API and event stream.
//!
//! Skeleton slice (PS-016): [`Messenger`] publishes an inbox on a node and
//! sends an end-to-end encrypted message to a contact card; [`Receiver`] reads
//! the inbox. The domain rules live in `pigeon-core`; this crate adds the
//! network:
//!
//! - [`contacts`]: a contact with the signed records the profile last accepted,
//!   verified again on load; the contact rules decide on every record received
//!   for a contact (ADR 0011 section 2.6, merge list);
//! - [`mailbox_vault`]: where the mailbox keys of the device live, sealed in the
//!   store, one mailbox key and write key per network (ADR 0021 section 2.1); the
//!   device authentication key is no mailbox key any more, so a messenger can
//!   register only a fresh mailbox key (PS-501; the rule of PS-392 reversed);
//! - [`node_roles`]: which reachable node takes the own-mailbox connections
//!   (class U) and which the outbound ones (class N), different nodes whenever
//!   two are reachable (ADR 0021 section 2.13);
//! - `registration`: registering a mailbox on its class U node and rotating to
//!   the next version when the node refuses the record (ADR 0021 section 2.3);
//! - [`profile`]: the profile of a device on disk, opened with the local password
//!   (spec §3.3), which yields its `DeviceState`;
//!   `Profile::inbox` yields a `ProfileInbox`, whose `open_or_link` and
//!   [`Receiver::poll`] (which ask the one linking state of the profile, PS-725
//!   and PS-730) are the only public ways to read the own mailbox: they ask the
//!   linking handler first (PS-697) and then the crate-private `open` (PS-482, replacing
//!   `open_from_device`; crate-private since PS-716). A first message carries
//!   the sender's signed records and its session binding, `open` verifies them
//!   with no node lookup, stores the sender as a contact and spends the
//!   one-time prekey in one database transaction, and only then returns the
//!   plaintext (ADR 0011 section 2.6). `ReceiveError` gained `Records` and
//!   `NoActiveHolder` for that;
//! - [`port`]: the traits the use cases need from a node connection (the two
//!   mailbox classes and the directory);
//! - `transport`: one authenticated `libp2p` connection, shared by the adapters;
//! - [`libp2p_node`]: the adapter that speaks `/pigeon/mailbox/1` over libp2p,
//!   and only that version;
//! - `pigeon_net::mailbox_v1`: the request-response framing used by that adapter;
//! - [`directory_node`]: the same for
//!   `/pigeon/directory/0` (ADR 0014), on the wire layer of `pigeon-net`;
//! - [`directory`]: typed calls of that protocol;
//! - [`identity`]: create an identity, show its seed once, publish its records
//!   and prekeys (flow F01), and, as an owner device, publish the merged `DeviceList` v+1 when a
//!   received list carries a tombstone the served one lacks, or the node
//!   answered `STALE` or `CONFLICT` (`DeviceIdentity::reconcile_device_list`,
//!   ADR 0014 follow-up F6, card PS-593);
//! - [`linking_code`]: the `psw1` text code of a device-linking invitation, one
//!   writer and one parser (ADR 0025 section 2.4);
//! - [`linking`]: the invitation of the new device: publish first, show the code,
//!   poll the intro queue, restart on `DENIED`, close on success, cancel and
//!   expiry (ADR 0025, flow F06 part 1);
//! - [`recovery`]: recover the identity on a new device with the seed: fetch and
//!   verify the `IdentityDoc` and `DeviceList`, refuse a seed no node knows,
//!   list the device under the lowest free id and publish its bundle, or go on
//!   from the kept profile when the recovery stopped after the node took the
//!   list (flow F08, cards PS-026 and PS-693);
//! - `peer` (crate-private): the record verifiers and the one bundle fetch that
//!   the contact rules and the send path of the profile share. No public call
//!   resolves a peer without the contact rules, which mark an identity change
//!   of a held contact (spec section 3.2, "Verification").
//!
//! Module graph, without cycles: [`error`] ← [`port`] ← `registration` ←
//! [`messenger`] (which also uses [`mailbox_vault`] and [`node_roles`]);
//! `pigeon_net` codecs ← {[`libp2p_node`], [`directory_node`]} (which
//! implement [`port`]) ← `transport`;
//! [`port`] ← [`directory`] ← {[`identity`], `peer`};
//! [`linking_code`] ← [`linking`] (which uses [`port`] and is implemented by
//! [`libp2p_node`]). The witnesses the port methods take
//! ([`port::SendPermit`], [`port::PreActivationPermit`], [`port::ViaClient`],
//! ADR 0027 sections 2.2 and 2.4) are defined next to their only makers, in
//! [`mailbox_vault`], [`linking`] and [`directory`], and re-exported by
//! [`port`]: the one edge back, which carries only those types.

#![deny(missing_docs)]

pub mod contact_card;
pub mod contacts;
mod device_account;
pub mod directory;
pub mod directory_node;
pub mod error;
#[cfg(test)]
mod hedge_probe;
#[cfg(test)]
mod hook_slot;
pub mod identity;
pub mod libp2p_node;
pub mod linking;
pub mod linking_code;
pub mod mailbox_vault;
pub mod messenger;
pub mod new_device_draft;
pub mod node_roles;
pub mod own_devices;
pub(crate) mod own_list;
pub mod own_recheck;
mod peer;
pub mod port;
pub mod profile;
pub mod recovery;
pub(crate) mod registration;
pub mod revocation;
#[cfg(test)]
mod scripted;
#[cfg(test)]
mod test_files;
#[cfg(test)]
mod test_network;
#[cfg(test)]
mod test_seed;
#[cfg(test)]
mod test_signing;
pub(crate) mod transport;

pub use contact_card::{ContactCard, ContactCardError};
pub use contacts::StoredContact;
pub use device_account::DeviceAccount;
pub use identity::{
    AccountCreation, Confirmation, ConfirmedIdentity, DeviceIdentity, PendingIdentity,
    PublishRequest, Published, ReconcileError, Reconciled, begin_identity,
};
pub use libp2p_node::Libp2pConnector;
pub use linking::{Invitation, LinkingError, PollOutcome, SendError, connect_to_node};
pub use linking_code::{LinkingCode, LinkingCodeError};
pub use mailbox_vault::{DatabaseVault, MailboxVault, SharedVault};
pub use messenger::{Messenger, Receiver};
pub use node_roles::NodeRoles;
pub use own_devices::{OwnDeviceRow, OwnDeviceState, refuse_signing_unless_allowed};
pub use own_recheck::{NetworkNodes, OwnListRecheck, RecheckSettings};
pub use pigeon_core::{own_list::VerifiedOwnList, payload::SizeClass};
pub use pigeon_crypto::creation::{GROUP_COUNT as SEED_GROUP_COUNT, GROUP_LEN as SEED_GROUP_LEN};
pub use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind,
};
pub use pigeon_crypto::kdf::UnlockBudget;
pub use pigeon_crypto::random::check_generator;
pub use pigeon_crypto::safety_number::SafetyNumber;
pub use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, device_fingerprint::DeviceFingerprint,
    registration_id::RegistrationId,
};
pub use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
pub use pigeon_proto::identity_records::NetworkId;
pub use pigeon_store::contact_device_notices::ContactDeviceNotice;
pub use pigeon_store::device_state::DeviceState;
pub use pigeon_store::own_device_notices::{ChangeId, NoticeId, StoredNotice};
pub use profile::{
    AuthorizationError, AuthorizationMethod, ContactTrust, InboxError, InboxOutcome, MessageSender,
    Profile, ProfileError, RotationDelay, RotationDelayError, UserAuthorization,
    contact_device_notices::{ContactDeviceEvent, ContactDeviceEvents},
    own_exit::OwnExitError,
    own_observation::{AnswerError, OwnDeviceEvent, OwnDeviceEvents},
    pending_publication::PublicationStatus,
};
pub use recovery::{Recovered, RecoveryCandidate, RecoveryError, begin_recovery};
pub use registration::{PendingRotation, RotationRetryCause};
pub use revocation::{RevocationError, Revoked};
