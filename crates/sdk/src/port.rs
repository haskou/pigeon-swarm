// SPDX-License-Identifier: AGPL-3.0-only
//! What the sdk needs from a node: mailbox connections by class (ADR 0021 section 2.13), a
//! directory connection (`/pigeon/directory/0`), and a way to open each.
//!
//! The mailbox protocol `/pigeon/mailbox/1` is split by **connection class** in the types, so code
//! that holds a class N connection cannot send a class U request on it. [`OwnMailboxNode`] is
//! class U: `Register` and `Get` of the own mailboxes, which prove possession of a key only this
//! device holds and name no account. [`OutboundNode`] is class N: `Put` into the mailbox of a
//! contact, whose clear envelope header names the sender. The device authentication key is no
//! mailbox key (ADR 0021 section 2.1): reading and registering take `MK`, writing takes `WK`.
//!
//! Every method that sends for the account, or signs with the device key, takes a [`SendPermit`]
//! by value: the `Ok` of the removed-state refusal (ADR 0027 section 2.4), so a removed device
//! sends nothing and one refusal covers one send (`put` takes a [`PutPermit`]). The directory
//! connection takes a [`ViaClient`] that only [`DirectoryClient`](crate::directory::DirectoryClient)
//! makes, so no request reaches a node past the typed calls (ADR 0027 section 2.2).

use std::future::Future;

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    identity_records::{
        device_list::RemoteDevice,
        linking_bundle::{temporary::TemporaryIdentity, verified::VerifiedLinkingBundle},
    },
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, IntroTicket, LinkingBundleBytes, MailboxBlobDigests},
};

use crate::error::{IntroSendError, TransportError};

mod own_intro_queue;

pub use crate::{directory::ViaClient, linking::PreActivationPermit, mailbox_vault::SendPermit};
pub use own_intro_queue::{IntroSigner, OwnIntroQueue};

/// What [`OutboundNode::put`] takes: the [`SendPermit`] of a device of the
/// account, or the [`PreActivationPermit`] of a new device that puts its
/// linking reply before it is a device of the account (ADR 0025 section
/// 2.8.4). Every other send takes exactly one permit type.
pub enum PutPermit<'a> {
    /// A put for the account by a device that is not removed.
    Account(SendPermit<'a>),
    /// The linking reply of a new device, made from its accepted provisioning.
    PreActivation(PreActivationPermit<'a>),
}

impl<'a> From<SendPermit<'a>> for PutPermit<'a> {
    fn from(permit: SendPermit<'a>) -> Self {
        Self::Account(permit)
    }
}

impl<'a> From<PreActivationPermit<'a>> for PutPermit<'a> {
    fn from(permit: PreActivationPermit<'a>) -> Self {
        Self::PreActivation(permit)
    }
}

/// A connection of class U (ADR 0021 section 2.13): requests that prove
/// possession of a key only this device holds and that name no account. It
/// serves the device's own mailboxes, and no other request.
pub trait OwnMailboxNode: Send {
    /// Registers a mailbox with its signed registration record (ADR 0021
    /// section 2.3). The node answers `DENIED` for every refusal of the record
    /// itself (a version at or below its floor, a removed registration, the
    /// held version with other bytes), so a caller cannot tell them apart.
    /// `permit` is spent by this one registration.
    fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Reads the blobs of the mailbox of `mailbox_key`, oldest first, proving the right to read
    /// with a challenge signed by that key (ADR 0021 section 2.4). Reading removes nothing.
    fn fetch(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send;

    /// Confirms that the blobs with `digests` were processed, so the node deletes them
    /// (`ConfirmMailbox`, ADR 0021 sections 2.8 and 2.11). The mailbox key signs its own mailbox
    /// id, `confirm_ts_ms` (the reader's clock, milliseconds since the Unix epoch) and `digests`;
    /// the confirm names no node and has no challenge, so every node of the swarm applies the same
    /// one. A digest the node no longer holds is not an error; a `confirm_ts_ms` more than the
    /// replay window ahead of the node's clock is [`TransportError::TimestampRefused`] with the
    /// node's time.
    fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}

/// A connection of class N (ADR 0021 section 2.13): requests that name an
/// account or reach another party's mailbox.
pub trait OutboundNode: Send {
    /// Stores one padded blob in `mailbox`, with the write proof of `write_key`
    /// at `timestamp_ms` on the sender's clock (ADR 0021 section 2.5).
    /// `permit` is spent by this one put.
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}

/// Opens connections to nodes by address, one class at a time. Every call opens
/// a connection of its own with a fresh peer id (ADR 0018 option A): a class U
/// connection and a class N connection never share one.
pub trait NodeConnector: Send + Sync {
    /// The class U connection type this connector opens.
    type Own: OwnMailboxNode;
    /// The class N connection type this connector opens.
    type Outbound: OutboundNode + IntroNode;

    /// Connects to the node at `address` for the device's own mailboxes (the
    /// form of the address is the connector's own; for the libp2p adapter it is
    /// a multiaddr ending in `/p2p/<peer-id>`).
    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send;

    /// Connects to the node at `address` to write into another party's mailbox.
    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send;
}

/// A connection of class N (ADR 0021 section 2.13) that speaks the
/// device-linking requests of ADR 0025 section 2.5 and the intro requests that
/// carry the provisioning (ADR 0021 section 2.7, "Linking a device").
///
/// Both devices of a linking use it, on connections of their own: the new device publishes, reads
/// and closes; the existing device fetches, reserves a ticket and puts the provisioning. The new
/// device has no account yet, so nothing it sends is class U (ADR 0025 section 2.5). The proofs are
/// signed here, from the secret types that own the keys, over [`LinkingNode::node_peer_id`], the
/// peer id the handshake proved (never one taken from a message).
pub trait LinkingNode: Send {
    /// The bytes of the node's peer id, as the handshake of this connection
    /// proved it (ADR 0025 section 2.7, E2).
    fn node_peer_id(&self) -> Vec<u8>;

    /// Publishes the temporary bundle (`PublishLinkingBundle`, ADR 0025 section 2.6.1). A
    /// `created_at_ms` outside the node's window is [`TransportError::TimestampRefused`].
    ///
    /// No [`SendPermit`], nor on [`LinkingNode::close_linking`] and
    /// [`LinkingNode::confirm_linking_intro`]: the request is signed by a temporary identity and
    /// never for the account; a removed device may link again (ADR 0027 section 2.4).
    fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Fetches the bundle of `account_id`, the temporary account a code names
    /// (`FetchLinkingBundle`, section 2.6.4). The 1 881 bytes are unchecked:
    /// the caller verifies them against the code before it trusts any field.
    fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> impl Future<Output = Result<LinkingBundleBytes, TransportError>> + Send;

    /// Withdraws the invitation of `identity` (`CloseLinking`, section 2.6.5): proves possession of
    /// the temporary device key over this node and a `LINKING_CLOSE` nonce.
    fn close_linking(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Takes a ticket for the temporary queue of a verified bundle (`ReserveIntro` with the
    /// temporary account and device 1, ADR 0025 section 2.7 E9). Taking the bundle, not raw ids,
    /// means only a bundle the existing device verified (E5) can be written to. `permit` is spent
    /// by this one reservation: the existing device sends for the account.
    fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<IntroTicket, TransportError>> + Send;

    /// Puts one provisioning blob into the temporary queue of a verified
    /// bundle, with the ticket of [`LinkingNode::reserve_linking_intro`] on the
    /// same connection (`PutIntro`). `permit` is spent by this one put.
    fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Reads the temporary queue of `identity` (`ReadIntro`) with an "intro read" challenge signed
    /// by the temporary device key over this node and that nonce. Reading removes nothing. The node
    /// ends the answer at 64 blobs or 1 MiB of blob bytes. The names it sends with the blobs are
    /// not returned: the caller names each blob from its bytes and trusts no name it was told (ADR
    /// 0025 section 2.8.3).
    fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send;

    /// Deletes the blobs named by `names` from the temporary queue of `identity`
    /// (`ConfirmLinkingIntro`, ADR 0025 section 2.6.8): the names are signed with the temporary
    /// device key over this node and a fresh "intro read" nonce. A name the queue no longer holds
    /// is not an error.
    fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}

/// A connection of class N (ADR 0021 section 2.13) that leaves an intro blob
/// in the queue of a contact's device and reads the queue of the own device
/// (ADR 0021 section 2.7).
///
/// Both calls are class N: the first names another party's account, and the read names the own
/// account, which a class U connection must never do (section 2.13). The proof of a read is signed
/// through the [`IntroSigner`] of the [`OwnIntroQueue`], over the peer id the handshake proved,
/// never one taken from a message or an address.
///
/// The queue key and the wire carry no device key, so a stale [`RemoteDevice`] reaches whoever
/// holds that device id at the node now: the safety of the content is the device-bound session of
/// the message layer, and the node refuses a revoked key when it issues a ticket. A ticket lives
/// 30 seconds (ADR 0021 section 2.7), so the reservation and the put run back to back on one
/// connection. Every refusal of a reservation costs the node the same work (ADR 0021 section 2.14).
pub trait IntroNode: Send {
    /// Leaves `blob` in the intro queue of `device`: takes a ticket and spends it on one put, both
    /// on this connection. The ticket is not in the signature on purpose: it belongs to one blob
    /// and lives only inside this call, so no caller can keep one, spend it twice or put on another
    /// connection. `device` is the active holder of a device id in a verified `DeviceList`
    /// ([`RemoteDevice`] is made by nothing else), so the ids are never raw numbers a caller typed.
    /// Tickets are scarce (a few per requester and device): a blob no node would store is refused
    /// before one is taken. `permit` is spent by this one send, a send for the account.
    ///
    /// # Errors
    /// [`IntroSendError::BlobSizeRefused`] before anything is sent;
    /// [`IntroSendError::TicketRefused`], [`IntroSendError::PutRefused`],
    /// [`IntroSendError::QueueFull`] for the three refusals of the node;
    /// [`IntroSendError::Transport`] for the rest.
    fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send;

    /// Reads the intro queue of the own device with an "intro read" challenge signed by the device
    /// key over this node and that nonce. Reading removes nothing (the confirm is another request).
    /// The node ends the answer at 64 blobs or 1 MiB of blob bytes and the client holds it to that
    /// in one capped reader: the answer is never read past the response cap, the entries are
    /// counted before protobuf runs (more than 64 blobs is refused there), and the 1 MiB total is
    /// checked after the parse and before anything is returned. The names the node sends with the
    /// blobs are not returned: the caller names each blob from its bytes and trusts no name it was
    /// told. `permit` is spent by this one read: a removed device signs nothing with the device key
    /// (ADR 0027 section 2.4).
    ///
    /// # Errors
    /// [`TransportError::Rejected`] with `DENIED` when the node refuses the proof, does not serve
    /// the device or has revoked its key. That is never an empty answer: an empty queue is `Ok`
    /// with no blobs, and a refusal must not look like one.
    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send;

    /// Confirms that the blobs named by `names` of the own intro queue were processed, so the node
    /// deletes them and gives their share back (`ConfirmIntro`, ADR 0021 section 2.7): the names
    /// are signed with the device key over this node and a fresh "intro read" nonce. A name the
    /// queue no longer holds is not an error. `permit` is spent by this one confirm: a removed
    /// device signs nothing with the device key (ADR 0027 section 2.4).
    ///
    /// # Errors
    /// [`TransportError::Rejected`] with `DENIED` when the node refuses the proof, does not serve
    /// the device or has revoked its key.
    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        names: &IntroBlobNames,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}

/// Opens connections of [`LinkingNode`] by address. Every call opens a
/// connection of its own with a fresh peer id (ADR 0018 option A).
pub trait LinkingConnector: Send + Sync {
    /// The connection type this connector opens.
    type Node: LinkingNode;

    /// Connects to the node at `address`, a multiaddr ending in
    /// `/p2p/<peer-id>`. The connection must be authenticated as that peer;
    /// a node that proves another peer id is an error (ADR 0025 section 2.7,
    /// E2).
    fn connect_linking(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send;
}

/// One authenticated connection to a node's directory (`/pigeon/directory/0`,
/// ADR 0014): it carries one typed request and returns one typed response.
pub trait DirectoryNode: Send {
    /// The bytes of the node's peer id, as the handshake of this connection
    /// proved it. A prekey batch is signed for this node and no other.
    fn node_peer_id(&self) -> Vec<u8>;

    /// Sends one request and waits for its response. `via` is made only by
    /// [`DirectoryClient`](crate::directory::DirectoryClient), so every request goes through its
    /// typed calls and the permits they take (ADR 0027 section 2.2); a double of the node forwards
    /// the one it got.
    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send;
}

/// Opens connections to the directory of nodes by address.
pub trait DirectoryConnector: Send + Sync {
    /// The connection type this connector opens.
    type Node: DirectoryNode;

    /// Connects to the directory of the node at `address` (for the libp2p
    /// client a multiaddr ending in `/p2p/<peer-id>`).
    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send;
}

/// `impl IntroNode for $node` for a unit-test double that has no intro queue:
/// a read finds it empty and a send is refused a ticket.
#[cfg(test)]
macro_rules! impl_no_intro_queue {
    ($node:ty) => {
        impl $crate::port::IntroNode for $node {
            fn send_intro(
                &mut self,
                _device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
                _blob: Vec<u8>,
                _permit: $crate::port::SendPermit<'_>,
            ) -> impl std::future::Future<Output = Result<(), $crate::error::IntroSendError>> + Send
            {
                std::future::ready(Err($crate::error::IntroSendError::TicketRefused))
            }

            fn read_own_intro(
                &mut self,
                _own: &$crate::port::OwnIntroQueue<'_>,
                _permit: $crate::port::SendPermit<'_>,
            ) -> impl std::future::Future<
                Output = Result<Vec<Vec<u8>>, $crate::error::TransportError>,
            > + Send {
                std::future::ready(Ok(Vec::new()))
            }

            fn confirm_own_intro(
                &mut self,
                _own: &$crate::port::OwnIntroQueue<'_>,
                _names: &pigeon_proto::mailbox_v1::IntroBlobNames,
                _permit: $crate::port::SendPermit<'_>,
            ) -> impl std::future::Future<Output = Result<(), $crate::error::TransportError>> + Send
            {
                std::future::ready(Ok(()))
            }
        }
    };
}

#[cfg(test)]
pub(crate) use impl_no_intro_queue;

/// `impl DirectoryConnector for $connector` with a node that never answers, for
/// a unit-test connector that has no directory.
#[cfg(test)]
macro_rules! impl_no_directory {
    ($connector:ty) => {
        impl $crate::port::DirectoryConnector for $connector {
            type Node = $crate::port::NoDirectoryNode;

            fn connect_directory(
                &self,
                _address: &str,
            ) -> impl std::future::Future<
                Output = Result<$crate::port::NoDirectoryNode, $crate::error::TransportError>,
            > + Send {
                std::future::ready(Ok($crate::port::NoDirectoryNode))
            }
        }
    };
}

#[cfg(test)]
pub(crate) use impl_no_directory;

/// A directory connection of a unit test that never answers.
#[cfg(test)]
pub(crate) struct NoDirectoryNode;

#[cfg(test)]
impl DirectoryNode for NoDirectoryNode {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}
