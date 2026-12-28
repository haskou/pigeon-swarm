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

use std::{future::Future, time::Duration};

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    admission_token::AdmissionToken,
    clock::MaybeSend,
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

use crate::{
    error::{IntroSendError, TransportError},
    identifiers::NetworkId,
};

mod access_list;
mod node_probe;
mod notify_wait;
mod own_intro_queue;

pub use crate::profile::capability::{AccessSigner, IntroSigner, NetworkEntry};
pub use crate::{directory::ViaClient, linking::PreActivationPermit, mailbox_vault::SendPermit};
pub use access_list::AccessList;
pub use node_probe::{NodeProbe, ProbedNode};
pub use notify_wait::{NoticeEvent, NotifyError};
pub use own_intro_queue::OwnIntroQueue;

/// How long one read of the own mailbox or of the own intro queue is worth waiting for, counted
/// from the sending of its first request: 60 s, twice the limit of one request, because a read is
/// two (ADR 0021 section 2.14, "The client connection"). The connection ends an older read as timed
/// out, also when a request of it was sent again after a lost connection, and the receiver neither
/// waits for one nor goes on with a round that has an older outcome.
pub const READ_LIMIT: Duration = Duration::from_secs(60);

/// What [`OutboundNode::put`] takes: the [`SendPermit`] of a device of the
/// account, or the [`PreActivationPermit`] of a new device that puts its
/// linking reply before it is a device of the account (ADR 0025 section
/// 2.8.4). Every other send takes exactly one permit type.
#[expect(
    clippy::exhaustive_enums,
    reason = "the two witnesses a put needs (an account send permit or a pre-activation permit): a new one has to break every adapter that matches it"
)]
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
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;

    /// The `PeerId` this connection was authenticated as by its handshake: the node itself,
    /// never an address that was configured or learned as text. The token of an invitation
    /// goes only to the node that issued it, and this is the one value that says which node
    /// answers (ADR 0021 section 2.3.1).
    ///
    /// `None` for a connection that cannot name its node: it never gets a token, and no mailbox is
    /// registered on it, because the record of the accepted version is kept by this id (ADR 0021
    /// section 2.3).
    fn node_peer_id(&self) -> Option<Vec<u8>>;

    /// As [`OwnMailboxNode::register`], with `token` in the request: the admission token of an
    /// invitation, sent only to the node that issued it (ADR 0021 sections 2.3.1 and 2.13.1).
    /// `permit` is spent by this one registration.
    ///
    /// The provided answer is a refusal, never a registration without the token: a connection
    /// that cannot send it must not fall back to a plain `Register` that the caller would take
    /// for the one it asked for. The refusal is no "no answer" (the node was never asked).
    fn register_admitted(
        &mut self,
        _record: &MailboxRegistration,
        _token: &AdmissionToken,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        std::future::ready(Err(TransportError::build(AdmittedRegisterUnsupported)))
    }

    /// Reads the blobs of the mailbox of `mailbox_key`, oldest first, proving the right to read
    /// with a challenge signed by that key (ADR 0021 section 2.4). Reading removes nothing.
    fn fetch(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend;

    /// As [`OwnMailboxNode::fetch`], but it goes on with the read of the same mailbox that an
    /// earlier call left out, if one did: a call that was dropped while the node was asked leaves
    /// its read with the connection. The answer may then be older than this call, but not older
    /// than the first call of that read. With no such read it asks anew.
    ///
    /// [`OwnMailboxNode::fetch`] always asks anew and drops a read that was left out, so its answer
    /// is never older than the call. The provided answer is that call: a connection that keeps no
    /// read is slow on a slow line and never wrong.
    ///
    /// # Errors
    /// As [`OwnMailboxNode::fetch`]; [`TransportError::TimedOut`] when a request of the read, or
    /// the read ([`READ_LIMIT`]), is over its time, however many calls waited for it.
    fn fetch_on(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        self.fetch(mailbox_key)
    }

    /// Confirms that the blobs with `digests` were processed, so the node deletes them
    /// (`ConfirmMailbox`, ADR 0021 sections 2.8 and 2.11). The mailbox key signs its own mailbox
    /// id, `confirm_ts_ms` (the reader's clock, milliseconds since the Unix epoch) and `digests`;
    /// the confirm names no node and has no challenge, so every node of the swarm applies the same
    /// one. A digest the node no longer holds is not an error; a `confirm_ts_ms` more than the
    /// replay window ahead of the node's clock is [`TransportError::TimestampRefused`] with the
    /// node's time.
    ///
    /// A connection that holds its reads ([`OwnMailboxNode::fetch_on`]) holds this request too: a
    /// call for the same mailbox and digests goes on with the one that a dropped call left out,
    /// whatever time each of them names. A refusal ends it.
    fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;

    /// Subscribes to the notify stream of the own mailbox of `mailbox_key` on this connection
    /// and reads the status (ADR 0036 section 2.4, "Subscribing"). `Ok` means the stream is up:
    /// the status `0x00` was read and answered, and [`OwnMailboxNode::next_mailbox_notice`] reports
    /// its frames. Dropping the future before it ends leaves no stream. The proof is signed inside
    /// the adapter from the key lent for this call.
    ///
    /// The provided answer is [`NotifyError::Unsupported`]: a connection with no stream is polled.
    ///
    /// # Errors
    /// [`NotifyError`]; every error leaves the connection without a stream and usable for
    /// requests.
    fn subscribe_mailbox(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<(), NotifyError>> + MaybeSend {
        async { Err(NotifyError::Unsupported) }
    }

    /// Waits for the next frame of the held stream: a [`NoticeEvent::Notice`] for the notices
    /// that arrived since the last call (any number give one), [`NoticeEvent::Ended`] once the
    /// stream is over and for every call after, and when no stream was ever up. Cancel safe: a
    /// dropped call loses no notice.
    fn next_mailbox_notice(&mut self) -> impl Future<Output = NoticeEvent> + MaybeSend {
        async { NoticeEvent::Ended }
    }
}

/// Why a connection refused to send a `Register` with a token: it has no way to.
#[derive(Debug, thiserror::Error)]
#[error("this connection cannot send an admission token")]
struct AdmittedRegisterUnsupported;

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
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;
}

/// Opens connections to nodes by address, one class at a time. Every call opens
/// a connection of its own with a fresh peer id (ADR 0018 option A): a class U
/// connection and a class N connection never share one.
///
/// Every connection names its network, and there is no way from a private network to the public one:
/// a connection whose network the node did not open is an error, and nothing else is sent on it
/// (ADR 0038 section 2.1). A connection of class N to a private network proves the account before its
/// first request, once the handshake proved the node of the address (ADR 0039 section 2.1). One of
/// class U never proves it: nothing on it names an account.
pub trait NodeConnector: Send + Sync {
    /// The class U connection type this connector opens.
    type Own: OwnMailboxNode;
    /// The class N connection type this connector opens.
    type Outbound: OutboundNode + IntroNode;

    /// Connects to the node at `address` for the device's own mailbox in `network` (the
    /// form of the address is the connector's own; for the libp2p adapter it is
    /// a multiaddr ending in `/p2p/<peer-id>`).
    fn connect_own(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + MaybeSend;

    /// Connects to the node at `address` in the network of `entry` to write into another party's
    /// mailbox or intro queue, or to read the own intro queue.
    fn connect_outbound(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + MaybeSend;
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
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;

    /// Fetches the bundle of `account_id`, the temporary account a code names
    /// (`FetchLinkingBundle`, section 2.6.4). The 1 881 bytes are unchecked:
    /// the caller verifies them against the code before it trusts any field.
    fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> impl Future<Output = Result<LinkingBundleBytes, TransportError>> + MaybeSend;

    /// Withdraws the invitation of `identity` (`CloseLinking`, section 2.6.5): proves possession of
    /// the temporary device key over this node and a `LINKING_CLOSE` nonce.
    fn close_linking(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;

    /// Takes a ticket for the temporary queue of a verified bundle (`ReserveIntro` with the
    /// temporary account and device 1, ADR 0025 section 2.7 E9). Taking the bundle, not raw ids,
    /// means only a bundle the existing device verified (E5) can be written to. `permit` is spent
    /// by this one reservation: the existing device sends for the account.
    fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<IntroTicket, TransportError>> + MaybeSend;

    /// Puts one provisioning blob into the temporary queue of a verified
    /// bundle, with the ticket of [`LinkingNode::reserve_linking_intro`] on the
    /// same connection (`PutIntro`). `permit` is spent by this one put.
    fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;

    /// Reads the temporary queue of `identity` (`ReadIntro`) with an "intro read" challenge signed
    /// by the temporary device key over this node and that nonce. Reading removes nothing. The node
    /// ends the answer at 64 blobs or 1 MiB of blob bytes. The names it sends with the blobs are
    /// not returned: the caller names each blob from its bytes and trusts no name it was told (ADR
    /// 0025 section 2.8.3).
    fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend;

    /// Deletes the blobs named by `names` from the temporary queue of `identity`
    /// (`ConfirmLinkingIntro`, ADR 0025 section 2.6.8): the names are signed with the temporary
    /// device key over this node and a fresh "intro read" nonce. A name the queue no longer holds
    /// is not an error.
    fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;
}

/// A connection of class N (ADR 0021 section 2.13) that leaves an intro blob
/// in the queue of a contact's device and reads the queue of the own device
/// (ADR 0021 section 2.7).
///
/// Both calls are class N: the first names another party's account, and the read names the own
/// account, which a class U connection must never do (section 2.13). The proof of a read is signed
/// by the [`IntroSigner`] the caller passes, over the peer id the handshake proved, never one
/// taken from a message or an address.
///
/// The queue key and the wire carry no device key, so a stale [`RemoteDevice`] reaches whoever
/// holds that device id at the node now: the safety of the content is the device-bound session of
/// the message layer, and the node refuses a revoked key when it issues a ticket. A ticket lives
/// 30 seconds (ADR 0021 section 2.7), so the reservation and the put run back to back on one
/// connection. Every refusal of a reservation costs the node the same work (ADR 0021 section 2.14).
pub trait IntroNode: Send {
    /// Whether this connection is over for good: it proved the account and was lost. Every later
    /// request on it fails, and the holder opens another one, with a proof of its own. The provided
    /// answer is that of a connection that dials again by itself.
    fn is_spent(&self) -> bool {
        false
    }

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
    ) -> impl Future<Output = Result<(), IntroSendError>> + MaybeSend;

    /// As [`IntroNode::send_intro`], but a call that is dropped leaves its ticket or its put out,
    /// and the next call for the same device and the same blob goes on with it: the node gets one
    /// blob however often the caller stops waiting. It takes a new ticket only when the ticket is
    /// too old or the connection it was given on is gone.
    ///
    /// It shares one place of the connection with [`IntroNode::confirm_own_intro`]: each replaces
    /// what the other left out, so a caller finishes the one before it begins the other.
    ///
    /// # Errors
    /// As [`IntroNode::send_intro`].
    fn send_intro_on(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + MaybeSend {
        self.send_intro(device, blob, permit)
    }

    /// Reads the intro queue of the own device with an "intro read" challenge signed by the device
    /// key over this node and that nonce. Reading removes nothing (the confirm is another request).
    /// The node ends the answer at 64 blobs or 1 MiB of blob bytes and the client holds it to that
    /// in one capped reader: the answer is never read past the response cap, the entries are
    /// counted before protobuf runs (more than 64 blobs is refused there), and the 1 MiB total is
    /// checked after the parse and before anything is returned. The names the node sends with the
    /// blobs are not returned: the caller names each blob from its bytes and trusts no name it was
    /// told. `signer` is spent by this one read; the profile hands it out only to a device that is not
    /// removed (ADR 0027 section 2.4).
    ///
    /// # Errors
    /// [`TransportError::Rejected`] with `DENIED` when the node refuses the proof, does not serve
    /// the device or has revoked its key. That is never an empty answer: an empty queue is `Ok`
    /// with no blobs, and a refusal must not look like one.
    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend;

    /// As [`IntroNode::read_own_intro`], but it goes on with the read of the own queue that an
    /// earlier call left out, as [`OwnMailboxNode::fetch_on`] does for the own mailbox. `signer` is
    /// spent also when the read needs no proof any more.
    ///
    /// # Errors
    /// As [`IntroNode::read_own_intro`] and [`OwnMailboxNode::fetch_on`].
    fn read_own_intro_on(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        self.read_own_intro(own, signer)
    }

    /// Confirms that the blobs named by `names` of the own intro queue were processed, so the node
    /// deletes them and gives their share back (`ConfirmIntro`, ADR 0021 section 2.7): the names
    /// are signed with the device key over this node and a fresh "intro read" nonce. A name the
    /// queue no longer holds is not an error. `signer` is spent by this one confirm; the profile
    /// hands it out only to a device that is not removed (ADR 0027 section 2.4).
    ///
    /// A call with the same names as one that was dropped may go on with it: the confirm is the
    /// same statement, and the node applies it once or twice with one result.
    ///
    /// # Errors
    /// [`TransportError::Rejected`] with `DENIED` when the node refuses the proof, does not serve
    /// the device or has revoked its key.
    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend;

    /// Subscribes to the notify stream of the own intro queue `own` on this connection, signed
    /// by `signer` (spent by this one subscribe; the profile hands it out only to a device that
    /// is not removed), and reads the status; as [`OwnMailboxNode::subscribe_mailbox`] for the
    /// class N connection of the intro read (ADR 0036 rule 1).
    ///
    /// # Errors
    /// As [`OwnMailboxNode::subscribe_mailbox`].
    fn subscribe_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), NotifyError>> + MaybeSend {
        async { Err(NotifyError::Unsupported) }
    }

    /// Waits for the next frame of the held intro stream, as
    /// [`OwnMailboxNode::next_mailbox_notice`] does for the mailbox stream.
    fn next_intro_notice(&mut self) -> impl Future<Output = NoticeEvent> + MaybeSend {
        async { NoticeEvent::Ended }
    }
}

/// Opens connections of [`LinkingNode`] by address. Every call opens a
/// connection of its own with a fresh peer id (ADR 0018 option A).
pub trait LinkingConnector: Send + Sync {
    /// The connection type this connector opens.
    type Node: LinkingNode;

    /// Connects to the node at `address`, a multiaddr ending in
    /// `/p2p/<peer-id>`, in `network`, and proves no account: a new device has none, and a node
    /// serves the linking requests in the public network only (ADR 0038 section 2.2). The connection must be authenticated as that peer;
    /// a node that proves another peer id is an error (ADR 0025 section 2.7,
    /// E2).
    fn connect_linking(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend;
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
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + MaybeSend;

    /// As [`DirectoryNode::request`], but a call that is dropped leaves its request out, and the
    /// next call with an equal request goes on with it. A call with another request replaces the
    /// one that is out. For a caller that waits in short windows, on a line where no answer comes
    /// in one.
    ///
    /// The limit of a request counts from its sending. A `FetchRecord` whose connection was lost
    /// before the answer is asked anew, once. Any other request returns the error: the node may
    /// have done what it asks, and only the caller can send it again as a second sending. An answer
    /// waits until it is taken: only the caller knows how old an answer it can use
    /// ([`DirectoryNode::forget_request`]).
    ///
    /// The provided body asks anew at every call. A connection with a real line overrides it.
    fn request_on(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + MaybeSend {
        self.request(request, via)
    }

    /// Whether this connection is over for good, as [`IntroNode::is_spent`].
    fn is_spent(&self) -> bool {
        false
    }

    /// Forgets the request that a dropped [`DirectoryNode::request_on`] left out: the next call
    /// asks anew. Nothing for a connection that leaves none out.
    fn forget_request(&mut self) {}
}

/// Opens connections to the directory of nodes by address.
pub trait DirectoryConnector: Send + Sync {
    /// The connection type this connector opens.
    type Node: DirectoryNode;

    /// Connects to the directory of the node at `address` (for the libp2p
    /// client a multiaddr ending in `/p2p/<peer-id>`) in the network of `entry`, a connection of
    /// class N as [`NodeConnector::connect_outbound`].
    fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend;

    /// Proves the account of `signer` to the node at `address`, on a connection of its own in the
    /// network that `signer` names, and returns the networks of the node that the account is in
    /// (ADR 0039 section 2.1). The connection carries nothing else and closes with the answer.
    ///
    /// A connector that has no way to ask refuses: nothing is dialled.
    fn networks_of_account(
        &self,
        _signer: AccessSigner<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<AccessList, TransportError>> + MaybeSend {
        std::future::ready(Err(TransportError::build(AccessListUnsupported)))
    }
}

/// Why a connector refused to ask a node for the networks of the account: it has no way to.
#[derive(Debug, thiserror::Error)]
#[error("this connector cannot ask a node for the networks of an account")]
struct AccessListUnsupported;
