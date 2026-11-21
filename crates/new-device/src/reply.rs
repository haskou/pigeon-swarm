// SPDX-License-Identifier: AGPL-3.0-only
//! The ports of the reply: what the new device needs from the nodes and from
//! the vault of its draft to register its mailboxes, read the `DeviceList` and
//! put the one reply (ADR 0025 section 2.8.4).
//!
//! The ports take no permit and name no store type. The SDK implements them
//! and mints the permit each send needs inside its implementation, so the
//! closed set of those mints stays in the SDK. The provisioning is the opaque
//! witness `P`: the crate passes it back on the calls that need to prove the
//! reply answers an accepted provisioning, and cannot read it.

use std::{future::Future, time::Duration};

use pigeon_crypto::{clock::Clock, mailbox_write_proof::PutSigner, write_grant::WriteGrant};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use crate::error::{LinkingError, TransportError};

/// What [`MailboxRegistrar::register_all`] did. It holds write keys, so it has no
/// `Debug`.
pub enum Registered<S> {
    /// Every mailbox is registered: one write grant per network, in the order
    /// of the networks given.
    Grants(Vec<WriteGrant>),
    /// The retry policy stopped the registration first; nothing is lost and
    /// the caller wipes.
    Stopped(S),
}

/// What a [`RegisterRetry`] decides after a `Register` got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryStep<S> {
    /// Send the same signed record again.
    Resend,
    /// End the registration without a send, for this reason.
    Stop(S),
    /// Give up: the failure that got no answer is the answer.
    GiveUp,
}

/// What the caller does around the sends of one signed record: whether to send
/// at all, and what to do after a send got no answer. One value serves one
/// mailbox, so the waits of one mailbox do not shorten the first wait of the
/// next.
pub trait RegisterRetry: Send {
    /// Why the registration may end before the node answered.
    type Stop;

    /// Asked before every send, the first included. `Some` ends the
    /// registration without a send.
    fn stop_before_send(&mut self) -> Option<Self::Stop>;

    /// Asked after a send got no answer (a time-out or a failed request, which
    /// the client cannot tell from a lost answer). It may wait, and says what
    /// to do next.
    fn after_no_answer(&mut self) -> impl Future<Output = RetryStep<Self::Stop>> + Send;
}

/// The mailboxes of a draft, as the crate registers them: store-free.
pub trait MailboxRegistrar: Send {
    /// Creates (or loads) the mailbox of each of `networks` in the draft's
    /// vault and registers each at the class U node, resending a record that
    /// got no answer as the retry of that mailbox says: `new_retry` makes one
    /// [`RegisterRetry`] for each mailbox, so the waits of one mailbox do not
    /// shorten the first wait of the next.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceKeys`] for a vault that fails,
    /// [`LinkingError::MailboxRegistrationRefused`] when the node refuses a
    /// record also after one rotation, and [`LinkingError::Transport`] for the
    /// failure of a connection or an answer that is not "no answer", or for
    /// the last no-answer failure when the retry gives up.
    fn register_all<R: RegisterRetry>(
        &self,
        networks: &[NetworkId],
        clock: &dyn Clock,
        new_retry: impl FnMut() -> R + Send,
    ) -> impl Future<Output = Result<Registered<R::Stop>, LinkingError>> + Send;
}

/// One connection to the node that holds the mailbox the reply goes to.
pub trait ReplyNode<P: ?Sized>: Send {
    /// Stores one padded blob in `mailbox`, with the write proof of `write_key`
    /// at `timestamp_ms` on the sender's clock. `provisioning` is the
    /// accepted provisioning the reply answers.
    fn put(
        &mut self,
        provisioning: &P,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}

/// Opens the connection the reply is put on. Every call opens a connection of
/// its own.
pub trait ReplyConnector<P: ?Sized>: Send + Sync {
    /// The connection the reply is put on.
    type ReplyNode: ReplyNode<P>;

    /// Connects to the node at `address` to put the reply. The dial and the
    /// put are two calls so that the caller checks its cut-off between them.
    fn connect_reply_node(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::ReplyNode, TransportError>> + Send;
}

/// Where the new device reads the `DeviceList` of its account.
pub trait DeviceListSource<P: ?Sized>: Send + Sync {
    /// The bytes of the `DeviceList` of the account of `provisioning` at the
    /// node at `address`, unverified, within `limit`. The caller verifies them
    /// against the keys of the account.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Transport`] when the node does not answer in time or
    /// refuses; [`LinkingError::DeviceListUnavailable`] for a list served for
    /// another account than the provisioning's.
    fn fetch_device_list(
        &self,
        provisioning: &P,
        address: &str,
        limit: Duration,
    ) -> impl Future<Output = Result<Vec<u8>, LinkingError>> + Send;
}
