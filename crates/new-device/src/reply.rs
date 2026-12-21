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

use pigeon_crypto::{
    clock::{Clock, MaybeSend},
    identity_records::fetched::FetchedAnswers,
};
use pigeon_proto::identity_records::NetworkId;

use crate::{
    draft::NewDeviceDraft,
    error::{LinkingError, TransportError},
};

/// What [`MailboxRegistrar::register_all`] did. `G` is the registrar's own
/// holder of the write grants of the mailboxes it registered: this crate never
/// reads inside it, so the write keys stay where the registrar made them. It
/// carries no derive, so the holder cannot be copied or printed through it.
pub enum Registered<G, S> {
    /// Every mailbox is registered: the holder of one write grant per network,
    /// in the order of the networks given.
    Grants(G),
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
    fn after_no_answer(&mut self) -> impl Future<Output = RetryStep<Self::Stop>> + MaybeSend;
}

/// The wait between the sends of one signed record: the first delay, then each
/// one longer, up to a cap. It is pure (no clock, no connection), so the retry
/// of the linking reply and the retry of a mailbox rotation share one
/// implementation in `pigeon-sdk`, which this crate only asks for the next
/// delay.
pub trait RetryDelays: Copy + Send + Sync {
    /// The wait before the next send; the one after it is not shorter.
    fn next_delay(&mut self) -> Duration;
}

/// The mailboxes of a draft, as the crate registers them: store-free.
pub trait MailboxRegistrar: Send {
    /// The write grants of the registered mailboxes, as the registrar holds
    /// them. The crate hands the holder back to the SDK's sealing of the reply
    /// and never reads it.
    type Grants: Send;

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
    ) -> impl Future<Output = Result<Registered<Self::Grants, R::Stop>, LinkingError>> + MaybeSend;
}

/// One connection to the node that holds the mailbox the reply goes to.
pub trait ReplyNode<P: ?Sized>: Send {
    /// Stores one padded blob in the mailbox of the existing device that sent
    /// the provisioning, with the write proof of the grant the provisioning
    /// carried for that device, at `timestamp_ms` on the sender's clock. The
    /// implementation finds the mailbox and the key inside `provisioning`: the
    /// caller names neither, so a reply can go nowhere else.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NoGrantForTheInitiator`] when the provisioning carries
    /// no such grant (nothing is put); [`LinkingError::Transport`] when the put
    /// fails.
    fn put(
        &mut self,
        provisioning: &P,
        blob: Vec<u8>,
        timestamp_ms: u64,
    ) -> impl Future<Output = Result<(), LinkingError>> + MaybeSend;
}

/// Opens the connection the reply is put on. Every call opens a connection of
/// its own.
pub trait ReplyConnector<P: ?Sized>: Send + Sync {
    /// The draft whose mailboxes the registrar registers.
    type Draft: NewDeviceDraft;

    /// The holder of the write grants of the mailboxes the registrar
    /// registered: the one value that the port seals into the reply
    /// ([`ProvisioningPort::Grants`](crate::ProvisioningPort::Grants)). The
    /// crate never reads inside it.
    type Grants: Send;

    /// The registrar of the mailboxes of one draft at the device's own node.
    type Registrar: MailboxRegistrar<Grants = Self::Grants>;

    /// The connection the reply is put on.
    type ReplyNode: ReplyNode<P>;

    /// The registrar of the mailboxes of `draft`, registered at the class U
    /// node at `own_node`. It dials that node when it registers.
    fn registrar(&self, draft: &Self::Draft, own_node: &str) -> Self::Registrar;

    /// Connects to the node at `address` to put the reply. The dial and the
    /// put are two calls so that the caller checks its cut-off between them.
    fn connect_reply_node(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::ReplyNode, TransportError>> + MaybeSend;
}

/// Where the new device reads the `DeviceList` of its account.
pub trait DeviceListSource<P: ?Sized>: Send + Sync {
    /// Every answer of one rotation, for the R3 of the reply (ADR 0025 section
    /// 9.7) and for each fetch of the wait (section 9.10): asks each node of
    /// `addresses` once, in order, for the `DeviceList` of the account of
    /// `provisioning`, each within `limit`, and returns all the answers whole,
    /// unverified. A node that fails gives no answer. The
    /// rotation ends early when `stop` says so, asked before each node.
    ///
    /// # Errors
    ///
    /// [`LinkingError::DeviceListUnavailable`] when the answers cannot be made
    /// into one set.
    fn fetch_every_answer(
        &self,
        provisioning: &P,
        addresses: &[String],
        limit: Duration,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> impl Future<Output = Result<FetchedAnswers, LinkingError>> + MaybeSend;
}
