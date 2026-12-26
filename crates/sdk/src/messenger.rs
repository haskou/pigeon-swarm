// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging use cases of a device: publish an inbox on a node, add a contact from its card,
//! send a message to a contact card, read the own mailbox and the own intro queue.
//!
//! Every path is device-bound (ADR 0011 section 2.6, CB1): a [`Messenger`] is made over the
//! [`Profile`] of the device and nothing else, so no messenger can send or read without the
//! profile's sessions table, the provenance byte of its records and its one linking state. It keeps
//! no key or session and writes nothing to disk itself. The mailbox keys come from the profile
//! through the `MailboxVault` (ADR 0021 section 2.1); the device
//! authentication key plays no part in them (section 2.12). Registering and reading use class U
//! connections, writing into a contact's mailbox and the intro calls a class N connection, never
//! the same one (section 2.13). `Messenger` and [`Receiver`] borrow the profile, so the profile and
//! its file lock outlive both, and neither has `Debug`, `Display`, `Serialize` or `Clone` (the
//! `Receiver` holds the mailbox key). A send takes the [`Receiver`] of the same device, so the one
//! read of the own mailbox that a refused `Put` needs is made by the one reader (rule A1).
//! Further reasoning: ADR 0021 section 2.15.

mod contact_add;
mod contact_list;
mod contact_profile;
mod contact_target;
mod message_requests;
mod own_profile;
mod pacing;
mod receiver;
mod request_texts;
mod rotation_run;
mod send;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_proto::{identity_records::NetworkId as ProtoNetworkId, mailbox_v1::ErrorCode};
use pigeon_store::own_mailboxes::OwnMailbox;

pub use self::contact_add::AddedContact;
pub(crate) use self::contact_list::{CheckedNames, ContactListing, ListedContact};
pub(crate) use self::message_requests::{ListedMessageRequest, MessageRequestListing};
use self::pacing::{OutboxPacing, RotationPacing};
pub(crate) use self::receiver::Handout;
pub(crate) use self::receiver::check_poll_interval;
pub use self::receiver::{InboxReads, MIN_RECEIVE_POLL_INTERVAL, Receiver, SourceRead};
#[cfg(test)]
pub(crate) use self::receiver::{Opens, ProfileOpens};
use self::receiver::{ReceiverParts, Renewal};
pub use self::request_texts::{MessageRequestText, MessageRequestTexts};
pub use self::rotation_run::{
    PendingStep, ROTATION_TICK, RotationRunReport, RoundOutcome, RoundReport,
};
pub use self::send::{
    AcceptReport, CopyOfRow, Delivery, DeliveryState, DeviceDelivery, DeviceUnreachable,
    DroppedReason, FailedReason, FanoutReport, HistoryRowId, KeptText, MessageId, OutboxCap,
    QueuedCopyRef, ReplyNotMade, ResendReport, RowDelivery, SendReport, ToSendKinds,
};
use crate::{
    closing::Closing,
    contact_card::ContactCard,
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    identifiers::NetworkId,
    linking::OwnLinking,
    mailbox_vault::MailboxVault as _,
    node_address::KnownNode,
    node_roles::NodeRoles,
    own_recheck::{NetworkNodes, OpenChecks, OwnListRecheck, RecheckSettings},
    port::{DirectoryConnector, DirectoryNode, IntroNode as _, NodeConnector, OwnIntroQueue},
    profile::{
        NetworkUse, NetworkUseEnded, Profile, ReceiverDirectory, StoredNode, UseOfNetwork,
        unix_millis,
    },
};

/// A device with its profile, a way to reach nodes and a clock.
pub struct Messenger<'profile, C: NodeConnector + DirectoryConnector> {
    /// Shared with the receivers, which open another connection in the place of a spent one.
    connector: Arc<C>,
    profile: &'profile Profile,
    account: Arc<DeviceAccount>,
    clock: Arc<dyn Clock>,
    /// What the rotation remembers between its runs: one open of the profile.
    rotation: RotationPacing,
    /// The wait after a failed send of each address of the outbox: in memory,
    /// one open of the profile. Shared with the receivers it makes, which hold
    /// back the first try of an acknowledgement.
    outbox: Arc<OutboxPacing>,
    /// What this open of the profile knows of the checks of its own list: a
    /// send waits on it for the first one.
    own_list: Arc<OpenChecks>,
    /// The request to close the handle this messenger works for: a loop over stored rows stops
    /// at it.
    closing: Closing,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// A messenger for the device `profile` holds, on the account it is bound
    /// to. There is no way to pass a key, an account or a linking state: they
    /// all come from the profile.
    ///
    /// It deletes the admission tokens of the profile that expired at the time of
    /// `clock` (ADR 0021 section 2.3.1), unused, and looks for retired prekeys that are kept past
    /// their latest wipe (ADR 0014 section 2.6.1), for an application whose node is away opens no
    /// inbox. An error of that look fails nothing.
    ///
    /// # Errors
    /// [`SdkError::SeedUnreadable`] when the profile cannot open its sealed seed;
    /// [`SdkError::ClockUnusable`] and [`SdkError::Store`] from the sweep of the
    /// expired tokens.
    pub fn new(
        connector: C,
        profile: &'profile Profile,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SdkError> {
        profile.discard_expired_admission(clock.as_ref())?;
        profile.check_late_wipe();
        Ok(Self {
            connector: Arc::new(connector),
            profile,
            account: Arc::new(profile.unsealed_account()?),
            clock,
            rotation: RotationPacing::new(),
            outbox: Arc::new(OutboxPacing::new()),
            own_list: Arc::new(OpenChecks::new()),
            closing: Closing::never(),
        })
    }

    /// This messenger, and the receivers it makes, working for the handle whose close `closing`
    /// tells.
    #[must_use]
    pub(crate) fn ending_at(mut self, closing: Closing) -> Self {
        self.closing = closing;
        self
    }

    /// The one linking state of this device: the profile's. `offer`, `send` and
    /// `apply_reply` run on it, and every [`Receiver`] of this messenger asks it
    /// first (rule A1 of ADR 0025 section 2.8.4).
    #[must_use]
    pub const fn linking(&self) -> &OwnLinking {
        self.profile.linking()
    }

    /// The node of the account, or `None` when the profile kept none yet:
    /// [`Profile::stored_node`]. No node is asked.
    ///
    /// # Errors
    /// As [`Profile::stored_node`].
    pub fn stored_node(&self) -> Result<Option<StoredNode>, SdkError> {
        self.profile.stored_node()
    }

    /// Keeps `node`, the node that a person chose, as the node of the account, in place of the
    /// kept one or of a malformed record. No node is asked, and a [`KnownNode`] proves only its
    /// form: the caller keeps only a node whose id a handshake proved.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot be written, or when the stored row fails its
    /// tag: the record stays as it was.
    pub fn keep_node(&self, node: &KnownNode) -> Result<(), SdkError> {
        self.profile.keep_node(&StoredNode::of_known(node)?)
    }

    /// The re-check of the own `DeviceList` of this device over `networks`: the
    /// device fetches its own list again at a random interval while it is
    /// unlocked, on a short-lived class N connection to a node of each network
    /// picked at random (ADR 0027 open point O1). It is locked until
    /// [`OwnListRecheck::run`] starts it, which a binary calls for as long as
    /// the profile is unlocked.
    ///
    /// The first check of a network runs when the re-check starts, once for as
    /// long as this messenger lives, however often a re-check is made and
    /// started. [`Messenger::send`], [`Messenger::accept`],
    /// [`Messenger::resend_queued`] and the username commands of a
    /// [`Handle`](crate::Handle) that have something to sign or send wait for
    /// the first check of their network while it runs, at most
    /// [`RecheckSettings::send_wait`] from its start, so a removal it finds
    /// refuses them. [`Messenger::publish_own_profile`] waits so for the first
    /// check of each network.
    ///
    /// The intervals are timed on the clock of the profile itself (the
    /// suspend-counting clock its linking state waits on): there is no
    /// parameter for another one, so a binary cannot time the re-check on a
    /// clock that stops during a suspend. The call reads the clock from the linking
    /// state of the profile, so it waits while another task holds that state.
    #[must_use]
    pub async fn own_list_recheck(
        &self,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> OwnListRecheck<'_, C> {
        let monotonic = self.profile.linking().lock().await.monotonic_clock();
        OwnListRecheck::of_profile(
            self.profile,
            self.connector.as_ref(),
            &self.clock,
            monotonic,
            networks,
            settings,
            Arc::clone(&self.own_list),
        )
    }

    /// Completes when nothing sent for the account in `network` has to wait for
    /// the first check of the own list ([`OpenChecks::first_check_over`]). The
    /// caller takes its permit after it, so a removal that the check finds
    /// refuses that same send.
    pub(crate) async fn first_own_check_over(&self, network: &ProtoNetworkId) {
        self.own_list
            .first_check_over(network, self.profile.timer())
            .await;
    }

    /// The card that lets others reach this device at `roles` in `network` (ADR 0021 section
    /// 2.7). The first node of the card is the node of
    /// the own mailbox (`roles.own()`), the only one a sender `Put`s to. The
    /// nodes after it are the intro nodes (`roles.named()`): where this device
    /// holds its bundle and its one-time prekeys and reads its intro queue, and
    /// the only nodes a sender asks for a directory, a bundle or an intro. With
    /// one node the card names it once and it does all three.
    ///
    /// The card is written only for an intro node that serves the intro queue of
    /// this device, which only a node that holds its published keys does: the
    /// call reads the own intro queue there once, on a class N connection, as the
    /// device does on every poll. The node answers only as the custodian of the
    /// queue and removes nothing; what it returns is dropped unopened and
    /// unlogged. Nothing is taken from the pool of one-time prekeys.
    ///
    /// # Errors
    /// [`SdkError::IntroNodeLacksKeys`] when the intro node refuses the read
    /// (`DENIED`: it is not the custodian of this device's queue);
    /// [`SdkError::Transport`] when it cannot be reached; [`SdkError::Contact`]
    /// for an address a card cannot carry; [`SdkError::Crypto`] when the account
    /// cannot be read; [`SdkError::NetworkNotInUse`] when the use of `network` ended on this
    /// device: a card would lead others to a mailbox that nobody reads.
    pub async fn contact_card(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<ContactCard, SdkError> {
        self.profile.refuse_ended_use(network)?;
        self.require_intro_node_keys(network, roles.named()).await?;
        let mut addresses = vec![roles.own().to_owned()];
        if roles.is_split() {
            addresses.push(roles.named().to_owned());
        }
        Ok(ContactCard::new_crypto(
            &self.account.account_id_crypto()?,
            &addresses,
        )?)
    }

    /// Reads the own intro queue of this device in `network` at `address` once and drops what
    /// comes back. `DENIED` is the one answer of a node that does not serve the
    /// queue (ADR 0021 section 2.7).
    async fn require_intro_node_keys(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> Result<(), SdkError> {
        let signer = self.profile.permitted_signer()?.intro_signer();
        let mut node = self.outbound_in(network.as_proto(), address).await?;
        let queue = OwnIntroQueue::of(self.profile);
        match node.read_own_intro(&queue, signer).await {
            Ok(_unread) => Ok(()),
            Err(TransportError::Rejected(ErrorCode::Denied)) => Err(SdkError::IntroNodeLacksKeys),
            Err(error) => Err(error.into()),
        }
    }

    /// Opens the own mailbox of this device in `network` on the class U node of
    /// `roles`, registering it there if the node does not hold it, and the own
    /// intro queue on the class N node of `roles`.
    ///
    /// A device has one mailbox per network: a second call for the same network
    /// finds the stored one and registers nothing again. If the node refuses
    /// the record (for instance because it kept a tombstone of a higher
    /// version), the mailbox rotates to the next version with a new write key
    /// and registers that (ADR 0021 section 2.3).
    ///
    /// The class U node becomes the node of the account only when the profile
    /// kept none: a node that [`Messenger::keep_node`] kept stays. A malformed
    /// record stays too, and only [`Messenger::stored_node`] tells of it.
    ///
    /// Returns the [`Receiver`] that reads both.
    ///
    /// The receiver also holds a class N directory connection to the intro
    /// node, on which it confirms a grant that a correspondent's new device
    /// sends on a `0x01` record (spec section 4.5.5), and fetches the
    /// `DeviceList` of an accepted correspondent when a message of that
    /// contact opened and no list of this open of the profile names its device:
    /// a profile opened again after a lock names the sender of the messages of
    /// its held contacts after that fetch, and the message waits at the node
    /// while no node answers it (ADR 0002 section 2.10, R7 receive side). A node
    /// that cannot be dialled there is no error: such grants are dropped and
    /// such messages are returned with no sender instead. The [`Handle`] dials it
    /// again once every 24 hours, at a read ([`Handle::poll`], [`Handle::receive`]).
    ///
    /// [`Handle`]: crate::Handle
    /// [`Handle::poll`]: crate::Handle::poll
    /// [`Handle::receive`]: crate::Handle::receive
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`] when the use of `network` ended on this device: only
    /// [`Handle::use_network_again`](crate::Handle::use_network_again) begins a new one, so a
    /// program that opens its inbox at each start does not undo the end. [`SdkError`] when the
    /// keys cannot be made or read, a node cannot be reached, or the node refuses the
    /// registration.
    pub async fn publish_inbox(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<Receiver<'profile, C::Own, C::Outbound>, SdkError>
    where
        C: 'profile,
    {
        // Before anything that a node, or the removal of this device, can refuse.
        self.profile.check_late_wipe();
        // A removed device registers nothing and publishes no bundle (ADR 0027
        // section 2.4). Checked first, so a removed device opens no connection;
        // the registration takes its own permit right before it is sent.
        let _ = self.profile.refuse_when_removed()?;
        let mailbox = self.stored_or_new_mailbox(network)?;
        let used = self.profile.use_of(network)?;
        let mut node = self.connector.connect_own(network, roles.own()).await?;
        // The record a pending rotation of this open keeps for the version, so
        // that the inbox never sends other bytes of it (module `rotation_run`).
        let mailbox = self
            .rotation
            .retry()
            .ensure_registered(
                &mut node,
                roles.own(),
                &self.profile.mailboxes_in(&used),
                self.clock.as_ref(),
                mailbox,
            )
            .await?;
        self.profile.remember_node_if_none(roles.own());
        // The node this run reads the mailbox at: the grants of this run name it (ADR 0021
        // section 2.16.1, item 2).
        self.profile
            .note_reading_node(network.as_proto(), roles.own());
        let intro = self.outbound_in_use(&used, roles.named()).await?;
        let directory = self.receiver_directory(&used, roles.named()).await;
        let (intro_renewal, directory_renewal) = (
            self.intro_renewal(&used, roles.named()),
            self.directory_renewal(&used, roles.named()),
        );
        let receiver = Receiver::over(ReceiverParts {
            profile: self.profile,
            account: Arc::clone(&self.account),
            clock: Arc::clone(&self.clock),
            mailbox_node: node,
            intro_node: intro,
            mailbox,
            used,
            directory,
            intro_renewal,
            directory_renewal,
            named_node: roles.named().to_owned(),
            pacing: Arc::clone(&self.outbox),
            class_u_node: roles.is_split().then(|| roles.own().to_owned()),
            closing: self.closing.clone(),
        });
        // Whoever does not hold the grant of this mailbox yet is told now that it
        // is open: the correspondents of a linked device (spec section 4.5.5), and
        // the correspondents and the other devices that a change of the grant wrote
        // down. What a node or a correspondent does leaves its record pending for a
        // later run and is no error here. The caller waits for the run, which ends at
        // the first node that does not answer; while an earlier one waits for its next
        // attempt nobody is asked.
        // Boxed: the run holds the connections and sessions of a whole
        // correspondent, and an inline future would grow every caller's.
        let _ = Box::pin(self.fan_out_when_due(network, roles)).await;
        Ok(receiver)
    }

    /// How a receiver opens another connection to its intro queue in the network of `used`.
    fn intro_renewal(&self, used: &UseOfNetwork, address: &str) -> Renewal<'profile, C::Outbound>
    where
        C: 'profile,
    {
        let (connector, profile) = (Arc::clone(&self.connector), self.profile);
        let (used, address) = (used.clone(), address.to_owned());
        Renewal::of(move || {
            let connector = Arc::clone(&connector);
            let (used, address) = (used.clone(), address.clone());
            async move { outbound_in(connector.as_ref(), profile, &used, &address).await }
        })
    }

    /// How a receiver opens another directory connection in the network of `used`.
    fn directory_renewal(
        &self,
        used: &UseOfNetwork,
        address: &str,
    ) -> Renewal<'profile, Box<dyn ReceiverDirectory + 'profile>>
    where
        C: 'profile,
    {
        let (connector, profile) = (Arc::clone(&self.connector), self.profile);
        let (used, address) = (used.clone(), address.to_owned());
        Renewal::of(move || {
            let connector = Arc::clone(&connector);
            let (used, address) = (used.clone(), address.clone());
            async move {
                let directory =
                    named_directory(connector.as_ref(), profile, &used, &address).await?;
                Ok(receivers_own(directory))
            }
        })
    }

    /// A new directory connection for a receiver in the network of `used`, `None` when the node at
    /// `address` cannot be dialled. Class N, on the node the intro queue is read on (ADR 0021
    /// section 2.13), never on the class U node of the own mailbox.
    async fn receiver_directory(
        &self,
        used: &UseOfNetwork,
        address: &str,
    ) -> Option<Box<dyn ReceiverDirectory + 'profile>>
    where
        C: 'profile,
    {
        // Boxed: a dial is a large future, and a read of the owner thread holds this one.
        let dial = Box::pin(named_directory(
            self.connector.as_ref(),
            self.profile,
            used,
            address,
        ));
        Some(receivers_own(dial.await.ok()?))
    }

    /// Dials the intro node of `receiver` again when its directory connection is missing, at most
    /// once every 24 hours counted from its opening or the last try, and has the receiver take the
    /// connection. A removed device, and one that ended the use of the network, dials nothing: the
    /// read that follows says so. A dial that fails, or that the caller cuts, changes nothing, and
    /// the next one comes a day later.
    pub(crate) async fn dial_missing_directory(
        &self,
        receiver: &mut Receiver<'profile, C::Own, C::Outbound>,
    ) where
        C: 'profile,
    {
        if self.profile.permit_in(receiver.used()).is_err() {
            return;
        }
        let Some((used, address)) = receiver.directory_dial_starts() else {
            return;
        };
        if let Some(directory) = self.receiver_directory(&used, &address).await {
            receiver.take_directory(directory);
        }
    }

    /// A new class N connection to the directory of the node at `address`, in `network`, for a call
    /// that holds no use of it (adding a contact, the profiles, a confirmation of senders). Work
    /// that holds one dials with [`Messenger::directory_in_use`].
    ///
    /// # Errors
    /// [`SdkError::Transport`] when it cannot be opened there, and no other network is tried; for
    /// a private network the errors of the entry, [`SdkError::OwnDeviceRemoved`] first of all.
    async fn directory_in(
        &self,
        network: &ProtoNetworkId,
        address: &str,
    ) -> Result<DirectoryClient<<C as DirectoryConnector>::Node>, SdkError> {
        let entry = self.profile.entry_to(network)?;
        Ok(DirectoryClient::connect(self.connector.as_ref(), entry, address).await?)
    }

    /// A new class N connection to the mailboxes and the intro queues of the node at `address`, in
    /// `network`, for a call that holds no use of it ([`Messenger::contact_card`]). Work that holds
    /// one dials with [`Messenger::outbound_in_use`].
    ///
    /// # Errors
    /// As [`Messenger::directory_in`].
    async fn outbound_in(
        &self,
        network: &ProtoNetworkId,
        address: &str,
    ) -> Result<C::Outbound, SdkError> {
        let entry = self.profile.entry_to(network)?;
        Ok(self.connector.connect_outbound(entry, address).await?)
    }

    /// [`Messenger::directory_in`] for work that holds `used`, in its network.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] and [`SdkError::NetworkNotInUse`], with no dial;
    /// [`SdkError::Transport`] when the connection cannot be opened.
    async fn directory_in_use(
        &self,
        used: &UseOfNetwork,
        address: &str,
    ) -> Result<DirectoryClient<<C as DirectoryConnector>::Node>, SdkError> {
        named_directory(self.connector.as_ref(), self.profile, used, address).await
    }

    /// [`Messenger::outbound_in`] for work that holds `used`, in its network.
    ///
    /// # Errors
    /// As [`Messenger::directory_in_use`].
    async fn outbound_in_use(
        &self,
        used: &UseOfNetwork,
        address: &str,
    ) -> Result<C::Outbound, SdkError> {
        outbound_in(self.connector.as_ref(), self.profile, used, address).await
    }

    /// Ends the use of `network` on this device ([`Profile::end_network`]) and forgets what this
    /// messenger waits for there.
    ///
    /// # Errors
    /// Those of [`Profile::end_network`].
    pub(crate) fn end_network(
        &self,
        network: &NetworkId,
        even_if_a_revocation_waits: bool,
    ) -> Result<NetworkUseEnded, SdkError> {
        let ended = self
            .profile
            .end_network(network, even_if_a_revocation_waits)?;
        self.outbox.forget_network(network.as_proto());
        self.rotation.forget_network(network.as_proto());
        Ok(ended)
    }

    /// Takes `network` back into use on this device ([`Profile::use_network_again`]).
    ///
    /// # Errors
    /// Those of [`Profile::use_network_again`].
    pub(crate) fn use_network_again(&self, network: &NetworkId) -> Result<NetworkUse, SdkError> {
        self.profile.use_network_again(network, self.clock.as_ref())
    }

    /// The mailbox of `network` from the store, or a new one.
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`] when the use of the network ended here: its mailbox rests, and
    /// no second one is made beside it.
    fn stored_or_new_mailbox(&self, network: &NetworkId) -> Result<OwnMailbox, SdkError> {
        match self.profile.load(network)? {
            Some(stored) => Ok(stored),
            None => Ok(self.profile.create(network, self.clock.as_ref())?),
        }
    }
}

/// The one dial of work that holds a use to the directory of a node, in its network.
async fn named_directory<C: DirectoryConnector>(
    connector: &C,
    profile: &Profile,
    used: &UseOfNetwork,
    address: &str,
) -> Result<DirectoryClient<C::Node>, SdkError> {
    let entry = profile.entry_in(used)?;
    Ok(DirectoryClient::connect(connector, entry, address).await?)
}

/// The one dial of work that holds a use to the mailboxes and the intro queues of a node, in its
/// network.
async fn outbound_in<C: NodeConnector>(
    connector: &C,
    profile: &Profile,
    used: &UseOfNetwork,
    address: &str,
) -> Result<C::Outbound, SdkError> {
    let entry = profile.entry_in(used)?;
    Ok(connector.connect_outbound(entry, address).await?)
}

/// `directory` as the directory connection of a receiver.
fn receivers_own<'node, N: DirectoryNode + 'node>(
    directory: DirectoryClient<N>,
) -> Box<dyn ReceiverDirectory + 'node> {
    Box::new(directory.for_receiver())
}

/// The clock's time in milliseconds since the Unix epoch, for a write proof.
fn timestamp_ms(clock: &dyn Clock) -> Result<u64, SdkError> {
    unix_millis(clock).map_err(|_| SdkError::ClockUnusable)
}
