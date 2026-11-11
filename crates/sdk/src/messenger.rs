// SPDX-License-Identifier: AGPL-3.0-only
//! The skeleton use cases: publish an inbox on a node, send a message to a
//! contact card, read the inbox.
//!
//! The seed never leaves the account the messenger is given
//! ([`DeviceAccount`]), and nothing here writes to disk;
//! persistence belongs to `pigeon-store`. Each inbox is an own mailbox of the
//! device in one network, with its own mailbox key and write key from the sealed
//! store through the [`MailboxVault`](crate::mailbox_vault::MailboxVault) (ADR 0021 section 2.1). The device
//! authentication key plays no part: it is no mailbox key (ADR 0021 section
//! 2.12). Registering and reading use class U connections, writing into a
//! contact's mailbox a class N connection, never the same one (ADR 0021
//! section 2.13).

mod normal_handler;

use std::{
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account, contact::ContactCard, inbox::Inbox, outbound::OutboundConversation,
};
use pigeon_crypto::{
    clock::Clock, local_protection::MonotonicClock, mailbox_write_proof::PutSigner,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::OwnMailbox;

pub(crate) use self::normal_handler::NormalHandler;
use crate::{
    device_account::DeviceAccount,
    error::SdkError,
    linking::{InboxOutcome, OwnLinking},
    mailbox_vault::{MailboxVault as _, SharedVault},
    node_roles::NodeRoles,
    port::{NodeConnector, OutboundNode, OwnMailboxNode},
    registration::ensure_registered,
};

/// The shortest wait between two reads of the own mailbox that
/// [`Receiver::receive`] accepts: 500 ms.
///
/// A protocol floor, not a setting (spec section 4.5, "Reading the own
/// mailbox", and the decision log in section 1; user decision 2026-10-29, card
/// PS-731): a zero or tiny interval makes back-to-back fetches that load the
/// node, so no caller can lower it and no configuration file holds it.
pub const MIN_RECEIVE_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// A device with its identity, a way to reach nodes, its mailbox keys and a
/// clock.
pub struct Messenger<C: NodeConnector> {
    connector: C,
    account: Arc<Account>,
    clock: Arc<dyn Clock>,
    vault: SharedVault,
    /// The one linking state of this device: the profile's when the vault is
    /// a profile, else made here. Every [`Receiver`] of this messenger shares
    /// it (rule A1 of ADR 0025 section 2.8.4; card PS-730).
    linking: OwnLinking,
}

impl<C: NodeConnector> Messenger<C> {
    /// Builds a messenger for `account` whose mailbox keys are in `vault`.
    ///
    /// `account` should come from [`crate::Profile::device_account`] of the
    /// same profile, so that the bundles carry its device id and registration
    /// id. There is no way to pass a key: every mailbox key comes
    /// from `vault`, made fresh for its mailbox and never the device key
    /// (ADR 0021 section 2.12).
    ///
    /// The linking state is the profile's when `vault` is a
    /// [`Profile`](crate::Profile), so the device has one; for any other vault
    /// the messenger makes it, timed on `clock` and the suspend-counting clock
    /// of the platform. Nothing here takes a linking state from the caller.
    pub fn new(
        connector: C,
        account: DeviceAccount,
        vault: SharedVault,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let linking = vault
            .linking()
            .unwrap_or_else(|| OwnLinking::with_platform_clock(Arc::clone(&clock)));
        Self::over(connector, account, vault, clock, linking)
    }

    /// As [`Messenger::new`], timing the wait for a reply (value LV10 of ADR
    /// 0025) on `monotonic` instead of the platform clock: for a test that moves
    /// time by hand. `MonotonicClock` is sealed (PS-765), so a product build
    /// accepts only the clocks of `pigeon-platform`; a host with a monotonic
    /// source of its own cannot pass it, and a new target gets its source in
    /// `pigeon-platform` (reopening this needs an ADR).
    ///
    /// `monotonic` times only a linking state that the messenger makes itself.
    /// When `vault` is a profile, the state is the profile's and keeps the
    /// clocks it was opened with.
    pub fn with_monotonic_clock(
        connector: C,
        account: DeviceAccount,
        vault: SharedVault,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        let linking = vault
            .linking()
            .unwrap_or_else(|| OwnLinking::new(Arc::clone(&clock), monotonic));
        Self::over(connector, account, vault, clock, linking)
    }

    /// The messenger over the linking state it was given by `new` or
    /// `with_monotonic_clock`, which are the only callers.
    fn over(
        connector: C,
        account: DeviceAccount,
        vault: SharedVault,
        clock: Arc<dyn Clock>,
        linking: OwnLinking,
    ) -> Self {
        Self {
            connector,
            account: Arc::new(account.into_account()),
            clock,
            vault,
            linking,
        }
    }

    /// The one linking state of this device. `offer`, `send` and `apply_reply`
    /// run on it, and every [`Receiver`] of this messenger asks it first.
    #[must_use]
    pub const fn linking(&self) -> &OwnLinking {
        &self.linking
    }

    /// Opens the own mailbox of this device in `network` on the class U node of
    /// `roles`, registering it there if the node does not hold it, and
    /// generates the prekeys that go with it.
    ///
    /// A device has one mailbox per network: a second call for the same network
    /// finds the stored one and registers nothing again. If the node refuses
    /// the record (for instance because it kept a tombstone of a higher
    /// version), the mailbox rotates to the next version with a new write key
    /// and registers that (ADR 0021 section 2.3).
    ///
    /// Returns the [`Receiver`] that reads the mailbox and the contact card that
    /// lets others write to it. The class N node of `roles` is for the caller's
    /// other requests; nothing here sends it a mailbox request.
    ///
    /// # Errors
    /// [`SdkError`] when the keys cannot be made or read, the node cannot be
    /// reached, or it refuses the registration.
    pub async fn publish_inbox(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<(Receiver<C::Own>, ContactCard), SdkError> {
        // A removed device registers nothing and publishes no bundle (ADR 0027
        // section 2.4). Checked first, so a removed device opens no connection;
        // the registration takes its own permit right before it is sent.
        let _ = self.vault.refuse_when_removed()?;
        let mailbox = self.stored_or_new_mailbox(network)?;
        let mut node = self.connector.connect_own(roles.own()).await?;
        let mailbox = ensure_registered(
            &mut node,
            roles.own(),
            &self.vault,
            self.clock.as_ref(),
            mailbox,
        )
        .await?;
        let (inbox, bundle) = Inbox::publish(&self.account, Arc::clone(&self.clock))?;
        let card = ContactCard::new(roles.own().to_owned(), mailbox.mailbox_id(), bundle)?;
        let receiver = Receiver {
            node,
            account: Arc::clone(&self.account),
            inbox: Box::new(inbox),
            mailbox,
            linking: self.linking.clone(),
            _vault: Some(self.vault.clone()),
            seen: 0,
        };
        Ok((receiver, card))
    }

    /// The mailbox of `network` from the store, or a new one.
    fn stored_or_new_mailbox(&self, network: &NetworkId) -> Result<OwnMailbox, SdkError> {
        match self.vault.load(network)? {
            Some(stored) => Ok(stored),
            None => Ok(self.vault.create(network, self.clock.as_ref())?),
        }
    }

    /// Encrypts `plaintext` for the device on `card` and stores it in its
    /// mailbox, on the node the card names, over a class N connection and with
    /// the write proof of `write_key`, the write key of the card's mailbox that
    /// a grant gave this device (ADR 0021 section 2.5).
    ///
    /// # Errors
    /// [`SdkError`] when the card is not usable, the plaintext is too large, the
    /// clock is unusable, or the node cannot be reached or refuses the blob.
    pub async fn send(
        &self,
        card: &ContactCard,
        plaintext: &[u8],
        write_key: &dyn PutSigner,
    ) -> Result<(), SdkError> {
        // A removed device sends nothing for the account and keeps its data
        // (ADR 0027 section 2.4). Checked first, so a removed device seals and
        // connects nothing; the put takes its own permit below.
        let _ = self.vault.refuse_when_removed()?;
        let mut conversation =
            OutboundConversation::start(&self.account, card, Arc::clone(&self.clock))?;
        let blob = conversation.seal(plaintext)?;
        let timestamp_ms = timestamp_ms(self.clock.as_ref())?;
        let mut node = self.connector.connect_outbound(card.node_address()).await?;
        let permit = self.vault.refuse_when_removed()?;
        node.put(
            card.mailbox_id(),
            blob,
            write_key,
            timestamp_ms,
            permit.into(),
        )
        .await?;
        Ok(())
    }
}

/// The clock's time in milliseconds since the Unix epoch, for a write proof.
fn timestamp_ms(clock: &dyn Clock) -> Result<u64, SdkError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since_epoch| u64::try_from(since_epoch.as_millis()).ok())
        .ok_or(SdkError::ClockUnusable)
}

/// Reads the mailbox that [`Messenger::publish_inbox`] opened.
pub struct Receiver<N: OwnMailboxNode> {
    node: N,
    account: Arc<Account>,
    /// The normal handler: reached only by blobs the linking state left alone.
    inbox: Box<dyn NormalHandler>,
    mailbox: OwnMailbox,
    /// The linking state of the device, asked first about every blob.
    linking: OwnLinking,
    /// The vault of the messenger that made this receiver, kept so that a
    /// profile used as the vault stays open, and its file locked, for as long as
    /// this receiver lives: the receiver holds the profile's one linking state,
    /// and a reopened profile would carry a fresh one (card PS-730, review
    /// SL-PS730). `None` only for the receivers the tests build from parts.
    _vault: Option<SharedVault>,
    /// How many blobs of the mailbox were already looked at. The node returns
    /// the whole mailbox, oldest first, and does not drop what it returned.
    seen: usize,
}

impl<N: OwnMailboxNode> Receiver<N> {
    /// A receiver over the given parts, for the tests that play a mailbox
    /// with a scripted node.
    #[cfg(test)]
    pub(crate) fn from_parts(
        node: N,
        account: Arc<Account>,
        inbox: Box<dyn NormalHandler>,
        mailbox: OwnMailbox,
        linking: OwnLinking,
    ) -> Self {
        Self {
            node,
            account,
            inbox,
            mailbox,
            linking,
            _vault: None,
            seen: 0,
        }
    }

    /// Reads the mailbox once and returns the first new blob that the linking
    /// handler takes or that opens as a message.
    ///
    /// The linking state is the one of this device ([`Messenger::linking`]),
    /// the instance that ran `offer` and `send`: it alone knows the pending
    /// temporary identity. The caller does not pass one, so a fresh state with
    /// nothing pending cannot void rule A1 (card PS-730). A task that holds the
    /// guard of [`OwnLinking::lock`] makes this wait, so release the guard
    /// before polling from the same task.
    ///
    /// Every blob goes to the linking state first (rule A1 of ADR 0025 section
    /// 2.8.4,
    /// review SL-PS024): one that names the pending temporary identity is the
    /// linking handler's and is never given to the normal handler, whatever the
    /// handler does with it, so this is [`InboxOutcome::Linking`] even for a
    /// blob it dropped. Only the others are opened as messages; one that does
    /// not open (garbled, replayed, from an unknown sender) is logged without
    /// its content and skipped.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node cannot be read;
    /// [`SdkError::Linking`] when the linking handler took a reply that broke
    /// the strict reader (the linking is over and the blob is not handed on).
    pub async fn poll(&mut self) -> Result<Option<InboxOutcome>, SdkError> {
        let blobs = self.node.fetch(self.mailbox.mailbox_key()).await?;
        // Taken before any blob is counted as seen: a poll that is dropped while
        // it waits for the state (an `offer` holds it across a dial) must not
        // lose the blob it never routed.
        let mut linking = self.linking.lock().await;
        while let Some(blob) = blobs.get(self.seen) {
            self.seen += 1;
            if let Some(event) = linking.route_inbox_blob(blob)? {
                return Ok(Some(InboxOutcome::Linking(event)));
            }
            match self.inbox.open(&self.account, blob) {
                Ok(plaintext) => return Ok(Some(InboxOutcome::Message(plaintext))),
                Err(error) => tracing::warn!(%error, "skipped a blob that does not open"),
            }
        }
        Ok(None)
    }

    /// Polls every `interval` until a message opens, the linking handler takes
    /// a blob, or `timeout` passes. See [`Receiver::poll`] for the linking
    /// state.
    ///
    /// An `interval` below [`MIN_RECEIVE_POLL_INTERVAL`] is refused before the
    /// node is asked anything.
    ///
    /// # Errors
    /// [`SdkError::PollIntervalBelowFloor`] when `interval` is below the floor;
    /// [`SdkError::NothingReceived`] at the timeout; the errors of
    /// [`Receiver::poll`].
    pub async fn receive(
        &mut self,
        timeout: Duration,
        interval: Duration,
    ) -> Result<InboxOutcome, SdkError> {
        if interval < MIN_RECEIVE_POLL_INTERVAL {
            return Err(SdkError::PollIntervalBelowFloor {
                minimum: MIN_RECEIVE_POLL_INTERVAL,
            });
        }
        let attempt = async {
            loop {
                if let Some(outcome) = self.poll().await? {
                    return Ok(outcome);
                }
                tokio::time::sleep(interval).await;
            }
        };
        tokio::time::timeout(timeout, attempt)
            .await
            .map_err(|_| SdkError::NothingReceived)?
    }
}
