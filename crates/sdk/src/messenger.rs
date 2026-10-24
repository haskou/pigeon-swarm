// SPDX-License-Identifier: AGPL-3.0-only
//! The skeleton use cases: publish an inbox on a node, send a message to a
//! contact card, read the inbox.
//!
//! All keys live in memory for the life of the process. The seed never leaves
//! [`Account`], and nothing here writes to disk; persistence belongs to
//! `pigeon-store`. The mailbox key is the device authentication key (spec
//! §3.2): every inbox of a device registers and reads with that one key, shared
//! by reference counting and never copied.

use std::{sync::Arc, time::Duration};

use pigeon_core::{
    account::Account, contact::ContactCard, inbox::Inbox, outbound::OutboundConversation,
};
use pigeon_crypto::clock::Clock;
use pigeon_proto::mailbox::{MAILBOX_ID_BYTES, MailboxId};
use pigeon_store::device_state::DeviceState;
use rand::{TryRng as _, rngs::SysRng};
use zeroize::Zeroizing;

use crate::{
    error::SdkError,
    mailbox_auth::MailboxAuth,
    port::{MailboxNode, NodeConnector},
};

/// A device with its identity, a way to reach nodes and a clock.
pub struct Messenger<C: NodeConnector> {
    connector: C,
    account: Arc<Account>,
    clock: Arc<dyn Clock>,
    mailbox_auth: Arc<MailboxAuth>,
}

impl<C: NodeConnector> Messenger<C> {
    /// Builds a messenger for `account` on a device that keeps no profile.
    ///
    /// The device has no [`DeviceState`], so the messenger makes one
    /// authentication key when it first needs it and uses it for every inbox
    /// it publishes. A device with a profile uses [`Messenger::with_device`].
    pub fn new(connector: C, account: Account, clock: Arc<dyn Clock>) -> Self {
        Self::with_auth(connector, account, clock, MailboxAuth::ephemeral())
    }

    /// Builds a messenger for `account` on the device whose state is `device`.
    ///
    /// Every inbox registers and reads with `device`'s authentication key
    /// (spec §3.2), so the key is the same across inboxes and across restarts.
    /// `account` should come from [`crate::device::device_account`] with the same
    /// `device`, so that the bundles carry its registration id too.
    pub fn with_device(
        connector: C,
        account: Account,
        device: Arc<DeviceState>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::with_auth(connector, account, clock, MailboxAuth::stored(device))
    }

    fn with_auth(
        connector: C,
        account: Account,
        clock: Arc<dyn Clock>,
        mailbox_auth: MailboxAuth,
    ) -> Self {
        Self {
            connector,
            account: Arc::new(account),
            clock,
            mailbox_auth: Arc::new(mailbox_auth),
        }
    }

    /// Registers a fresh mailbox on the node at `node_address` and generates the
    /// prekeys that go with it.
    ///
    /// Returns the [`Receiver`] that reads the mailbox and the contact card that
    /// lets others write to it. The mailbox is registered with the device
    /// authentication key, the same one for every inbox of this device.
    ///
    /// # Errors
    /// [`SdkError`] when the node cannot be reached or refuses the registration.
    pub async fn publish_inbox(
        &self,
        node_address: &str,
    ) -> Result<(Receiver<C::Node>, ContactCard), SdkError> {
        let mut node = self.connector.connect(node_address).await?;
        let mailbox_id = new_mailbox_id()?;
        node.register(&mailbox_id, self.mailbox_auth.key()?).await?;
        let (inbox, bundle) = Inbox::publish(&self.account, Arc::clone(&self.clock))?;
        let card = ContactCard::new(node_address.to_owned(), mailbox_id, bundle)?;
        let receiver = Receiver {
            node,
            account: Arc::clone(&self.account),
            inbox,
            mailbox_id,
            mailbox_auth: Arc::clone(&self.mailbox_auth),
            seen: 0,
        };
        Ok((receiver, card))
    }

    /// Encrypts `plaintext` for the device on `card` and stores it in its
    /// mailbox, on the node the card names.
    ///
    /// # Errors
    /// [`SdkError`] when the card is not usable, the plaintext is too large, or
    /// the node cannot be reached or refuses the blob.
    pub async fn send(&self, card: &ContactCard, plaintext: &[u8]) -> Result<(), SdkError> {
        let mut conversation =
            OutboundConversation::start(&self.account, card, Arc::clone(&self.clock))?;
        let blob = conversation.seal(plaintext)?;
        let mut node = self.connector.connect(card.node_address()).await?;
        node.put(card.mailbox_id(), blob).await?;
        Ok(())
    }
}

/// Reads the mailbox that [`Messenger::publish_inbox`] registered.
pub struct Receiver<N: MailboxNode> {
    node: N,
    account: Arc<Account>,
    inbox: Inbox,
    mailbox_id: MailboxId,
    mailbox_auth: Arc<MailboxAuth>,
    /// How many blobs of the mailbox were already looked at. The node returns
    /// the whole mailbox, oldest first, and does not drop what it returned.
    seen: usize,
}

impl<N: MailboxNode> Receiver<N> {
    /// Reads the mailbox once and returns the first new message that opens.
    ///
    /// A blob that does not open (garbled, replayed, from an unknown sender) is
    /// logged without its content and skipped.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node cannot be read.
    pub async fn poll(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, SdkError> {
        let key = self.mailbox_auth.key()?;
        let blobs = self.node.fetch(&self.mailbox_id, key).await?;
        while let Some(blob) = blobs.get(self.seen) {
            self.seen += 1;
            match self.inbox.open(&self.account, blob) {
                Ok(plaintext) => return Ok(Some(plaintext)),
                Err(error) => tracing::warn!(%error, "skipped a blob that does not open"),
            }
        }
        Ok(None)
    }

    /// Polls every `interval` until a message opens or `timeout` passes.
    ///
    /// # Errors
    /// [`SdkError::NothingReceived`] at the timeout; [`SdkError::Transport`]
    /// when the node cannot be read.
    pub async fn receive(
        &mut self,
        timeout: Duration,
        interval: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let attempt = async {
            loop {
                if let Some(plaintext) = self.poll().await? {
                    return Ok(plaintext);
                }
                tokio::time::sleep(interval).await;
            }
        };
        tokio::time::timeout(timeout, attempt)
            .await
            .map_err(|_| SdkError::NothingReceived)?
    }
}

/// A random 256-bit mailbox id from the operating-system source (spec 4.5).
fn new_mailbox_id() -> Result<MailboxId, SdkError> {
    let mut bytes = [0_u8; MAILBOX_ID_BYTES];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| SdkError::RandomSource)?;
    Ok(MailboxId::new(bytes))
}
