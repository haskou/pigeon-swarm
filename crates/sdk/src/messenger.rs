// SPDX-License-Identifier: AGPL-3.0-only
//! The skeleton use cases: publish an inbox on a node, send a message to a
//! contact card, read the inbox.
//!
//! All keys live in memory for the life of the process. The seed never leaves
//! [`Account`], the mailbox key never leaves a [`Receiver`], and nothing here
//! writes to disk; persistence belongs to `pigeon-store`.

use std::{sync::Arc, time::Duration};

use pigeon_core::{
    account::Account, contact::ContactCard, inbox::Inbox, outbound::OutboundConversation,
};
use pigeon_crypto::{clock::Clock, device_auth::DeviceAuthKey};
use pigeon_proto::mailbox::{MAILBOX_ID_BYTES, MailboxId};
use rand::{TryRng as _, rngs::SysRng};
use zeroize::Zeroizing;

use crate::{
    error::SdkError,
    port::{MailboxNode, NodeConnector},
};

/// A device with its identity, a way to reach nodes and a clock.
pub struct Messenger<C: NodeConnector> {
    connector: C,
    account: Arc<Account>,
    clock: Arc<dyn Clock>,
}

impl<C: NodeConnector> Messenger<C> {
    /// Builds a messenger for `account`.
    pub fn new(connector: C, account: Account, clock: Arc<dyn Clock>) -> Self {
        Self {
            connector,
            account: Arc::new(account),
            clock,
        }
    }

    /// Registers a fresh mailbox on the node at `node_address` and generates the
    /// prekeys that go with it.
    ///
    /// Returns the [`Receiver`] that reads the mailbox and the contact card that
    /// lets others write to it. The mailbox key is generated here and only the
    /// receiver holds it.
    ///
    /// # Errors
    /// [`SdkError`] when the node cannot be reached or refuses the registration.
    pub async fn publish_inbox(
        &self,
        node_address: &str,
    ) -> Result<(Receiver<C::Node>, ContactCard), SdkError> {
        let mut node = self.connector.connect(node_address).await?;
        let mailbox_id = new_mailbox_id()?;
        let key = DeviceAuthKey::generate()?;
        node.register(&mailbox_id, &key).await?;
        let (inbox, bundle) = Inbox::publish(&self.account, Arc::clone(&self.clock))?;
        let card = ContactCard::new(node_address.to_owned(), mailbox_id, bundle)?;
        let receiver = Receiver {
            node,
            account: Arc::clone(&self.account),
            inbox,
            mailbox_id,
            key,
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
    key: DeviceAuthKey,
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
        let blobs = self.node.fetch(&self.mailbox_id, &self.key).await?;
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
