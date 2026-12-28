// SPDX-License-Identifier: AGPL-3.0-only
//! The confirm side of the [`Receiver`]: what the receiver is done with, the node deletes (ADR 0021
//! sections 2.7 and 2.8). Both statements are built and signed by `pigeon-crypto` behind the ports;
//! nothing is signed here.
//! - Own mailbox: `ConfirmMailbox`, signed by the mailbox key at the time of the injected clock, on
//!   the class U connection. A node that refuses the time (`TIMESTAMP_REFUSED`) is answered once
//!   more at the lower of the own clock and the node's time (spec section 3.8.5): the corrected
//!   time is never above the own clock and there is no third try.
//! - Own intro queue: `ConfirmIntro`, signed by the device key over a fresh "intro read" challenge,
//!   on the class N connection, behind the removed-state permit like the read (ADR 0027 section
//!   2.4): a removed device sends none.
//!
//! More than 64 digests go in more than one request (`cursor::confirm_batches`). A confirm that
//! fails leaves its digests due: the next round sends them again while the node still serves the
//! blobs (a confirm is idempotent at the node).

use pigeon_core::payload::BlobSource;
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::mailbox_v1::{
    IntroBlobName, IntroBlobNames, MailboxBlobDigest, MailboxBlobDigests,
};

use super::{
    Receiver,
    cursor::{Digest, SourceCursor},
};
use crate::{
    error::{SdkError, TransportError},
    messenger::timestamp_ms,
    port::{IntroNode, OwnIntroQueue, OwnMailboxNode},
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Confirms to the node the blobs whose outcome the caller of the last
    /// [`Receiver::poll`] has taken, and anything else that is still due.
    ///
    /// A caller that must show or store the message before the node may delete
    /// it calls this once it has; a caller that does not call it has the same
    /// confirm sent by its next poll. Both sources are tried, and the error of
    /// the first that failed is returned; what failed stays due, and so does the
    /// intro queue while the answer to a first message is on its way there.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when a node refuses or does not answer the
    /// confirm; [`SdkError::OwnDeviceRemoved`] when the device was removed and
    /// [`SdkError::NetworkNotInUse`] when the use of the network ended (none is sent then);
    /// [`SdkError::ClockUnusable`] when the own mailbox needs a time the clock
    /// cannot give.
    pub async fn confirm_delivered(&mut self) -> Result<(), SdkError> {
        self.mailbox_cursor.release_delivered();
        self.intro_cursor.release_delivered();
        let mailbox = self.confirm_due(BlobSource::Mailbox).await;
        let intro = self.confirm_due(BlobSource::IntroQueue).await;
        mailbox.and(intro)
    }

    /// The start of a poll: the caller of the last poll has the outcomes it was
    /// given, so their confirms are due. They are sent by the read of their
    /// source that follows ([`Receiver::poll_source`]), after it dropped the
    /// digests the node no longer serves: a blob that expired, or that another
    /// reader confirmed, is not confirmed again.
    pub(super) fn release_delivered(&mut self) {
        self.mailbox_cursor.release_delivered();
        self.intro_cursor.release_delivered();
    }

    /// [`Receiver::confirm_due`] with a failure logged (class and error, never
    /// a digest) instead of returned.
    pub(super) async fn confirm_logged(&mut self, source: BlobSource) {
        if let Err(error) = self.confirm_due(source).await {
            tracing::warn!(?source, error = %chain_text(&error), "a confirm was not sent; it is sent again later");
        }
    }

    /// The cursor of `source`.
    pub(super) const fn cursor_mut(&mut self, source: BlobSource) -> &mut SourceCursor {
        match source {
            BlobSource::Mailbox => &mut self.mailbox_cursor,
            BlobSource::IntroQueue => &mut self.intro_cursor,
        }
    }

    /// Sends the confirms that are due for `source`, one request per batch, and
    /// stops at the first that fails.
    ///
    /// The confirm of the intro queue and the delivery of an answer share one place of the
    /// connection, and the one that is out keeps it (ADR 0021 section 2.14). While an answer is out
    /// nothing is confirmed here: the names stay due, and a later round sends them.
    async fn confirm_due(&mut self, source: BlobSource) -> Result<(), SdkError> {
        if source == BlobSource::IntroQueue {
            if !self.confirm_is_out && self.after_open.delivers_an_answer() {
                return Ok(());
            }
            self.confirm_is_out = false;
        }
        for batch in self.cursor_mut(source).due_batches() {
            match source {
                BlobSource::Mailbox => self.confirm_mailbox(&batch).await?,
                BlobSource::IntroQueue => {
                    // Stays set when the call is dropped in the wait.
                    self.confirm_is_out = true;
                    let sent = self.confirm_intro(&batch).await;
                    self.confirm_is_out = false;
                    sent?;
                }
            }
            self.cursor_mut(source).confirmed(&batch);
        }
        Ok(())
    }

    /// One `ConfirmMailbox`, with the one corrected retry of `TIMESTAMP_REFUSED`. Each of the two
    /// takes its own permit: a removed device, and one that ended the use of the network, sends
    /// none.
    async fn confirm_mailbox(&mut self, batch: &[Digest]) -> Result<(), SdkError> {
        let digests = MailboxBlobDigests::new(
            batch
                .iter()
                .map(|digest| MailboxBlobDigest::new(*digest))
                .collect(),
        )
        .map_err(TransportError::request)?;
        let key = self.mailbox.mailbox_key();
        let own_time_ms = timestamp_ms(self.clock.as_ref())?;
        let _ = self.profile.permit_in(&self.used)?;
        match self.mailbox_node.confirm(key, own_time_ms, &digests).await {
            Err(TransportError::TimestampRefused { node_time_ms }) => {
                let _ = self.profile.permit_in(&self.used)?;
                Ok(self
                    .mailbox_node
                    .confirm(key, own_time_ms.min(node_time_ms), &digests)
                    .await?)
            }
            sent => Ok(sent?),
        }
    }

    /// One `ConfirmIntro`, signed by the signer of a device that is not removed.
    async fn confirm_intro(&mut self, batch: &[Digest]) -> Result<(), SdkError> {
        let names = IntroBlobNames::new(
            batch
                .iter()
                .map(|digest| IntroBlobName::new(*digest))
                .collect(),
        )
        .map_err(TransportError::request)?;
        let signer = self.profile.permitted_signer_in(&self.used)?.intro_signer();
        let queue = OwnIntroQueue::of(self.profile);
        Ok(self
            .intro_node
            .confirm_own_intro(&queue, &names, signer)
            .await?)
    }
}
