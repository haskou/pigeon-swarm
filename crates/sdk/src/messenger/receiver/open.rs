// SPDX-License-Identifier: AGPL-3.0-only
//! The read side of the [`Receiver`]: one source is read, the blobs the receiver
//! has not handled are routed (the linking state first, rule A1 of ADR 0025
//! section 2.8.4, then the normal handler), and each ends in one of three ways
//! that the module [`refusal`](super::refusal) decides: it opened (handled,
//! confirmed after the caller has it), it can never open (handled and
//! confirmed now), or it was refused for a local cause (left alone, opened
//! again by the next read).

use std::collections::BTreeSet;

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_platform::error_chain::chain_text;

use super::{
    Opened, Read, Receiver, Take,
    cursor::{Digest, digest_of},
    refusal::{Refusal, of_inbox_error},
};
use crate::{
    closing::AccountCloses,
    error::{SdkError, TransportError},
    linking::{InboxOutcome, answer_is_full},
    port::{IntroNode, OwnIntroQueue, OwnMailboxNode},
    profile::{
        InboxError, ProfileInbox, ReceiveError, Replies,
        devices::grants::gate::{Held, HeldOwnGrant},
    },
};

/// One blob of an answer with its digest, computed from the bytes read.
pub(super) struct Served {
    blob: Vec<u8>,
    pub(super) digest: Digest,
}

/// What one read of a source returned.
pub(super) struct Answer {
    /// Each blob with its digest, oldest first.
    pub(super) served: Vec<Served>,
    /// The node may have left blobs out of the answer ([`answer_is_full`]).
    pub(super) full: bool,
    /// When the read began, in unix milliseconds on the wall clock of the profile; `None` for a
    /// clock that gives no time.
    pub(super) began: Option<u64>,
}

/// The log line of a blob the normal handler refused. A message dropped because the user refuses
/// strangers and a message that waits for the list of its sender are no fault, so each is a debug
/// line that carries no account.
fn log_refusal(source: BlobSource, class: Refusal, error: &ReceiveError) {
    match error {
        ReceiveError::StrangerRefused => {
            tracing::debug!(?source, "dropped a message of a stranger, as the user set");
        }
        ReceiveError::ContactListDue => {
            tracing::debug!(
                ?source,
                "a message of a contact waits for the list of its sender"
            );
        }
        _ => {
            tracing::warn!(?source, ?class, error = %chain_text(error), "skipped a blob that does not open");
        }
    }
}

#[cfg(test)]
impl<'profile, N: OwnMailboxNode, I: IntroNode> Receiver<'profile, N, I> {
    /// This receiver with `directory` as its class N connection, for the tests
    /// that count what the receiver asks of it.
    pub(crate) fn with_directory(
        mut self,
        directory: Box<dyn crate::profile::ReceiverDirectory + 'profile>,
    ) -> Self {
        self.directory = Some(directory);
        self
    }
}

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Reads `source` once, handles the blobs that are new, then confirms what
    /// is due for it. The confirm comes after the handling and also when the
    /// handling fails, so a blob classed permanent is never left behind by the
    /// error that ended the round.
    ///
    /// With [`Take::LinkingOnly`] only the linking state takes blobs, and an
    /// answer of the own mailbox that is full with none taken is refused
    /// ([`SdkError::OwnMailboxPageFull`]), after the confirm that was due. Such a read is never
    /// one to the end: it leaves the messages at the node.
    pub(super) async fn poll_source(
        &mut self,
        source: BlobSource,
        take: Take,
    ) -> Result<Read, SdkError> {
        let answer = self.read(source).await?;
        let found = self.open_first(source, &answer.served, take).await;
        let to_the_end = self.to_empty_since(source, &answer);
        if (source, take) == (BlobSource::Mailbox, Take::Everything) {
            self.record_own_read(&answer);
        }
        let full = answer.full;
        if answer
            .served
            .iter()
            .all(|entry| self.cursor_mut(source).held_for(&entry.digest).is_some())
        {
            // No confirm moves a page of held blobs on, so it is not read again at once.
            self.notices.page_was_full(source, false);
        }
        drop(answer);
        // The outcome of `found` waits in `opened_early` across this await, so a
        // poll dropped here does not lose it.
        self.confirm_logged(source).await;
        let reply_may_be_hidden =
            full && take == Take::LinkingOnly && source == BlobSource::Mailbox;
        match found {
            Ok(None) if reply_may_be_hidden => Err(SdkError::OwnMailboxPageFull),
            Ok(Some(digest)) => Ok(self
                .unpark(source, &digest)
                .map_or(Read::Nothing(None), Read::Blob)),
            Ok(None) => Ok(Read::Nothing(to_the_end)),
            Err(error) => Err(error),
        }
    }

    /// Takes the outcome of the blob `digest` out of the parked ones: the round
    /// returns it, with no await after this.
    pub(super) fn unpark(&mut self, source: BlobSource, digest: &Digest) -> Option<Opened> {
        let at = self
            .opened_early
            .iter()
            .position(|opened| opened.source == source && opened.digest == *digest)?;
        self.opened_early.remove(at)
    }

    /// Reads the own mailbox once for a send whose `Put` was refused: a grant
    /// that the contact wrote there after it rotated its mailbox is stored by
    /// the profile inbox (intake of ADR 0021 section 2.5) before the send
    /// retries. It is the same read as [`Receiver::poll`] makes: the linking
    /// state first (rule A1), the digests of the blobs looked at are
    /// remembered, so no blob is opened twice, and what opened as a message or
    /// as a linking event waits for the next `poll`, which confirms it once the
    /// caller has it. A blob that can never open is confirmed now.
    ///
    /// # Errors
    /// As [`Receiver::poll`] for the mailbox source.
    pub(in crate::messenger) async fn take_grants_from_mailbox(&mut self) -> Result<(), SdkError> {
        self.profile.start_receive_round();
        let Answer { served, .. } = self.read(BlobSource::Mailbox).await?;
        let parked = self.park_all(served).await;
        self.confirm_logged(BlobSource::Mailbox).await;
        parked
    }

    /// The answer of `source` with the digest of each blob; the digests the
    /// node no longer serves are dropped from what the receiver remembers. The
    /// one place that asks a node for a source, so the one that records how a
    /// read ended (`reads`).
    pub(super) async fn read(&mut self, source: BlobSource) -> Result<Answer, SdkError> {
        let began = self.profile.read_begins_at();
        let blobs = match source {
            BlobSource::Mailbox => {
                self.reads.asks(source);
                self.mailbox_node.fetch(self.mailbox.mailbox_key()).await
            }
            BlobSource::IntroQueue => {
                let signer = self.profile.permitted_signer()?.intro_signer();
                let queue = OwnIntroQueue::of(self.profile);
                self.reads.asks(source);
                self.intro_node.read_own_intro(&queue, signer).await
            }
        };
        self.reads.ended(source, blobs.as_ref().err());
        let blobs = blobs?;
        let full = answer_is_full(&blobs);
        self.notices.page_was_full(source, full);
        let served: Vec<Served> = blobs
            .into_iter()
            .map(|blob| Served {
                digest: digest_of(&blob),
                blob,
            })
            .collect();
        let answer: BTreeSet<Digest> = served.iter().map(|entry| entry.digest).collect();
        self.cursor_mut(source).keep_only(&answer);
        Ok(Answer {
            served,
            full,
            began,
        })
    }

    /// The first new blob of `served` that `take` takes: the rest waits for
    /// the next poll, which reads the source again. Its outcome is parked, and
    /// the digest of the blob names it.
    async fn open_first(
        &mut self,
        source: BlobSource,
        served: &[Served],
        take: Take,
    ) -> Result<Option<Digest>, SdkError> {
        for entry in served {
            if self.cursor_mut(source).is_handled(&entry.digest)
                || (take == Take::Everything && self.is_waiting(source, &entry.digest))
            {
                continue;
            }
            if self.route(entry, source, take).await? {
                return Ok(Some(entry.digest));
            }
        }
        Ok(None)
    }

    /// Handles every new blob of `served` and keeps what opened for the next
    /// poll. A close of the handle ends it before the next blob, which stays at the node, with the
    /// error of a read that the close cut: the answer was not looked at whole, so a grant in the
    /// rest of it may be the one a refused send needs.
    async fn park_all(&mut self, served: Vec<Served>) -> Result<(), SdkError> {
        let mut point = self.closing.rows();
        for entry in served {
            if self.mailbox_cursor.is_handled(&entry.digest)
                || self.is_waiting(BlobSource::Mailbox, &entry.digest)
            {
                continue;
            }
            if point.stops().await {
                return Err(TransportError::request(AccountCloses).into());
            }
            self.route(&entry, BlobSource::Mailbox, Take::Everything)
                .await?;
        }
        Ok(())
    }

    /// One blob of `source`. With [`Take::Everything`]: the linking state
    /// first (A1), the handler only for what it left alone. With
    /// [`Take::LinkingOnly`]: the linking state alone, and a blob it leaves
    /// alone is `Ok(None)` with nothing opened, held, answered, learned or
    /// marked, so the node keeps it. A poll that is dropped while it waits for
    /// the linking state (an `offer` holds it across a dial) does not lose the
    /// blob it never routed.
    ///
    /// A blob that opened has its outcome parked in `opened_early` before the
    /// first await after the open (the answer of an intro, the keep of a grant),
    /// so a drop there leaves the message for the next round. `true` when an
    /// outcome was parked.
    ///
    /// # Errors
    /// [`SdkError::Linking`] for a reply that broke the strict reader; the blob
    /// is handled when that refusal is permanent.
    async fn route(
        &mut self,
        entry: &Served,
        source: BlobSource,
        take: Take,
    ) -> Result<bool, SdkError> {
        // `replies` is `Some` only when the normal handler ran.
        let (routed, replies) = match take {
            Take::Everything => {
                let (routed, replies) = self.route_through_handler(entry, source).await;
                (routed.map(Some), Some(replies))
            }
            Take::LinkingOnly => (
                ProfileInbox::route_to_linking(&self.linking, &entry.blob).await,
                None,
            ),
        };
        match routed {
            Ok(Some(outcome)) => {
                self.cursor_mut(source).opened(entry.digest);
                self.opened_early.push_back(Opened {
                    outcome,
                    source,
                    digest: entry.digest,
                });
                if let Some(replies) = replies {
                    self.finish_open(replies, source).await;
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(error) => {
                let class = of_inbox_error(&error);
                self.settle_refusal(source, entry.digest, class);
                match error {
                    InboxError::Linking(error) => Err(error.into()),
                    InboxError::Receive(ReceiveError::AlreadyShown) => {
                        tracing::debug!(?source, "dropped a copy of a message shown before");
                        // The sender sealed this copy again because no acknowledgement
                        // reached it: one more, for an accepted correspondent.
                        if let Some(replies) = replies {
                            self.finish_open(replies, source).await;
                        }
                        Ok(false)
                    }
                    InboxError::Receive(error) => {
                        log_refusal(source, class, &error);
                        Ok(false)
                    }
                }
            }
        }
    }

    /// `entry` through the linking state and the normal handler, with what the
    /// handler handed the receiver for its gate. One learning fetch of the own
    /// list per open when a message of a sibling the held list does not name
    /// was refused, then the blob is opened once more and that result is final
    /// (spec section 3.10.4 point 4). The same for the list of a held contact
    /// when the open of its message authenticated a device that no list of this
    /// open names ([`ReceiveError::ContactListDue`]; ADR 0002 section 2.10, R7
    /// receive side): the blob is held from before the fetch, so a poll dropped
    /// there leaves it held, until a pass ends with any other result.
    async fn route_through_handler(
        &mut self,
        entry: &Served,
        source: BlobSource,
    ) -> (Result<InboxOutcome, InboxError>, Replies) {
        let mut routed = self.route_once(entry, source).await;
        // Taken whatever the result, so no open leaves a grant or an answer
        // token for the next one.
        let mut replies = self.opens.take_replies();
        let unkept = matches!(
            &routed,
            Err(InboxError::Receive(ReceiveError::OwnHolderNotKept))
        );
        if unkept && self.learn_own_list().await {
            routed = self.route_once(entry, source).await;
            replies = self.opens.take_replies();
        }
        let asked = matches!(
            &routed,
            Err(InboxError::Receive(ReceiveError::ContactListDue))
        );
        if let (true, Some(contact)) = (asked, replies.list_due.take()) {
            self.cursor_mut(source).hold(entry.digest, contact);
            if self.fetch_due_list(&contact).await {
                // The open was rolled back; this one is final, and it names the sender only when
                // a list confirmed the device.
                routed = self.route_once(entry, source).await;
                replies = self.opens.take_replies();
            }
        }
        if !matches!(
            &routed,
            Err(InboxError::Receive(ReceiveError::ContactListDue))
        ) {
            self.cursor_mut(source).release(&entry.digest);
        }
        (routed, replies)
    }

    /// After an open that succeeded, or that refused a copy shown before (which
    /// hands only its acknowledgement): the receive-side R3 first (it may
    /// confirm the record the answer and the acknowledgement are sealed on),
    /// then the answer: only for a blob of the intro queue, never for one a send
    /// read from the own mailbox; then the acknowledgement of a text.
    async fn finish_open(&mut self, replies: Replies, source: BlobSource) {
        // Every reply is named, so a reply added to `Replies` does not compile
        // until it is handled here.
        let Replies {
            held,
            answer,
            ack,
            granted,
            // Consumed by `route_through_handler`, before the open is final.
            list_due: _,
        } = replies;
        self.confirm_held(held).await;
        if let (BlobSource::IntroQueue, Some(answer)) = (source, answer) {
            // Boxed: the answer holds a seal of the send path, which would grow
            // the future of every poll and every send.
            Box::pin(self.answer_intro(answer)).await;
        }
        if let Some(due) = ack {
            // Boxed for the same reason as the answer.
            Box::pin(self.queue_ack(due)).await;
        }
        // The grant the open carried is kept now (or dropped): what is owed its sender goes.
        if let Some(account) = granted {
            Box::pin(self.settle_owed_acks(Some(&account))).await;
        }
    }

    /// One pass of `entry` through the linking state and the handler.
    async fn route_once(
        &mut self,
        entry: &Served,
        source: BlobSource,
    ) -> Result<InboxOutcome, InboxError> {
        let account: &Account = self.account.account();
        let opens = &mut *self.opens;
        let mut handler = |account: &Account, blob: &[u8]| opens.open(account, blob, source);
        ProfileInbox::open_or_link_with(&self.linking, &mut handler, account, &entry.blob).await
    }

    /// The one fetch of the own list of this open, on the class N directory
    /// connection, as a learning exit. `true` only when the answer was
    /// observed, so the blob is worth opening again. Without a directory
    /// connection, or when this open already tried, nothing is asked; the try
    /// is marked before the request, so a fetch that fails counts.
    async fn learn_own_list(&mut self) -> bool {
        let Some(directory) = self.directory.as_mut() else {
            return false;
        };
        if !self.profile.try_first_own_list_fetch() {
            return false;
        }
        directory
            .learn_own_list(self.profile, self.account.account())
            .await
            .is_ok()
    }

    /// Row G6 of the grant gate (`devices/grants/gate.rs`): keeps the grant of
    /// a sibling when its trigger holds, a list served in this open was
    /// observed, else the one learning fetch of the open was, and that one must
    /// have been observed and verified. The one place of that trigger; the
    /// holder checks are `Profile::keep_own_grant`'s.
    async fn confirm_own_grant(&mut self, held: HeldOwnGrant) {
        let served = self.profile.own_list_served()
            || (self.learn_own_list().await && self.profile.own_list_served());
        if served {
            self.profile.keep_own_grant(held);
        }
    }

    /// The gate of the grant the last open held, by its kind: kept or dropped,
    /// never an error of the poll. Without a directory connection a
    /// correspondent's grant is dropped, and so is a sibling's unless a list
    /// was already served in this open.
    async fn confirm_held(&mut self, held: Option<Held>) {
        match held {
            Some(Held::Correspondent(held)) => {
                if let Some(keeper) = self
                    .directory
                    .as_mut()
                    .and_then(|directory| directory.grants())
                {
                    keeper
                        .confirm(self.profile, self.account.account(), &self.clock, held)
                        .await;
                }
            }
            Some(Held::Own(held)) => self.confirm_own_grant(held).await,
            None => {}
        }
    }

    /// A blob that can never open is handled and confirmed in this round; one
    /// refused for a local cause is left alone, so the next read opens it again.
    fn settle_refusal(&mut self, source: BlobSource, digest: Digest, class: Refusal) {
        match class {
            Refusal::Permanent => self.cursor_mut(source).refused_for_good(digest),
            Refusal::Retryable => {}
        }
    }
}
