// SPDX-License-Identifier: AGPL-3.0-only
//! The read side of the [`Receiver`]: one source is read, the blobs the receiver
//! has not handled are routed (the linking state first, rule A1 of ADR 0025
//! section 2.8.4, then the normal handler), and each ends in one of three ways
//! that the module [`refusal`](super::refusal) decides: it opened (handled,
//! confirmed after the caller has it), it can never open (handled and
//! confirmed now), or it was refused for a local cause (left alone, opened
//! again by the next read). Beside these, a message of a contact can wait for
//! the list of its sender: its blob is held, and stays at the node until that
//! list has an answer or the hold is over (`hold`).

use std::{collections::BTreeSet, time::Duration};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_platform::error_chain::chain_text;
use tokio::select;

use super::{
    Opened, Receiver, Take,
    cursor::{Digest, digest_of},
    hold::OwnList,
    notice::ends,
    reads::Reading,
    refusal::{Refusal, of_inbox_error},
    round::Outcome,
};
use crate::{
    closing::AccountCloses,
    error::{SdkError, TransportError},
    linking::{InboxOutcome, answer_is_full},
    port::{IntroNode, OwnIntroQueue, OwnMailboxNode},
    profile::{InboxError, ProfileInbox, ReceiveError, Replies},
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
    /// When the read was first asked for, in unix milliseconds on the wall clock of the profile;
    /// `None` for a clock that gives no time. The answer may have come some calls later.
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
    /// Reads `source` once, or goes on with the read of it that an earlier call left out, handles
    /// the blobs that are new, then confirms what is due for it. The confirm comes after the
    /// handling and also when the handling fails, so a blob classed permanent is never left behind
    /// by the error that ended the round.
    ///
    /// Returns the blob to hand out. With none, the round has the outcome of the source, written
    /// before the confirm is awaited, so a poll dropped there does not read the source again; or the
    /// mailbox is due again before the queue has one.
    ///
    /// With [`Take::LinkingOnly`] only the linking state takes blobs, and an
    /// answer of the own mailbox that is full with none taken is refused
    /// ([`SdkError::OwnMailboxPageFull`]), after the confirm that was due. Such a read is never
    /// one to the end: it leaves the messages at the node.
    pub(super) async fn poll_source(
        &mut self,
        source: BlobSource,
        take: Take,
    ) -> Result<Option<Opened>, SdkError> {
        let read = match source {
            BlobSource::Mailbox => self.read_mailbox(Reading::GoesOn).await.map(Some),
            BlobSource::IntroQueue => self.read_queue().await,
        };
        let answer = match read {
            Ok(Some(answer)) => answer,
            Ok(None) => return Ok(None),
            Err(error) => {
                let failed = Self::settle(source, error)?;
                let now = self.reads.instant();
                self.rounds.ended(source, Outcome::Failed(failed), now);
                self.rounds.confirmed(source);
                return Ok(None);
            }
        };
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
        let reply_may_be_hidden =
            full && take == Take::LinkingOnly && source == BlobSource::Mailbox;
        if matches!(found, Ok(None)) && !reply_may_be_hidden {
            let now = self.reads.instant();
            self.rounds.ended(source, Outcome::Nothing(to_the_end), now);
        }
        // The outcome of `found` waits in `opened_early` across this await, so a
        // poll dropped here does not lose it.
        self.confirm_in_round(source).await;
        match found {
            Ok(None) if reply_may_be_hidden => Err(SdkError::OwnMailboxPageFull),
            Ok(Some(digest)) => Ok(self.unpark(source, &digest)),
            Ok(None) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The confirm after the read of `source`, one for a round: a failure of it is logged, and a
    /// later round sends it again.
    pub(super) async fn confirm_in_round(&mut self, source: BlobSource) {
        self.confirm_logged(source).await;
        self.rounds.confirmed(source);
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
        self.after_open.round_begins();
        // Asked anew: an answer from before the refusal does not have the grant it is made for.
        let Answer { served, .. } = self.read_mailbox(Reading::Anew).await?;
        let parked = self.park_all(served).await;
        self.confirm_logged(BlobSource::Mailbox).await;
        parked
    }

    /// The answer of the own mailbox. This, and [`Receiver::read_queue`], are the places that ask a
    /// node for a source, so they record when a read was asked for and how it ended (`reads`).
    ///
    /// # Errors
    /// Those of `Profile::permit_in`, before the node is asked; [`SdkError::Transport`];
    /// [`SdkError::NetworkNotInUse`] for an answer that came after the end of the use, which is
    /// thrown away unread.
    pub(super) async fn read_mailbox(&mut self, reading: Reading) -> Result<Answer, SdkError> {
        let _ = self.profile.permit_in(&self.used)?;
        let now = self.profile.read_begins_at();
        let key = self.mailbox.mailbox_key();
        let goes_on = self.reads.asks(BlobSource::Mailbox, reading, now);
        self.rounds.waits_for(BlobSource::Mailbox, goes_on);
        let blobs = if goes_on {
            self.mailbox_node.fetch_on(key).await
        } else {
            self.mailbox_node.fetch(key).await
        };
        self.answered(BlobSource::Mailbox, blobs)
    }

    /// The answer of the own intro queue, for a round. `None` when news of the mailbox came first, a
    /// frame of its stream or, without one, the time after which it is read again: the mailbox is
    /// due, inside the floor of the reads, and the read of the queue stays out with the time it was
    /// first asked at (`round`). A connection that is spent has another one in its place first
    /// (`renewal`): that dial is a part of the read.
    async fn read_queue(&mut self) -> Result<Option<Answer>, SdkError> {
        let now = self.profile.read_begins_at();
        let (profile, used) = (self.profile, &self.used);
        if let Err(refused) = profile.permitted_signer_in(used) {
            self.intro_renewal.forget();
            return Err(refused);
        }
        let queue = OwnIntroQueue::of(self.profile);
        let goes_on = self
            .reads
            .asks(BlobSource::IntroQueue, Reading::GoesOn, now);
        self.rounds.waits_for(BlobSource::IntroQueue, goes_on);
        let news_counts = self.rounds.news_counts();
        let has_stream = self.notices.mailbox_is_up();
        let mut without_a_stream = (news_counts && !has_stream)
            .then(|| self.profile.timer().sleep(self.mailbox_is_due_in()));
        let (node, renewal) = (&mut self.intro_node, &mut self.intro_renewal);
        let read = async {
            // The request of an earlier call was lost with its connection.
            let goes_on = goes_on && !node.is_spent();
            if node.is_spent() {
                *node = renewal.connection().await?;
            }
            let signer = profile.permitted_signer_in(used)?.intro_signer();
            let read = if goes_on {
                node.read_own_intro_on(&queue, signer).await
            } else {
                node.read_own_intro(&queue, signer).await
            };
            read.map_err(SdkError::Transport)
        };
        let blobs = select! {
            // An answer that is there counts, however much news the mailbox has.
            biased;
            blobs = read => Some(blobs),
            event = self.mailbox_node.next_mailbox_notice(), if news_counts && has_stream => {
                self.notices.mailbox_framed(event);
                None
            }
            () = ends(without_a_stream.as_mut()) => None,
        };
        let Some(blobs) = blobs else {
            // Before the wait: a call dropped in it leaves the mailbox due.
            self.rounds.mailbox_has_news();
            self.notices.next_read(self.profile.timer()).await;
            return Ok(None);
        };
        let blobs = match blobs {
            Ok(blobs) => Ok(blobs),
            Err(SdkError::Transport(error)) => Err(error),
            Err(other) => return Err(other),
        };
        self.answered(BlobSource::IntroQueue, blobs).map(Some)
    }

    /// The time until the mailbox is read again beside the read of the queue that is out, without a
    /// notify stream. It counts from what was written down and not from this call, for a window of
    /// the program is shorter.
    fn mailbox_is_due_in(&self) -> Duration {
        let now = self.reads.instant();
        let asked = self.reads.asked_at(BlobSource::IntroQueue).unwrap_or(now);
        self.rounds
            .mailbox_due_without_a_stream(asked)
            .saturating_sub(now)
    }

    /// What a read of `source` ended with, each blob with its digest; the digests the node no
    /// longer serves are dropped from what the receiver remembers.
    fn answered(
        &mut self,
        source: BlobSource,
        blobs: Result<Vec<Vec<u8>>, TransportError>,
    ) -> Result<Answer, SdkError> {
        let now = self.reads.instant();
        let asked = self.reads.asked_at(source).unwrap_or(now);
        let began = self.reads.ended(source, blobs.as_ref().err());
        self.rounds
            .was_read(source, blobs.is_err(), now.saturating_sub(asked));
        let blobs = blobs?;
        self.profile.check_use(&self.used)?;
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
        let (routed, replies, awaits_own_list) = match take {
            Take::Everything => {
                let (routed, replies, awaits) = self.route_through_handler(entry, source).await;
                (routed.map(Some), Some(replies), awaits)
            }
            Take::LinkingOnly => (
                ProfileInbox::route_to_linking(&self.linking, &entry.blob).await,
                None,
                false,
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
                    self.finish_open(replies, source == BlobSource::IntroQueue)
                        .await;
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(error) => {
                let class = if awaits_own_list {
                    Refusal::Retryable
                } else {
                    of_inbox_error(&error)
                };
                self.settle_refusal(source, entry.digest, class);
                match error {
                    InboxError::Linking(error) => Err(error.into()),
                    InboxError::Receive(ReceiveError::AlreadyShown) => {
                        tracing::debug!(?source, "dropped a copy of a message shown before");
                        // The sender sealed this copy again because no acknowledgement
                        // reached it: one more, for an accepted correspondent. A copy shown
                        // before asks for no answer, whichever source it came from.
                        if let Some(replies) = replies {
                            self.finish_open(replies, false).await;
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
    ///
    /// Neither fetch is waited for longer than a short time (`after_open`). The last value is
    /// `true` while the own list has no answer yet: the refusal of the blob is not final then.
    async fn route_through_handler(
        &mut self,
        entry: &Served,
        source: BlobSource,
    ) -> (Result<InboxOutcome, InboxError>, Replies, bool) {
        let mut routed = self.route_once(entry, source).await;
        // Taken whatever the result, so no open leaves a grant or an answer
        // token for the next one.
        let mut replies = self.opens.take_replies();
        let unkept = matches!(
            &routed,
            Err(InboxError::Receive(ReceiveError::OwnHolderNotKept))
        );
        let own_list = if unkept {
            self.learn_own_list().await
        } else {
            OwnList::NotLearned
        };
        if own_list == OwnList::Learned {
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
        (routed, replies, own_list == OwnList::Awaited)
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

    /// A blob that can never open is handled and confirmed in this round; one
    /// refused for a local cause is left alone, so the next read opens it again.
    fn settle_refusal(&mut self, source: BlobSource, digest: Digest, class: Refusal) {
        match class {
            Refusal::Permanent => self.cursor_mut(source).refused_for_good(digest),
            Refusal::Retryable => {}
        }
    }
}
