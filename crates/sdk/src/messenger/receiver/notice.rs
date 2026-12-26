// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of [`Receiver::receive`] between two rounds (ADR 0036 sections 2.3 and 2.4): a notice
//! while the notify stream of a source is up, the caller's interval while it is down, and the
//! 500 ms floor under every read.
//!
//! The state of one source is [`Stream`]: `Down`, `Up`, and `Unsupported` (the node does not
//! serve the protocol, so the receiver asks no more on this connection). `Subscribing` is the
//! attempt itself, one await of [`Receiver::wait_for_round`]. Every function that matches
//! [`Stream`] carries `#[deny(clippy::wildcard_enum_match_arm)]`.
//!
//! A round reads both sources, so a notice of either starts one. Each wake of the wait follows the
//! floor, which starts with every round: a notice inside it waits for its end and gives one round,
//! however many came (the stream coalesces them).
//!
//! No notice says that the list a held message waits for may be fetched again, so the next step of
//! a held message starts a round too, whatever the streams are.

use std::{
    future::ready,
    task::{Context, Poll, Waker},
    time::Duration,
};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::clock::{Timer, TimerSleep};
use tokio::select;

use super::{
    MIN_RECEIVE_POLL_INTERVAL, Receiver, Take,
    after_open::{BesideNotices, Stop},
};
use crate::port::{IntroNode, NoticeEvent, NotifyError, OwnIntroQueue, OwnMailboxNode};

/// The longest pause between two subscribe attempts of a source that keeps ending in Down: 30 s,
/// the heartbeat of the stream (ADR 0036 section 2.4, "Re-subscribe").
pub(super) const RESUBSCRIBE_CAP: Duration = Duration::from_secs(30);

/// Where the notify stream of one source is (ADR 0036 section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stream {
    /// No stream, or the last one ended; `failures` attempts since the last stream was up ended in
    /// Down. The source is polled, and the next attempt is due after [`resubscribe_pause`].
    Down { failures: u32 },
    /// Status `0x00` was read and answered. Reads follow a notice.
    Up,
    /// The connection does not serve the protocol: polled for as long as this connection lives.
    Unsupported,
}

impl Stream {
    /// The state of a source that never tried.
    pub(super) const FRESH: Self = Self::Down { failures: 0 };

    /// The state a subscribe attempt of a source with `failures` failed attempts since it was last
    /// up leaves it in.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(super) fn after_attempt(failures: u32, outcome: &Result<(), NotifyError>) -> Self {
        match outcome {
            Ok(()) => Self::Up,
            Err(NotifyError::Unsupported) => Self::Unsupported,
            Err(NotifyError::Denied | NotifyError::NoCapacity | NotifyError::Failed(_)) => {
                Self::Down {
                    failures: failures.saturating_add(1),
                }
            }
        }
    }

    /// The state a frame of the stream leaves it in: a notice keeps it up, an end is a drop.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(super) const fn after_event(event: NoticeEvent) -> Self {
        match event {
            NoticeEvent::Notice => Self::Up,
            NoticeEvent::Ended => Self::FRESH,
        }
    }

    /// Whether reads of the source wait for the caller's interval (it is not up).
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(super) const fn is_polled(self) -> bool {
        match self {
            Self::Down { .. } | Self::Unsupported => true,
            Self::Up => false,
        }
    }
}

/// `sleep` with its clock running. A [`Timer`] sleep counts from its first poll (the native timer
/// builds its future lazily), and every sleep here must count from the moment it is made while
/// other work is awaited first: the floor from the start of a round, the poll and the next
/// attempt from the start of the wait that follows the floor. The waker of this poll is the
/// next poll's to replace.
///
/// A sleep of 0 can end in this first poll, and a sleep that ended must not be polled again, so one
/// that is ready is handed on in its place: the wait before the step of a held message can be 0.
fn running(mut sleep: TimerSleep) -> TimerSleep {
    match sleep.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(()) => Box::pin(ready(())),
        Poll::Pending => sleep,
    }
}

/// The end of `sleep`, which never comes when there is none.
pub(super) async fn ends(sleep: Option<&mut TimerSleep>) {
    match sleep {
        Some(sleep) => sleep.await,
        None => std::future::pending().await,
    }
}

/// The wait before the next subscribe attempt of a source that `failures` attempts ended in Down:
/// one poll `interval`, doubled after each failure, at most [`RESUBSCRIBE_CAP`] and never below
/// the interval (ADR 0036 section 2.4, "Re-subscribe").
pub(super) fn resubscribe_pause(interval: Duration, failures: u32) -> Duration {
    let doubled = interval.saturating_mul(2_u32.saturating_pow(failures));
    doubled.min(RESUBSCRIBE_CAP).max(interval)
}

/// One source of the receiver: its stream, the wait before its next attempt, and whether its last
/// read left blobs behind a full answer.
struct Source {
    stream: Stream,
    /// The wait before the next attempt, armed when a wait begins and `stream` is down.
    retry: Option<TimerSleep>,
    /// The last read of the source was full: the node holds more, and no notice will say so.
    page_full: bool,
}

impl Source {
    const fn new() -> Self {
        Self {
            stream: Stream::FRESH,
            retry: None,
            page_full: false,
        }
    }

    /// Arms the wait before the next attempt of a source that is down and has none running.
    fn arm(&mut self, timer: &dyn Timer, interval: Duration) {
        if let Stream::Down { failures } = self.stream
            && self.retry.is_none()
        {
            self.retry = Some(running(timer.sleep(resubscribe_pause(interval, failures))));
        }
    }

    /// The attempt of this source ended with `outcome`.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn attempted(&mut self, outcome: &Result<(), NotifyError>) {
        let failures = match self.stream {
            Stream::Down { failures } => failures,
            Stream::Up | Stream::Unsupported => 0,
        };
        self.stream = Stream::after_attempt(failures, outcome);
        self.retry = None;
    }

    /// No attempt could be made: the source stays down and its next attempt waits longer.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn not_attempted(&mut self) {
        if let Stream::Down { failures } = self.stream {
            self.stream = Stream::Down {
                failures: failures.saturating_add(1),
            };
        }
        self.retry = None;
    }

    /// A frame of the stream arrived.
    fn framed(&mut self, event: NoticeEvent) {
        self.stream = Stream::after_event(event);
        self.retry = None;
    }

    /// The wait before the next attempt ends. It never ends for a source that is not down.
    ///
    /// The finished sleep is dropped here, before the attempt it starts: a receive cut inside the
    /// attempt must not leave a completed sleep to be polled again.
    async fn retry_due(&mut self) {
        match self.retry.as_mut() {
            Some(sleep) => {
                sleep.await;
                self.retry = None;
            }
            None => std::future::pending().await,
        }
    }
}

/// The notice state of a receiver: both sources and the floor.
pub(super) struct Notices {
    mailbox: Source,
    intro: Source,
    /// Ends 500 ms after the last round started or went on.
    floor: Option<TimerSleep>,
}

/// What ended one wait.
enum Wake {
    Poll,
    Frame(BlobSource, NoticeEvent),
    Retry(BlobSource),
    /// The next step of a held message is due.
    Held,
    /// The work after an open stopped.
    Work(Stop),
}

impl Notices {
    pub(super) const fn new() -> Self {
        Self {
            mailbox: Source::new(),
            intro: Source::new(),
            floor: None,
        }
    }

    /// A round starts or goes on now: the floor of the next one runs from here.
    pub(super) fn floor_starts(&mut self, timer: &dyn Timer) {
        self.floor = Some(running(timer.sleep(MIN_RECEIVE_POLL_INTERVAL)));
    }

    /// A new round reads the pages that were full. One that only goes on after a cut reads a source
    /// that it has the outcome of no more, so it leaves the page that is behind it due.
    pub(super) const fn new_round(&mut self) {
        self.mailbox.page_full = false;
        self.intro.page_full = false;
    }

    /// Whether the mailbox stream tells of news.
    pub(super) fn mailbox_is_up(&self) -> bool {
        self.mailbox.stream == Stream::Up
    }

    /// A frame of the mailbox stream arrived while a round waited for the queue.
    pub(super) fn mailbox_framed(&mut self, event: NoticeEvent) {
        self.mailbox.framed(event);
    }

    /// Returns when a read inside a round may start, at the end of the floor. The floor of the next
    /// one runs from here.
    pub(super) async fn next_read(&mut self, timer: &dyn Timer) {
        self.floor_passed().await;
        self.floor_starts(timer);
    }

    /// The last read of `source` returned a full answer.
    pub(super) fn page_was_full(&mut self, source: BlobSource, full: bool) {
        self.source_mut(source).page_full = full;
    }

    fn source_mut(&mut self, source: BlobSource) -> &mut Source {
        match source {
            BlobSource::Mailbox => &mut self.mailbox,
            BlobSource::IntroQueue => &mut self.intro,
        }
    }

    /// Whether an up stream left blobs behind a full page: no notice will come for them, so the
    /// next round is due as soon as the floor allows.
    fn up_with_a_full_page(&self) -> bool {
        [&self.mailbox, &self.intro]
            .iter()
            .any(|source| source.stream == Stream::Up && source.page_full)
    }

    /// Whether any source is read at the caller's interval.
    fn polls(&self) -> bool {
        self.mailbox.stream.is_polled() || self.intro.stream.is_polled()
    }

    /// The end of the floor of the last round.
    async fn floor_passed(&mut self) {
        if let Some(floor) = self.floor.as_mut() {
            floor.await;
        }
        self.floor = None;
    }

    #[cfg(test)]
    pub(super) fn streams(&self) -> (Stream, Stream) {
        (self.mailbox.stream, self.intro.stream)
    }
}

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Returns when the next round is due: a notice of an up stream, the end of the caller's
    /// `interval` while a source is polled, the status `0x00` of a stream attempted here (the one
    /// read after the subscribe), the end of a stream, the end of `held` (the wait before the next
    /// step of a held message, `None` with none held), or at once for a full page behind an up
    /// stream. Nothing returns before the floor of the last round has passed.
    ///
    /// The work after an open goes on beside it when `take` is [`Take::Everything`], and the end of
    /// a list that a message may wait for starts a round too. Work with no turn left starts a round
    /// too.
    pub(super) async fn wait_for_round(
        &mut self,
        take: Take,
        interval: Duration,
        held: Option<Duration>,
    ) {
        let profile = self.profile;
        let timer = profile.timer();
        let mut poll = running(timer.sleep(interval));
        let mut held = held.map(|wait| running(timer.sleep(wait)));
        self.notices.mailbox.arm(timer, interval);
        self.notices.intro.arm(timer, interval);
        self.notices.floor_passed().await;
        if self.notices.up_with_a_full_page() {
            return;
        }
        let mut goes_on = take == Take::Everything;
        let was_busy = self.after_open.is_busy();
        loop {
            let BesideNotices {
                mut desk,
                used,
                mailbox,
                mailbox_node,
                mut queue_node,
                notices,
            } = self.desk_beside_notices();
            let has_queue_node = queue_node.is_some();
            // Biased, so that equal readiness decides the same way every time: a frame, then an
            // attempt (a stream that comes up is read at once), then the work, then the poll. The
            // work that another wake drops here goes on at the next turn.
            let wake = select! {
                biased;
                event = mailbox_node.next_mailbox_notice(),
                    if notices.mailbox.stream == Stream::Up =>
                    Wake::Frame(BlobSource::Mailbox, event),
                event = next_notice(queue_node.as_deref_mut()),
                    if notices.intro.stream == Stream::Up =>
                    Wake::Frame(BlobSource::IntroQueue, event),
                () = notices.mailbox.retry_due() => Wake::Retry(BlobSource::Mailbox),
                () = notices.intro.retry_due(), if has_queue_node =>
                    Wake::Retry(BlobSource::IntroQueue),
                stop = Box::pin(desk.run()), if goes_on => Wake::Work(stop),
                () = &mut poll, if notices.polls() => Wake::Poll,
                () = ends(held.as_mut()) => Wake::Held,
            };
            match wake {
                Wake::Poll | Wake::Held | Wake::Work(Stop::ListEnded) => return,
                Wake::Work(Stop::QueueNodeIsFree) => {}
                Wake::Work(Stop::NeedsQueueNode) => {
                    // Lent at the next turn, unless a confirm has its place: a later round sends
                    // it.
                    goes_on = !self.confirm_is_out;
                }
                Wake::Work(Stop::Idle) => {
                    // A list that is due may have waited for the work that ended. Work with no turn
                    // left goes on in the next round, and no notice would start that one.
                    let may_have_a_list_due = was_busy && self.holds_a_message();
                    if may_have_a_list_due || self.after_open.has_no_turn_left() {
                        return;
                    }
                    goes_on = false;
                }
                Wake::Frame(source, event) => {
                    notices.source_mut(source).framed(event);
                    return;
                }
                Wake::Retry(source) => {
                    let outcome = match (source, queue_node) {
                        (BlobSource::Mailbox, _) => {
                            if profile.permit_in(used).is_err() {
                                notices.mailbox.not_attempted();
                                notices.mailbox.arm(timer, interval);
                                continue;
                            }
                            mailbox_node.subscribe_mailbox(mailbox.mailbox_key()).await
                        }
                        (BlobSource::IntroQueue, node) => {
                            // A removed device subscribes to nothing: the intro read of the
                            // round reports it and ends the poll.
                            let (Some(node), Ok(permitted)) =
                                (node, profile.permitted_signer_in(used))
                            else {
                                notices.intro.not_attempted();
                                notices.intro.arm(timer, interval);
                                continue;
                            };
                            node.subscribe_intro(
                                &OwnIntroQueue::of(profile),
                                permitted.intro_signer(),
                            )
                            .await
                        }
                    };
                    if let Err(error) = &outcome {
                        tracing::debug!(?source, %error, "a notify stream is not up");
                    }
                    notices.source_mut(source).attempted(&outcome);
                    if outcome.is_ok() {
                        return;
                    }
                    notices.mailbox.arm(timer, interval);
                    notices.intro.arm(timer, interval);
                }
            }
        }
    }
}

/// The next frame of the stream of the intro queue, which waits while the work has its connection.
async fn next_notice<I: IntroNode>(node: Option<&mut I>) -> NoticeEvent {
    match node {
        Some(node) => node.next_intro_notice().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
