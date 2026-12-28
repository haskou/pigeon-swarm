// SPDX-License-Identifier: AGPL-3.0-only
//! One notify stream from its nonce to its end (ADR 0036 rules 3 to 6), the
//! order of rule 3 item 3, cheapest first:
//!
//! 1. write the nonce of this stream, read the subscribe within the wait;
//! 2. verify the proof on a blocking thread, take the place the caps allow,
//!    and check that the authorisation still holds with the place taken;
//! 3. write the status, then one frame at a time, one byte each, answered
//!    before the next.
//!
//! The client half is read from the end of the subscribe on, also while the
//! proof is checked and while a write is pending: a byte that answers no frame
//! ends the stream (`NodeFrames`). Every other way out drops the stream at once;
//! only a refused status is followed by a close. No id, key or proof is logged.
//!
//! On a connection that named a network, a refused status waits for the floor of
//! the refusals (ADR 0038 section 2.3).

use std::{
    future::Future,
    io,
    time::{Duration, Instant},
};

use libp2p::futures::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, FutureExt as _,
};
use pigeon_net::notify::{FrameLimits, NodeFrames, NodeStep, NotifyStream, read_subscribe};
use pigeon_proto::{
    challenge::{CHALLENGE_NONCE_BYTES, ChallengeNonce},
    mailbox_v1::notify::{NodeFrame, NotifyKind, NotifySubscribe, SubscribeStatus},
};
use tokio::time::sleep_until;

use super::{
    auth::Authorised,
    hub::{Admitted, NoCapacity},
    serving::NotifyServing,
};
use crate::{
    connection_gate::SourceKeys,
    networks::{Answered, Floor, Routed, Settled},
};

/// What serves the streams of a connection.
pub(crate) enum Served {
    /// The service of the public network.
    Public(NotifyServing),
    /// For a connection that named a network: the service of a set, which the file of
    /// the network decides when a member may be asking.
    Routed(Routed<NotifyServing>),
}

/// Serves `stream` to its end. The stream and its share of the connection are
/// dropped when this returns. A stream of a member ends as soon as the device is no
/// longer one of a member, and at once when the file could not say whether it is.
pub(crate) async fn serve(served: Served, stream: NotifyStream, source: SourceKeys) {
    let route = match served {
        Served::Public(serving) => return exchange(serving, None, stream, source).await,
        Served::Routed(route) => route,
    };
    let Some(candidate) = route.candidate() else {
        let floor = route.floor();
        return exchange(route.refusing().clone(), Some(floor), stream, source).await;
    };
    let settled = tokio::task::spawn_blocking(move || route.settle()).await;
    match settled {
        Ok(Settled::Answers(serving, None)) => tokio::select! {
            () = exchange(serving, None, stream, source) => {}
            () = candidate.gone() => {}
        },
        Ok(Settled::Answers(serving, floor)) => exchange(serving, floor, stream, source).await,
        Ok(Settled::Unread(_)) | Err(_) => {}
    }
}

async fn exchange(
    serving: NotifyServing,
    floor: Option<Floor>,
    mut stream: NotifyStream,
    source: SourceKeys,
) {
    let kind = stream.kind();
    let (reader, writer) = stream.stream_mut().split();
    let _ = Exchange {
        serving,
        kind,
        source,
        floor,
        reader,
        writer,
    }
    .run()
    .await;
}

/// The two halves of one stream, with what the node serves it with. Every
/// method returns `None` for "end the stream now".
struct Exchange<R, W> {
    serving: NotifyServing,
    kind: NotifyKind,
    source: SourceKeys,
    /// The earliest moment of a refusal; `None` on a connection in the public
    /// network.
    floor: Option<Floor>,
    reader: R,
    writer: W,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Exchange<R, W> {
    async fn run(mut self) -> Option<()> {
        let nonce = self.write_nonce().await?;
        let subscribe = self.read_subscribe().await?;
        let arrival = tokio::time::Instant::now();
        let mut frames = NodeFrames::new(FrameLimits::protocol(), Instant::now());
        let (status, admitted) = self.decide(&mut frames, subscribe, nonce).await?;
        let answer = Answered::when(status == SubscribeStatus::Accepted);
        if let Some(leaves_at) = self
            .floor
            .and_then(|floor| floor.leaves_at(arrival, answer))
        {
            self.wait_until(&mut frames, leaves_at).await?;
        }
        self.write_status(&mut frames, status).await?;
        if let Some(admitted) = admitted {
            self.frames(&mut frames, &admitted).await
        } else {
            // The refusal is written; the close follows it at once.
            let _ = self.writer.close().now_or_never();
            None
        }
    }

    async fn write_nonce(&mut self) -> Option<ChallengeNonce> {
        let mut bytes = [0; CHALLENGE_NONCE_BYTES];
        self.serving.nonces().fill(&mut bytes).ok()?;
        self.write_bytes(&bytes).await?;
        Some(ChallengeNonce::new(bytes))
    }

    /// The subscribe, within the wait of an unauthenticated stream. A stream that
    /// ends short or is late is dropped with no status.
    async fn read_subscribe(&mut self) -> Option<NotifySubscribe> {
        let wait = tokio::time::sleep(self.serving.subscribe_wait());
        read_subscribe(&mut self.reader, self.kind, wait).await.ok()
    }

    /// Verifies the proof, then takes the place and checks that the registration
    /// is still the one the proof was verified under. Returns the status to
    /// write and, for an accepted stream, its place.
    async fn decide(
        &mut self,
        frames: &mut NodeFrames,
        subscribe: NotifySubscribe,
        nonce: ChallengeNonce,
    ) -> Option<(SubscribeStatus, Option<Admitted>)> {
        let auth = self.serving.auth();
        let verified = self
            .blocking(frames, move || auth.verify(&subscribe, &nonce))
            .await?;
        let Some(authorised) = verified else {
            return Some((SubscribeStatus::Denied, None));
        };
        let admitted = match self.serving.hub().admit(authorised.key(), self.source) {
            Ok(admitted) => admitted,
            Err(NoCapacity) => return Some((SubscribeStatus::NoCapacity, None)),
        };
        if !self.still_holds(frames, authorised).await? {
            return Some((SubscribeStatus::Denied, None));
        }
        Some((SubscribeStatus::Accepted, Some(admitted)))
    }

    async fn still_holds(
        &mut self,
        frames: &mut NodeFrames,
        authorised: Authorised,
    ) -> Option<bool> {
        let auth = self.serving.auth();
        self.blocking(frames, move || auth.still_holds(&authorised))
            .await
    }

    /// Runs `job` on a blocking thread and reads the client half meanwhile.
    async fn blocking<T: Send + 'static>(
        &mut self,
        frames: &mut NodeFrames,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let mut job = tokio::task::spawn_blocking(job);
        loop {
            // Biased: a byte the client already sent is read before the verdict,
            // so a byte before the status always ends the stream.
            tokio::select! {
                biased;
                byte = read_byte(&mut self.reader) => answer(frames, byte)?,
                joined = &mut job => return joined.ok(),
            }
        }
    }

    /// Waits for `moment` and reads the client half meanwhile: a byte before the
    /// status ends the stream here too.
    async fn wait_until(
        &mut self,
        frames: &mut NodeFrames,
        moment: tokio::time::Instant,
    ) -> Option<()> {
        loop {
            tokio::select! {
                biased;
                byte = read_byte(&mut self.reader) => answer(frames, byte)?,
                () = sleep_until(moment) => return Some(()),
            }
        }
    }

    async fn write_status(
        &mut self,
        frames: &mut NodeFrames,
        status: SubscribeStatus,
    ) -> Option<()> {
        let byte = frames.send_status(status, Instant::now()).ok()?;
        self.write_bytes(&[byte]).await
    }

    /// One frame at a time: a notice when something landed, a heartbeat when none
    /// was written for the heartbeat time, nothing while a frame is unanswered
    /// until the answer time is over.
    async fn frames(&mut self, frames: &mut NodeFrames, admitted: &Admitted) -> Option<()> {
        let signal = &admitted.signal;
        loop {
            if signal.is_closed() {
                return None;
            }
            let pending = signal.take_pending();
            let step = frames.step(Instant::now(), pending).ok()?;
            if pending
                && !matches!(
                    step,
                    NodeStep::Write {
                        frame: NodeFrame::Notice,
                        ..
                    }
                )
            {
                // The notice was not written (a frame is unanswered): it stays.
                signal.restore_pending();
            }
            match step {
                NodeStep::Write { byte, .. } => self.write_bytes(&[byte]).await?,
                NodeStep::AnswerExpired => return None,
                NodeStep::WaitUntil(deadline) => {
                    // Biased: an answer that is already there wins over a deadline
                    // that has just passed.
                    tokio::select! {
                        biased;
                        byte = read_byte(&mut self.reader) => answer(frames, byte)?,
                        () = signal.woken() => {}
                        () = sleep_until(deadline.into()) => {}
                    }
                }
            }
        }
    }

    /// Writes and flushes `bytes`, giving up when the write takes longer than the
    /// answer time: a client that takes no bytes is a dead stream.
    async fn write_bytes(&mut self, bytes: &[u8]) -> Option<()> {
        let write = async {
            self.writer.write_all(bytes).await?;
            self.writer.flush().await
        };
        within(FrameLimits::protocol().answer(), write).await?.ok()
    }
}

/// `work`, or `None` when it takes longer than `limit`.
async fn within<T>(limit: Duration, work: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(limit, work).await.ok()
}

/// The next byte of the client: `None` for the end of its half.
async fn read_byte<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<u8>> {
    let mut byte = [0; 1];
    Ok((reader.read(&mut byte).await? == 1).then_some(byte[0]))
}

/// Feeds a byte of the client to the frame order: `None` ends the stream, for a
/// byte that answers no frame, a byte that is not `0x00`, and the end of the
/// client's half.
fn answer(frames: &mut NodeFrames, byte: io::Result<Option<u8>>) -> Option<()> {
    frames.read_client_byte(byte.ok()??).ok()
}

#[cfg(test)]
mod tests;
