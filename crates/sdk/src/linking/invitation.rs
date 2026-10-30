// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation of the new device (ADR 0025 sections 2.1, 2.6.3, 2.6.5 and
//! 2.8.3 up to the read).
//!
//! An [`Invitation`] exists only after the node accepted the bundle, so the
//! code it gives out always names a bundle the node holds (N0). It owns the
//! secret [`TemporaryIdentity`] of one linking, in memory only: it takes no
//! profile, path or store, has no `Clone`, `Debug` or `Display`, and drops (and
//! so wipes) the identity when it ends. A restart of the app ends it; the user
//! starts again.
//!
//! It ends in one of four ways, and none can be undone:
//!
//! - [`Invitation::complete`]: a provisioning was accepted (N7), so no later
//!   blob can arrive;
//! - [`Invitation::cancel`]: the user gave up;
//! - the end of the grace ([`DELIVERY_GRACE`](super::DELIVERY_GRACE)) seen by
//!   [`Invitation::poll`]: the invitation is wiped and a last close is tried,
//!   which frees the node's slot early if the node's clock ran behind ours;
//! - a failed restart.
//!
//! It does not close when the two minutes of the code are over: a provisioning
//! may still be in flight during the grace (ADR 0025 section 2.6.5).

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use pigeon_crypto::{clock::Clock, identity_records::linking_bundle::temporary::TemporaryIdentity};
use pigeon_proto::mailbox_v1::{ErrorCode, limits::MAX_GET_BLOBS};

use super::{
    DELIVERY_GRACE, INVITATION_LIFETIME, LinkingError, connect_to_node,
    publish::{Published, publish_first},
};
use crate::{
    error::TransportError,
    linking_code::LinkingCode,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    port::{LinkingConnector, LinkingNode},
};

/// Where an invitation is in its life, by the local clock since the node
/// accepted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The two minutes in which the code may be shown and the node serves the
    /// bundle.
    Showing,
    /// The grace after them: the code is no longer shown, but a provisioning
    /// already on its way can still be read.
    Delivery,
    /// Over. The values are wiped as soon as the invitation notices.
    Ended,
}

/// What one read of the temporary queue found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Blobs that arrived since the last read, oldest first. They are
    /// untrusted: the checks N1 to N6 belong to the caller. `ReadIntro` does
    /// not remove a blob, so the invitation hands each blob out once.
    Blobs(Vec<Vec<u8>>),
    /// Nothing new.
    Empty,
    /// The node answered `DENIED` while the invitation should be live: it lost
    /// the binding (a node restart deletes every linking row, ADR 0025 section
    /// 2.6.3). The old values are wiped and a new invitation with new values is
    /// published; the caller shows [`Invitation::code`] again and tells the
    /// user.
    Restarted,
    /// The grace is over; the invitation is wiped.
    Expired,
}

/// What one read found and whether the node's answer was full.
pub(super) struct PolledRound {
    pub(super) outcome: PollOutcome,
    /// The answer held `MAX_GET_BLOBS` blobs, so more may follow (N6).
    pub(super) full: bool,
}

impl PolledRound {
    const fn of(outcome: PollOutcome) -> Self {
        Self {
            outcome,
            full: false,
        }
    }

    fn of_read(read: ReadRound) -> Self {
        let outcome = if read.fresh.is_empty() {
            PollOutcome::Empty
        } else {
            PollOutcome::Blobs(read.fresh)
        };
        Self {
            outcome,
            full: read.total >= MAX_GET_BLOBS,
        }
    }
}

/// The blobs of one read not handed out before, and how many the node returned.
struct ReadRound {
    fresh: Vec<Vec<u8>>,
    total: usize,
}

/// The values of one published invitation.
struct Live<N> {
    identity: TemporaryIdentity,
    /// The connection that reads; `None` after a failure, and reopened (with
    /// the check E2) by the next read.
    node: Option<N>,
    code: LinkingCode,
    published_at: SystemTime,
    /// How many blobs of the queue were already handed out.
    seen: usize,
}

impl<N> From<Published<N>> for Live<N> {
    fn from(published: Published<N>) -> Self {
        Self {
            identity: published.identity,
            node: Some(published.node),
            code: published.code,
            published_at: published.at,
            seen: 0,
        }
    }
}

/// One linking invitation of the new device, published at a node.
pub struct Invitation<C: LinkingConnector> {
    connector: C,
    clock: Arc<dyn Clock>,
    /// The nodes a restart tries, in order.
    candidates: Vec<String>,
    /// `None` once the invitation ended.
    live: Option<Live<C::Node>>,
}

impl<C: LinkingConnector> Invitation<C> {
    /// Makes fresh temporary values, publishes their bundle at the first of
    /// `candidates` that accepts it, and returns the invitation (N0: before
    /// this returns there is nothing to show). Each candidate is a multiaddr
    /// ending in `/p2p/<peer-id>`; a node that refuses, cannot be reached or
    /// proves another peer id makes the next one run.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NoNodeAddress`] without candidates; the error of the
    /// last node when none accepts; [`LinkingError::ClockUnusable`] and
    /// [`LinkingError::Bundle`] when no bundle can be made.
    pub async fn publish(
        connector: C,
        candidates: &[String],
        clock: Arc<dyn Clock>,
    ) -> Result<Self, LinkingError> {
        let published = publish_first(&connector, candidates, clock.as_ref()).await?;
        Ok(Self {
            connector,
            clock,
            candidates: candidates.to_vec(),
            live: Some(published.into()),
        })
    }

    /// Where the invitation is in its life.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.live.as_ref().map_or(Phase::Ended, |live| {
            phase_at(live.published_at, self.clock.now())
        })
    }

    /// The code to show, as a QR or as text, while the two minutes last.
    ///
    /// # Errors
    ///
    /// [`LinkingError::CodeExpired`] during the grace, when the code must not
    /// be shown any more; [`LinkingError::Ended`] after it.
    pub fn code(&self) -> Result<&LinkingCode, LinkingError> {
        let live = self.live.as_ref().ok_or(LinkingError::Ended)?;
        match phase_at(live.published_at, self.clock.now()) {
            Phase::Showing => Ok(&live.code),
            Phase::Delivery => Err(LinkingError::CodeExpired),
            Phase::Ended => Err(LinkingError::Ended),
        }
    }

    /// Reads the temporary queue once with `ReadIntro`, proven by the
    /// temporary device key (ADR 0025 section 2.8.3, "Reading").
    ///
    /// A `DENIED` answer to the read or to its challenge restarts the
    /// invitation with new values ([`PollOutcome::Restarted`]). A failed read
    /// drops the connection and the next read opens one again, with the check
    /// E2.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when the invitation is over;
    /// [`LinkingError::Transport`] when the read fails or the node refuses it
    /// with anything but `DENIED`; the error of a restart that finds no node,
    /// after which the invitation is over.
    pub async fn poll(&mut self) -> Result<PollOutcome, LinkingError> {
        self.poll_round().await.map(|round| round.outcome)
    }

    /// As [`Invitation::poll`], and says whether the answer was full (the node
    /// returned `MAX_GET_BLOBS` blobs), which the rule N6 needs.
    pub(super) async fn poll_round(&mut self) -> Result<PolledRound, LinkingError> {
        let now = self.clock.now();
        let live = self.live.as_mut().ok_or(LinkingError::Ended)?;
        if phase_at(live.published_at, now) == Phase::Ended {
            self.expire().await;
            return Ok(PolledRound::of(PollOutcome::Expired));
        }
        match read_round(&self.connector, live).await {
            Ok(read) => Ok(PolledRound::of_read(read)),
            Err(LinkingError::Transport(TransportError::Rejected(ErrorCode::Denied))) => {
                self.restart().await?;
                Ok(PolledRound::of(PollOutcome::Restarted))
            }
            Err(error) => Err(error),
        }
    }

    /// The secret temporary identity, for the checks N1 to N6 and the reply
    /// envelope.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when the invitation is over.
    pub(super) fn identity(&self) -> Result<&TemporaryIdentity, LinkingError> {
        self.live
            .as_ref()
            .map(|live| &live.identity)
            .ok_or(LinkingError::Ended)
    }

    /// Polls every `interval` until something other than "nothing new" comes.
    ///
    /// An `interval` below [`MIN_RECEIVE_POLL_INTERVAL`] is refused before the
    /// node is asked anything.
    ///
    /// # Errors
    ///
    /// [`LinkingError::PollIntervalBelowFloor`] when `interval` is below the
    /// floor; those of [`Invitation::poll`].
    pub async fn next_event(&mut self, interval: Duration) -> Result<PollOutcome, LinkingError> {
        if interval < MIN_RECEIVE_POLL_INTERVAL {
            return Err(LinkingError::PollIntervalBelowFloor {
                minimum: MIN_RECEIVE_POLL_INTERVAL,
            });
        }
        loop {
            match self.poll().await? {
                PollOutcome::Empty => tokio::time::sleep(interval).await,
                other => return Ok(other),
            }
        }
    }

    /// Ends the invitation after a provisioning was accepted (N7): withdraws
    /// it at the node, so no later blob can arrive, and wipes the values. The
    /// invitation cannot be used again.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Transport`] if the close fails; the values are wiped
    /// anyway and the node's own expiry removes the rest.
    pub async fn complete(self) -> Result<(), LinkingError> {
        self.close().await
    }

    /// Ends the invitation because the user gave up: the same close as
    /// [`Invitation::complete`].
    ///
    /// # Errors
    ///
    /// As [`Invitation::complete`].
    pub async fn cancel(self) -> Result<(), LinkingError> {
        self.close().await
    }

    async fn close(mut self) -> Result<(), LinkingError> {
        let live = self.live.take().ok_or(LinkingError::Ended)?;
        close_live(&self.connector, live).await
    }

    /// Wipes an invitation whose grace is over and tries one last close.
    async fn expire(&mut self) {
        if let Some(live) = self.live.take() {
            // The node deletes by itself at the end of the grace; a refusal
            // here changes nothing.
            let _ = close_live(&self.connector, live).await;
        }
    }

    /// Wipes the old values and publishes new ones. When no node accepts, the
    /// invitation stays over.
    async fn restart(&mut self) -> Result<(), LinkingError> {
        self.live = None;
        let published =
            publish_first(&self.connector, &self.candidates, self.clock.as_ref()).await?;
        self.live = Some(published.into());
        Ok(())
    }
}

/// The phase of an invitation published at `published_at`, seen at `now`. A
/// clock set back counts as no time passed: the node's windows are its own.
fn phase_at(published_at: SystemTime, now: SystemTime) -> Phase {
    let elapsed = now.duration_since(published_at).unwrap_or(Duration::ZERO);
    if elapsed < INVITATION_LIFETIME {
        Phase::Showing
    } else if elapsed < INVITATION_LIFETIME + DELIVERY_GRACE {
        Phase::Delivery
    } else {
        Phase::Ended
    }
}

/// One `ReadIntro`, on the held connection or a new one, returning only the
/// blobs not yet handed out.
async fn read_round<C: LinkingConnector>(
    connector: &C,
    live: &mut Live<C::Node>,
) -> Result<ReadRound, LinkingError> {
    let mut node = match live.node.take() {
        Some(node) => node,
        None => connect_to_node(connector, live.code.node_address()).await?,
    };
    let result = node.read_linking_intro(&live.identity).await;
    // An answer of the node (even a refusal) leaves the connection usable; a
    // failure of the stream or a timeout does not.
    if matches!(result, Ok(_) | Err(TransportError::Rejected(_))) {
        live.node = Some(node);
    }
    let blobs = result?;
    let total = blobs.len();
    let fresh = blobs.into_iter().skip(live.seen).collect();
    live.seen = total;
    Ok(ReadRound { fresh, total })
}

/// Withdraws `live` at its node with `CloseLinking`. `DENIED` means the node
/// no longer holds it, which is what a close is for.
async fn close_live<C: LinkingConnector>(
    connector: &C,
    mut live: Live<C::Node>,
) -> Result<(), LinkingError> {
    let mut node = match live.node.take() {
        Some(node) => node,
        None => connect_to_node(connector, live.code.node_address()).await?,
    };
    match node.close_linking(&live.identity).await {
        Ok(()) | Err(TransportError::Rejected(ErrorCode::Denied)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests;
