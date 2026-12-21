// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation of the new device (ADR 0025 sections 2.1, 2.6.3, 2.6.5 and 2.8.3 up to the read).
//!
//! An [`Invitation`] exists only after the node accepted the bundle, so the code it gives out
//! always names a bundle the node holds (N0). It owns the secret [`TemporaryIdentity`] of one
//! linking, in memory only: it takes no profile, path or store, has no `Clone`, `Debug` or
//! `Display`, and drops (so wipes) the identity when it ends. A restart of the app ends it; the
//! user starts again.
//!
//! It ends in one of four ways, none can be undone: [`Invitation::complete`] (a provisioning was
//! accepted, N7, so no later blob can arrive); [`Invitation::cancel`] (the user gave up); the end
//! of the grace ([`DELIVERY_GRACE`](crate::linking::DELIVERY_GRACE)) seen by [`Invitation::poll`],
//! which wipes the invitation and tries a last close that frees the node's slot early if the node's
//! clock ran behind ours; a failed restart. It does not close when the two minutes of the code are
//! over: a provisioning may still be in flight during the grace (ADR 0025 section 2.6.5).

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, SystemTime},
};

use pigeon_crypto::{
    clock::{Clock, Timer},
    identity_records::linking_bundle::temporary::TemporaryIdentity,
};
pub use pigeon_new_device::PollOutcome;
use pigeon_new_device::PolledRound;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::{ErrorCode, IntroBlobName, IntroBlobNames, limits::MAX_GET_BLOBS};

use super::{
    publish::{Published, publish_first},
    read_answer::ReadAnswer,
};
use crate::{
    error::TransportError,
    linking::{DELIVERY_GRACE, INVITATION_LIFETIME, LinkingError, connect_to_node},
    linking_code::{CheckCode, LinkingCode},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    port::{LinkingConnector, LinkingNode},
};

/// Where an invitation is in its life, by the local clock since the node
/// accepted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a client handles every phase of an invitation: a phase added later must break the match, not land in a wildcard that keeps the code on screen"
)]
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

/// The round of a read that found nothing to hand out: no blob, so nothing to
/// confirm.
const fn round_of(outcome: PollOutcome) -> PolledRound {
    PolledRound {
        outcome,
        full: false,
        names: Vec::new(),
    }
}

/// The round of a read the node answered: the fresh blobs (or `Empty`), whether
/// the answer was full, and the names to confirm once the blobs are judged.
fn round_of_read(answer: ReadAnswer) -> PolledRound {
    let outcome = if answer.fresh.is_empty() {
        PollOutcome::Empty
    } else {
        PollOutcome::Blobs(answer.fresh)
    };
    PolledRound {
        outcome,
        full: answer.full,
        names: answer.names,
    }
}

/// The values of one published invitation.
struct Live<N> {
    identity: TemporaryIdentity,
    /// The connection that reads; `None` after a failure, and reopened (with
    /// the check E2) by the next read.
    node: Option<N>,
    code: LinkingCode,
    check_code: CheckCode,
    published_at: SystemTime,
    /// The names of the blobs already handed out, by `SHA-256` of the bytes.
    /// Never shrinks during one invitation, and a restart makes it new.
    handed_out: HashSet<IntroBlobName>,
}

impl<N> From<Published<N>> for Live<N> {
    fn from(published: Published<N>) -> Self {
        Self {
            identity: published.identity,
            node: Some(published.node),
            code: published.code,
            check_code: published.check_code,
            published_at: published.at,
            handed_out: HashSet::new(),
        }
    }
}

/// One linking invitation of the new device, published at a node.
pub struct Invitation<C: LinkingConnector> {
    connector: C,
    clock: Arc<dyn Clock>,
    /// The timer of the wait between two reads ([`Invitation::next_event`]).
    timer: Arc<dyn Timer>,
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
            timer: Arc::new(TokioTimer),
            candidates: candidates.to_vec(),
            live: Some(published.into()),
        })
    }

    /// This invitation waiting between reads on `timer` instead of the native one: the timer of
    /// the linking that owns it.
    #[must_use]
    pub(crate) fn with_timer(mut self, timer: Arc<dyn Timer>) -> Self {
        self.timer = timer;
        self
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
        self.live_showing().map(|live| &live.code)
    }

    /// The check code to show beside the code (ADR 0025 section 9.3): of the
    /// bundle the node accepted, the same 80 bits the existing device computes
    /// from the bundle it fetched and verified. It is shown exactly while
    /// [`Invitation::code`] is.
    ///
    /// # Errors
    ///
    /// As [`Invitation::code`].
    pub fn check_code(&self) -> Result<CheckCode, LinkingError> {
        self.live_showing().map(|live| live.check_code.clone())
    }

    /// The live state while the code may be shown: the one phase gate of
    /// [`Invitation::code`] and [`Invitation::check_code`].
    fn live_showing(&self) -> Result<&Live<C::Node>, LinkingError> {
        let live = self.live.as_ref().ok_or(LinkingError::Ended)?;
        match phase_at(live.published_at, self.clock.now()) {
            Phase::Showing => Ok(live),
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
    /// returned `MAX_GET_BLOBS` blobs or more than 768 KiB of them), which the rule N6
    /// needs.
    pub(super) async fn poll_round(&mut self) -> Result<PolledRound, LinkingError> {
        let now = self.clock.now();
        let live = self.live.as_mut().ok_or(LinkingError::Ended)?;
        if phase_at(live.published_at, now) == Phase::Ended {
            self.withdraw().await;
            return Ok(round_of(PollOutcome::Expired));
        }
        match read_round(&self.connector, live).await {
            Ok(answer) => Ok(round_of_read(answer)),
            Err(LinkingError::Transport(TransportError::Rejected(ErrorCode::Denied))) => {
                self.restart().await?;
                Ok(round_of(PollOutcome::Restarted))
            }
            Err(error) => Err(error),
        }
    }

    /// Confirms `names`, the blobs a read returned and the caller has judged,
    /// so the node deletes them and the next read pages past them (ADR 0025
    /// section 2.8.3, "The confirm"). Nothing is sent for no name. A refused
    /// or failed confirm leaves the invitation as it was; the caller confirms
    /// the same blobs after its next read, which returns them again.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when the invitation is over;
    /// [`LinkingError::Transport`] when the confirm fails or is refused.
    pub(super) async fn confirm(&mut self, names: &[IntroBlobName]) -> Result<(), LinkingError> {
        let live = self.live.as_mut().ok_or(LinkingError::Ended)?;
        confirm_round(&self.connector, live, names).await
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
    /// The queue of an invitation is a temporary linking queue: its key signs only the three
    /// proofs of ADR 0025 section 2.1, so it has no notify stream (ADR 0036 rule 8) and the
    /// wait is always the interval, on the timer of the linking.
    ///
    /// An `interval` below [`MIN_RECEIVE_POLL_INTERVAL`] is refused before the node is asked
    /// anything.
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
                PollOutcome::Empty => self.timer.sleep(interval).await,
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

    /// Wipes the invitation and tries one last close, whatever the reason: its
    /// grace ended, or a restart is about to publish new values.
    async fn withdraw(&mut self) {
        if let Some(live) = self.live.take() {
            // The node deletes by itself at the end of the grace; a refusal
            // here changes nothing.
            let _ = close_live(&self.connector, live).await;
        }
    }

    /// Wipes the old values and publishes new ones. The old bundle is closed
    /// first, best effort: a read the node refused can leave it live, and it
    /// would hold one of the prefix's two slots (ADR 0025 section 2.6.6) until
    /// its grace ends. A refused or lost close never stops the republish. When
    /// no node accepts, the invitation stays over.
    async fn restart(&mut self) -> Result<(), LinkingError> {
        self.withdraw().await;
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

/// One `ReadIntro`, on the held connection or a new one: the blobs not handed
/// out before, the names of all of them, and whether the answer was full.
async fn read_round<C: LinkingConnector>(
    connector: &C,
    live: &mut Live<C::Node>,
) -> Result<ReadAnswer, LinkingError> {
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
    Ok(ReadAnswer::of(result?, &mut live.handed_out))
}

/// One `ConfirmLinkingIntro` of `names`, on the held connection or a new one.
/// An answer of the node leaves the connection usable, as for a read.
async fn confirm_round<C: LinkingConnector>(
    connector: &C,
    live: &mut Live<C::Node>,
    names: &[IntroBlobName],
) -> Result<(), LinkingError> {
    // A read holds at most `MAX_GET_BLOBS` blobs; a node that sent more is
    // confirmed for the first of them only, in the order of the names.
    let wanted: Vec<IntroBlobName> = names.iter().copied().take(MAX_GET_BLOBS).collect();
    // `IntroBlobNames` refuses no name, and the names are distinct and
    // ascending by construction, so this is "nothing to confirm".
    let Ok(names) = IntroBlobNames::new(wanted) else {
        return Ok(());
    };
    let mut node = match live.node.take() {
        Some(node) => node,
        None => connect_to_node(connector, live.code.node_address()).await?,
    };
    let result = node.confirm_linking_intro(&live.identity, &names).await;
    if matches!(result, Ok(()) | Err(TransportError::Rejected(_))) {
        live.node = Some(node);
    }
    Ok(result?)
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
