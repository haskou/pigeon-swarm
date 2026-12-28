// SPDX-License-Identifier: AGPL-3.0-only
//! What the node gives of its objects to other nodes, and who pays for it (ADR 0009 section
//! 2.10).

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use libp2p::PeerId;
use tokio::time::Instant;

use crate::{
    connection_gate::SourceKeys,
    daily_bytes::{Payer, ServedBytes, ServedRequest},
    mailbox_v1::replica::ReplicaPeers,
    node_proof::ConnectionClass,
};

/// The values behind [`ServeLimits`], not checked yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServeSettings {
    /// The GiB of blocks that one network of the node serves in 24 hours: 1 to 131 072. One
    /// peer, one source prefix and all forwarded paths together get an eighth of it each, and
    /// an eighth of it is kept for the listed peers.
    pub gib_per_day: u32,
    /// The answers in progress of one peer, over all its connections: 1 to 64.
    pub answers_per_peer: usize,
    /// The reads of the disk at once, for the whole node: 1 to 64.
    pub reads_at_once: usize,
}

impl Default for ServeSettings {
    fn default() -> Self {
        Self {
            gib_per_day: 64,
            answers_per_peer: 8,
            reads_at_once: 16,
        }
    }
}

/// How much the node serves. A value of this type is always inside its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServeLimits(ServeSettings);

/// Which limit is out of its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ServeLimitsError {
    /// The bytes of a day.
    #[error("--data-plane-serve-gib-per-day must be 1 to 131072")]
    Day,
    /// The answers in progress of one peer.
    #[error("the answers in progress of one peer must be 1 to 64")]
    Answers,
    /// The reads of the disk at once.
    #[error("the disk reads at once must be 1 to 64")]
    Reads,
}

impl ServeLimits {
    /// The limits of `settings`.
    ///
    /// # Errors
    /// [`ServeLimitsError`] names the first value that is out of its bounds.
    pub const fn new(settings: ServeSettings) -> Result<Self, ServeLimitsError> {
        if !matches!(settings.gib_per_day, 1..=131_072) {
            return Err(ServeLimitsError::Day);
        }
        if !matches!(settings.answers_per_peer, 1..=64) {
            return Err(ServeLimitsError::Answers);
        }
        if !matches!(settings.reads_at_once, 1..=64) {
            return Err(ServeLimitsError::Reads);
        }
        Ok(Self(settings))
    }

    /// The checked values.
    #[must_use]
    pub const fn settings(&self) -> &ServeSettings {
        &self.0
    }

    /// The bytes of blocks that one network serves in 24 hours.
    fn bytes_per_day(&self) -> u64 {
        u64::from(self.0.gib_per_day) << 30
    }
}

/// Who asks on one stream, and so who pays for the answers. A peer that has no source prefix is
/// not served.
#[derive(Clone, Copy)]
pub(crate) enum Requester {
    /// A peer on a connection of its own.
    Direct {
        /// The authenticated peer of the connection.
        peer: PeerId,
        /// Where the other end of the connection is.
        source: SourceKeys,
    },
    /// A peer behind another member, on a forwarded path. The forwarder pays nothing.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a node does not take streams at the end of a path"
        )
    )]
    Forwarded {
        /// The peer that the inner channel of the path proved.
        peer: PeerId,
    },
}

/// The peers that the owner lists for one network. Only the day of the instance limits them.
#[derive(Clone, Debug)]
pub(crate) enum ListedPeers {
    /// The peers of the public network, each on a connection of the node class only.
    Public(ReplicaPeers),
    /// The peers of a private network, where a connection has no class.
    Private(HashSet<PeerId>),
}

impl ListedPeers {
    /// Whether the owner lists nobody.
    fn is_empty(&self) -> bool {
        match self {
            Self::Public(peers) => peers.is_empty(),
            Self::Private(peers) => peers.is_empty(),
        }
    }

    /// Who pays for the answers to `requester` on a connection of `class`. Only a peer on a
    /// connection of its own is taken for a listed one.
    pub(super) fn payer(&self, requester: Requester, class: Option<ConnectionClass>) -> Payer {
        let (peer, source) = match requester {
            Requester::Direct { peer, source } => (peer, Some(source)),
            Requester::Forwarded { peer } => (peer, None),
        };
        let is_listed = match self {
            Self::Public(peers) => peers.grants(&peer, class),
            Self::Private(peers) => peers.contains(&peer),
        };
        if is_listed && source.is_some() {
            Payer::Listed(peer)
        } else {
            Payer::Stranger { peer, source }
        }
    }
}

/// The budgets of one network: the bytes of its day and the answers in progress of each peer.
pub(super) struct Budgets {
    answers_per_peer: usize,
    state: Mutex<State>,
    /// The requests and the blocks that a limit refused.
    over_limit: AtomicU64,
}

struct State {
    bytes: ServedBytes,
    /// No entry is 0, so there are never more of them than streams.
    answers: HashMap<PeerId, usize>,
}

impl Budgets {
    pub(super) fn new(limits: &ServeLimits, listed: &ListedPeers) -> Self {
        let bytes = ServedBytes::new(limits.bytes_per_day(), !listed.is_empty(), now());
        Self {
            answers_per_peer: limits.0.answers_per_peer,
            state: Mutex::new(State {
                bytes,
                answers: HashMap::new(),
            }),
            over_limit: AtomicU64::new(0),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts an answer for `payer`, or refuses it over a limit. A refusal costs nothing.
    pub(super) fn admit(self: &Arc<Self>, payer: Payer) -> Option<AdmittedAnswer> {
        let Some(request) = self.state().admit(payer, self.answers_per_peer) else {
            self.count_refusal();
            return None;
        };
        Some(AdmittedAnswer {
            budgets: Arc::clone(self),
            peer: payer.peer(),
            request,
        })
    }

    fn count_refusal(&self) {
        self.over_limit.fetch_add(1, Ordering::Relaxed);
    }

    /// How many requests and blocks a limit refused since the last call.
    pub(super) fn take_over_limit(&self) -> u64 {
        self.over_limit.swap(0, Ordering::Relaxed)
    }
}

impl State {
    fn admit(&mut self, payer: Payer, answers_per_peer: usize) -> Option<ServedRequest> {
        let peer = payer.peer();
        let in_progress = self.answers.get(&peer).copied().unwrap_or(0);
        if in_progress >= answers_per_peer {
            return None;
        }
        let request = self.bytes.admit(payer, now())?;
        self.answers.insert(peer, in_progress + 1);
        Some(request)
    }
}

/// An answer in progress, with what it paid. Its peer has room for another one when it is
/// dropped.
pub(super) struct AdmittedAnswer {
    budgets: Arc<Budgets>,
    peer: PeerId,
    request: ServedRequest,
}

impl AdmittedAnswer {
    /// Pays for a whole block of `len` bytes, or for nothing.
    #[must_use = "a block that is not paid must not be sent"]
    pub(super) fn take_block(&mut self, len: u64) -> bool {
        let is_paid = self
            .budgets
            .state()
            .bytes
            .take_block(&mut self.request, len, now());
        if !is_paid {
            self.budgets.count_refusal();
        }
        is_paid
    }
}

impl Drop for AdmittedAnswer {
    fn drop(&mut self) {
        let mut state = self.budgets.state();
        if let Some(in_progress) = state.answers.get_mut(&self.peer) {
            *in_progress -= 1;
            if *in_progress == 0 {
                state.answers.remove(&self.peer);
            }
        }
    }
}

/// The clock of the runtime, which a test can move.
fn now() -> std::time::Instant {
    Instant::now().into_std()
}

#[cfg(test)]
mod tests;
