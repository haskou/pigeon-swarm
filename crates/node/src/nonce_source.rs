// SPDX-License-Identifier: AGPL-3.0-only
//! Where challenge nonces come from.
//!
//! ADR 0013 row 12 names three purposes: a challenge nonce, the nonce of a notify
//! stream, and the order in which a pull asks its forwarders (one nonce for each,
//! sorted, never sent). Each must be unpredictable, so it is drawn through
//! `pigeon_crypto::random::node_challenge_nonce`: hedged with the node hedge
//! key of the network's node secret over the process context, on the one
//! aborting draw path of `pigeon-crypto` (ADR 0013 section 3.6 and row 12),
//! never from a user-space generator. When the generator fails the process
//! aborts with one fixed line; when the clock cannot give the process start
//! time the draw returns an error, the node issues no challenge and asks no
//! forwarder, and nothing falls back to the generator alone. The port returns the
//! error so a test can inject a source that fails or repeats.
//!
//! The draw takes a `NodeCharter` of `pigeon-node-charter`, a leaf that only
//! `pigeon-crypto` and this crate may depend on (ADR 0004 section 3), so no
//! other member can call it. [`SystemNonceSource`] is the one holder of the
//! node hedge key in this crate (ADR 0013 section 3.8 rule 4).

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock,
    node_keys::{NodeHedgeKey, NodeSecret},
    random::node_challenge_nonce,
};
use pigeon_node_charter::NodeCharter;
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

/// The nonce source failed. The system source returns it when the clock cannot
/// give the process start time (a generator failure aborts the process
/// instead, ADR 0013 section 3.6); a test can inject a source that returns it
/// too. Carries no bytes and no source detail that could reveal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the challenge nonce source could not deliver a nonce")]
pub struct NonceSourceError;

/// Port: fills a buffer with unpredictable bytes.
pub trait NonceSource: Send + Sync {
    /// Fills `bytes` with a fresh unpredictable nonce.
    ///
    /// # Errors
    /// [`NonceSourceError`] when the source cannot deliver; `bytes` is then
    /// left as it was and must be treated as unset.
    fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError>;
}

/// The hedged source of the node: the node hedge key of one network and the
/// clock that gives the process start time.
pub struct SystemNonceSource {
    hedge_key: NodeHedgeKey,
    clock: Arc<dyn Clock>,
}

impl SystemNonceSource {
    /// The source of the network whose node secret is `node_secret`: derives
    /// its node hedge key once, here (ADR 0013 row 11).
    #[must_use]
    pub fn new(charter: &NodeCharter, node_secret: &NodeSecret, clock: Arc<dyn Clock>) -> Self {
        Self {
            hedge_key: NodeHedgeKey::derive(charter, node_secret),
            clock,
        }
    }
}

impl NonceSource for SystemNonceSource {
    fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
        let nonce = node_challenge_nonce(&NodeCharter::mint(), &self.hedge_key, &*self.clock)
            .map_err(|_| NonceSourceError)?;
        *bytes = nonce;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
