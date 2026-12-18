// SPDX-License-Identifier: AGPL-3.0-only
//! What a node needs to serve notify streams: the hub with its caps, the check
//! of a subscribe, the source of the stream nonce and the wait of a stream that
//! has not yet proved itself.

use std::{sync::Arc, time::Duration};

use super::{auth::SubscribeAuth, hub::NotifyHub};
use crate::nonce_source::NonceSource;

/// The parts of one node's notify service. Cloning shares them.
#[derive(Clone)]
pub struct NotifyServing {
    hub: NotifyHub,
    auth: Arc<SubscribeAuth>,
    nonces: Arc<dyn NonceSource>,
    subscribe_wait: Duration,
}

impl NotifyServing {
    /// The service over `hub` and `auth`, drawing stream nonces from `nonces`,
    /// the hedged source of the node (ADR 0013 row 12), and giving a stream
    /// that has not sent its subscribe `subscribe_wait`, the challenge validity
    /// (ADR 0036 rule 5, "Wait of an unauthenticated stream").
    #[must_use]
    pub fn new(
        hub: NotifyHub,
        auth: Arc<SubscribeAuth>,
        nonces: Arc<dyn NonceSource>,
        subscribe_wait: Duration,
    ) -> Self {
        Self {
            hub,
            auth,
            nonces,
            subscribe_wait,
        }
    }

    pub(super) fn auth(&self) -> Arc<SubscribeAuth> {
        Arc::clone(&self.auth)
    }

    /// The accepted streams of this node.
    #[must_use]
    pub const fn hub(&self) -> &NotifyHub {
        &self.hub
    }

    pub(super) fn nonces(&self) -> &dyn NonceSource {
        self.nonces.as_ref()
    }

    pub(super) const fn subscribe_wait(&self) -> Duration {
        self.subscribe_wait
    }
}
