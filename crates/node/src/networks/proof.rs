// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of an account on a connection (ADR 0039 section 2.1): the challenge, the
//! check, and the one proof that each connection may send.

use std::{collections::HashMap, sync::Arc};

use libp2p::{PeerId, swarm::ConnectionId};
use pigeon_crypto::network_access_proof::{AccessConnection, ProvenDevice};
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::ProveAccess,
    identity_records::{ACCOUNT_ID_BYTES, NetworkId},
    mailbox_v1::ChallengePurpose,
};

use crate::challenge::{Asker, ChallengeBook};

/// Makes the challenges of the account proofs and checks the proofs.
#[derive(Clone)]
pub struct AccountProofs {
    node_peer_id: PeerId,
    challenges: Arc<ChallengeBook>,
}

impl AccountProofs {
    /// For the node `node_peer_id`, over the one book of its challenges.
    #[must_use]
    pub const fn new(node_peer_id: PeerId, challenges: Arc<ChallengeBook>) -> Self {
        Self {
            node_peer_id,
            challenges,
        }
    }

    /// A challenge for a proof of `account_id`, which nobody has to have: it tells
    /// nothing about the accounts of the node. `None` as for [`ChallengeBook::issue`].
    #[must_use]
    pub fn challenge(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        asker: &Asker,
    ) -> Option<ChallengeNonce> {
        self.challenges
            .issue(ChallengePurpose::NetworkAccess, account_id, asker)
    }

    /// The device that made `proof`, which came from `client` on a connection in
    /// `network`. The challenge is spent first; without one of this node, for this
    /// client and this account, no signature is checked.
    #[must_use]
    pub fn check(
        &self,
        network: &NetworkId,
        client: &PeerId,
        proof: &ProveAccess,
    ) -> Option<ProvenDevice> {
        let spent = self.challenges.redeem(
            &proof.nonce,
            ChallengePurpose::NetworkAccess,
            &proof.account_id,
            client,
        );
        if !spent {
            return None;
        }
        AccessConnection {
            network_id: network,
            node_peer_id: &self.node_peer_id.to_bytes(),
            client_peer_id: &client.to_bytes(),
        }
        .verify(proof)
        .ok()
    }
}

/// The proof of each connection that sent one: the device, or `None` while it is
/// checked and after it failed.
#[derive(Default)]
pub(crate) struct ConnectionProofs(HashMap<ConnectionId, Option<ProvenDevice>>);

impl ConnectionProofs {
    /// Takes the proof that came on `connection`. `false` when it is not the first,
    /// whatever became of that one: the caller closes the connection.
    #[must_use]
    pub(crate) fn begin(&mut self, connection: ConnectionId) -> bool {
        let first = !self.0.contains_key(&connection);
        if first {
            self.0.insert(connection, None);
        }
        first
    }

    /// Notes the device that the proof of `connection` proved. A connection that
    /// closed meanwhile stays forgotten.
    pub(crate) fn proved(&mut self, connection: ConnectionId, device: ProvenDevice) {
        if let Some(proof) = self.0.get_mut(&connection) {
            *proof = Some(device);
        }
    }

    /// The device at the other end of `connection`, when it proved one.
    pub(crate) fn device(&self, connection: ConnectionId) -> Option<&ProvenDevice> {
        self.0.get(&connection)?.as_ref()
    }

    /// Forgets a connection that closed.
    pub(crate) fn forget(&mut self, connection: ConnectionId) {
        self.0.remove(&connection);
    }
}

#[cfg(test)]
mod tests;
