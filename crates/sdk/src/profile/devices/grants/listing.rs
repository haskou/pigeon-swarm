// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: a small file around one public call.
//!
//! The write grants the account received, listed for the provisioning of a new
//! device (ADR 0025 sections 2.7 and 2.8.2; ADR 0021 section 2.5, "Received
//! grants are account-wide"). The store keeps one sealed record per (sender
//! device, network); [`Profile::received_grants`] lists them as sealed rows and
//! [`Profile::with_received_grant`] opens one under the root key for one read.

use pigeon_crypto::write_grant::{GrantNode, ReceivedWriteGrant};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    received_grants::{self, SenderDeviceAddress},
};

use crate::linking::{CarriedGrant, GrantSender};
use crate::profile::directory::address::grant_sender_of;
use crate::profile::{Profile, ProfileError};

#[cfg(test)]
pub(in crate::profile) mod open_probe;

/// A received grant as the store holds it, sealed: the sender device, the
/// network it is stored under and the node it names, which are public. It holds
/// no key; the profile opens it with [`Profile::with_received_grant`] for one
/// read.
pub(crate) struct StoredGrant {
    address: SenderDeviceAddress,
    network: NetworkId,
    node: GrantNode,
}

impl StoredGrant {
    /// The device that sent the grant, as the provisioning names it: the two
    /// typed parts of the stored address, so nothing is parsed again.
    pub(crate) fn sender(&self) -> GrantSender {
        grant_sender_of(&self.address)
    }

    /// The network of the grant.
    pub(crate) const fn network_id(&self) -> &NetworkId {
        &self.network
    }

    /// The node of the mailbox the grant names.
    pub(crate) const fn node(&self) -> &GrantNode {
        &self.node
    }
}

impl Profile {
    /// Every write grant this account received, as the sealed rows of the store
    /// in store order, with their sender, network and node. No key is opened: the
    /// planner works on these public fields, and the writer of the payload
    /// opens a row when it appends the entry ([`Profile::with_received_grant`]).
    /// A record name that is not a grant's fails the whole listing: no grant is
    /// left out silently. The left-over rows of every contact are swept first, so
    /// no grant of a revoked key travels.
    ///
    /// # Errors
    /// `ProfileError::Store` for a record name that is not the canonical name
    /// of a grant.
    pub(crate) fn received_grants(&self) -> Result<Vec<CarriedGrant>, ProfileError> {
        self.sweep_contacts()?;
        Ok(received_grants::held_with_nodes(&self.database)?
            .into_iter()
            .map(|(address, network, node)| {
                CarriedGrant::stored(StoredGrant {
                    address,
                    network,
                    node,
                })
            })
            .collect())
    }

    /// Opens the received grant of `row` under the root key, gives it to `read`
    /// and drops it when `read` returns: the key is alive for that one call, so
    /// a caller that walks the rows holds at most one received key at a time
    /// (ADR 0025 section 2.8.6, ADR 0001 section 2.7.1 rule 11).
    ///
    /// # Errors
    /// `ProfileError::Store` for a record that is malformed, gone since it was
    /// listed (an own-device sync removed it) or sealed under another key.
    pub(crate) fn with_received_grant<R>(
        &self,
        row: &StoredGrant,
        read: impl FnOnce(&ReceivedWriteGrant) -> R,
    ) -> Result<R, ProfileError> {
        #[cfg(test)]
        let _alive = open_probe::count_open();
        let grant = self
            .vault
            .received_grant(&self.database, &row.address, &row.network)?
            .ok_or(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?
            .into_write_grant();
        Ok(read(&grant))
    }

    /// Every received grant opened, in store order, for a unit test that reads
    /// the keys the store holds. The product never holds the grants opened
    /// together: [`Profile::received_grants`] and [`Profile::with_received_grant`]
    /// are its two reads.
    ///
    /// # Errors
    /// As [`Profile::received_grants`] and [`Profile::with_received_grant`].
    #[cfg(test)]
    pub(crate) fn opened_received_grants(&self) -> Result<Vec<CarriedGrant>, ProfileError> {
        let mut opened = Vec::new();
        for (address, network) in received_grants::held(&self.database)? {
            let grant = self
                .vault
                .received_grant(&self.database, &address, &network)?
                .ok_or(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
            opened.push(CarriedGrant::received(
                grant_sender_of(&address),
                grant.into_write_grant(),
            ));
        }
        Ok(opened)
    }

    /// Every received grant with the stored address of its sender, opened, for
    /// the integration tests (ADR 0004 section 9).
    ///
    /// # Errors
    /// As [`Profile::with_received_grant`], and `ProfileError::Store` for a
    /// record name that is not a grant's. A row gone at load is no grant any
    /// more (an own-device sync removed it) and is skipped.
    #[cfg(feature = "test-support")]
    pub fn received_grants_for_test(
        &self,
    ) -> Result<Vec<(SenderDeviceAddress, ReceivedWriteGrant)>, ProfileError> {
        let held = received_grants::held(&self.database)?;
        let mut opened = Vec::with_capacity(held.len());
        for (sender, network) in held {
            if let Some(grant) = self
                .vault
                .received_grant(&self.database, &sender, &network)?
            {
                opened.push((sender, grant.into_write_grant()));
            }
        }
        Ok(opened)
    }
}

#[cfg(test)]
mod tests;
