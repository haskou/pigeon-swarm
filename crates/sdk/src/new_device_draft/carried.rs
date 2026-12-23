// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants the provisioning carried, stored by the activation (ADR
//! 0025 section 2.8.3, "Which ADR 0021 section 2.5 accept checks apply to the
//! carried grants", and section 2.8.5). The carrier passed N1 to N6, the
//! "linking checks" carrier of ADR 0021 section 2.5, so no session rule is
//! asked again. Two things are: the network of every grant must be one the
//! provisioning's `IdentityDoc` lists (asked again, because the activation is
//! the one entry that writes the grants; one failing grant refuses the whole
//! set), and the store rules 1 to 5 decide each grant
//! ([`pigeon_store::received_grants::store_in`]). All is written in one
//! transaction of the staging database: the grants, the accepted correspondents
//! ([`pigeon_store::correspondents::add_carried_in`]), the fan-out records
//! ([`pigeon_store::grant_fanout::add_pending_in`]) and, before the grants, the
//! listing version and the overflow count, so a refusal of either leaves
//! neither. The sender's `IdentityDoc` check waits for the first write with a
//! grant (section 2.8.3, row 4).

use pigeon_core::linking::payload::ReceivedCarriedGrant;
use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_key_protection::handle::RootKeyHandle;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{correspondents, database::Database, error::StoreError, grant_fanout};

use super::activate::ActivationError;
use crate::grant_node::require_canonical;
use crate::mailbox_vault::same_node;
use crate::profile::{
    activation_records::ActivationRecords,
    devices::grants::gate::network_listed,
    directory::address::{GrantSender, carried_sender_address},
};

/// Every grant names a network of `account_networks`.
pub(super) fn check_networks(
    grants: &[ReceivedCarriedGrant],
    account_networks: &[NetworkId],
) -> Result<(), ActivationError> {
    let all_listed = grants
        .iter()
        .all(|carried| network_listed(account_networks, carried.grant().network_id()));
    if all_listed {
        Ok(())
    } else {
        Err(ActivationError::GrantNetworkNotListed)
    }
}

/// Stores `records`, `grants` and `correspondents` (each with its fan-out
/// record) in the staging database, the grants under the store rules, in one
/// transaction: a refusal of the store leaves none of them.
pub(super) fn store(
    database: &Database,
    key: &RootKeyHandle,
    grants: &[ReceivedCarriedGrant],
    correspondents: &[[u8; ACCOUNT_ID_LEN]],
    records: &ActivationRecords,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        records.write(transaction)?;
        for carried in grants {
            let sender = carried_sender_address(&GrantSender::from_carried(carried.sender()));
            require_canonical(carried.grant().node())?;
            key.store_received_grant_in(transaction, &sender, carried.grant(), &same_node)?;
        }
        for account in correspondents {
            correspondents::add_carried_in(transaction, account)?;
            grant_fanout::add_pending_in(transaction, account)?;
        }
        Ok(())
    })
}
