// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants the provisioning carried, stored by the activation (ADR
//! 0025 section 2.8.3, "Which ADR 0021 section 2.5 accept checks apply to the
//! carried grants", and section 2.8.5: the device writes "the carried grants to
//! its store" on activation).
//!
//! The carrier is the provisioning that passed N1 to N6, which is the "linking
//! checks" carrier of ADR 0021 section 2.5 (an own device, authenticated by the
//! seed and the CB1 binding), so no session rule is asked again here. Two
//! things are:
//!
//! - the **network** of every grant must be one the account's `IdentityDoc` of
//!   the provisioning lists (the receiving account's networks). N2 refused a
//!   foreign network when the provisioning was read; it is asked again here,
//!   before anything is written, because the activation is the single entry
//!   that writes the grants and must not rely on a caller having built its
//!   facts from a checked provisioning. One grant that fails refuses the
//!   whole set, as N2 refuses the whole provisioning.
//! - the **store rules 1 to 5** of ADR 0021 section 2.5 decide each grant under
//!   the record name `grant.v1.<sender device address>.<network id>`
//!   ([`pigeon_store::received_grants::store_in`]). All grants are written in
//!   one transaction of the staging database, so they reach the disk with the
//!   rest of the profile at the rename, or not at all.
//!
//! The check of the original sender's `IdentityDoc` is deferred to the first
//! write with the grant (ADR 0025 section 2.8.3, table row 4).
//!
//! The accepted correspondents of the provisioning (ADR 0025 section 2.8.2) are
//! written in the same transaction, beside the grants, by
//! [`pigeon_store::correspondents::add_carried_in`]: this module is the one
//! caller of that function. The set passed N3 (canonical, never the sender's
//! own account) and the seed binds it to the account, so no further rule is
//! asked here. Nothing answers an intro fallback before the activation commits,
//! because no profile exists before it.
//!
//! The fan-out records of the new device (spec section 3.8.10) are written in the
//! same transaction, one per carried correspondent, by
//! [`pigeon_store::grant_fanout::add_pending_in`]: this module is its one caller.
//! They are what the new device resumes its one grant-only message to each
//! correspondent device from, after a restart (spec section 4.5.5).
//!
//! The two records of the activation (the listing version and, when the
//! provisioning announced more grants than it carried, the overflow count of
//! ADR 0025 section 2.8.6) are written in the same transaction, before the
//! grants: a refusal of either leaves neither.

use pigeon_crypto::{account::ACCOUNT_ID_LEN, local_protection::RootKey};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    correspondents, database::Database, error::StoreError, grant_fanout, received_grants,
};

use super::activate::ActivationError;
use crate::{
    linking::ReceivedCarriedGrant,
    profile::{
        activation_records::ActivationRecords, devices::grants::gate::network_listed,
        directory::address::carried_sender_address,
    },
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
    root_key: &RootKey,
    grants: &[ReceivedCarriedGrant],
    correspondents: &[[u8; ACCOUNT_ID_LEN]],
    records: &ActivationRecords,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        records.write(transaction)?;
        for carried in grants {
            let sender = carried_sender_address(carried.sender());
            received_grants::store_in(transaction, root_key, &sender, carried.grant())?;
        }
        for account in correspondents {
            correspondents::add_carried_in(transaction, account)?;
            grant_fanout::add_pending_in(transaction, account)?;
        }
        Ok(())
    })
}
