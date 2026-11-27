// SPDX-License-Identifier: AGPL-3.0-only
//! A `VerifiedJoin` has private fields:
//! no struct literal builds one.
use pigeon_core::own_list::VerifiedJoin;
use pigeon_crypto::{account::AccountId, identity_records::device_list::DeviceSet};

fn probe(account_id: AccountId) {
    let _ = VerifiedJoin {
        devices: DeviceSet::new(),
        version_floor: 1,
        account_id,
        inputs: Vec::new(),
    };
}

fn main() {}
