// SPDX-License-Identifier: AGPL-3.0-only
//! `sign_revocation` needs the `UserAuthorization` of the password
//! confirmation: the call without it does not compile (card PS-401, spec
//! section 3.2, "Revoking a device").
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet};
use pigeon_sdk::{Account, sign_revocation};

fn probe(account: &Account, key: &DeviceAuthPublicKey, listed: &DeviceSet) {
    let _ = sign_revocation(account, key, listed, 1);
}

fn main() {}
