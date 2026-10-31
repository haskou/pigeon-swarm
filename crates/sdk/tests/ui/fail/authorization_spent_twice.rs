// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: a second revocation with the same
//! `UserAuthorization` uses a moved value and does not compile (card PS-401).
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet};
use pigeon_sdk::{Account, UserAuthorization, sign_revocation};

fn probe(
    authorization: UserAuthorization,
    account: &Account,
    key: &DeviceAuthPublicKey,
    listed: &DeviceSet,
) {
    let _ = sign_revocation(authorization, account, key, listed, 1);
    let _ = sign_revocation(authorization, account, key, listed, 2);
}

fn main() {}
