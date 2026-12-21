// SPDX-License-Identifier: AGPL-3.0-only
//! `UserAuthorization::new` is private to
//! the module that checks the password.
use pigeon_sdk::{AuthorizationMethod, UserAuthorization};

fn probe(
    account_id: pigeon_crypto::account::AccountId,
    device_id: pigeon_crypto::device::DeviceId,
    grant: pigeon_crypto::identity_records::listing_grant::ListingGrant<
        pigeon_crypto::identity_records::listing_grant::PasswordAct,
    >,
) {
    let _ = UserAuthorization::new(account_id, device_id, AuthorizationMethod::Password, grant);
}

fn main() {}
