// SPDX-License-Identifier: AGPL-3.0-only
//! An `OwnAccount` cannot be built with a struct expression: its field is
//! private, so only a `Profile`, an `Account` or a `Seed` makes one (card
//! PS-1267). No `AccountId` of a contact stands as the own account.
use pigeon_crypto::account::AccountId;
use pigeon_sdk::directory::OwnAccount;

fn probe(contact: AccountId) -> OwnAccount {
    OwnAccount {
        account_id: contact,
    }
}

fn main() {}
