// SPDX-License-Identifier: AGPL-3.0-only
//! A parsed provisioning payload gives no seed to a front end (E0624).
use pigeon_crypto::account::AccountId;
use pigeon_sdk::linking::parse_payload;

fn probe(bytes: &[u8], sender: &AccountId) {
    if let Ok(payload) = parse_payload(bytes, sender) {
        let _ = payload.seed();
    }
}

fn main() {}
