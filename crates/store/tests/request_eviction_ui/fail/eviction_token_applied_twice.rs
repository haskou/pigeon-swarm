// SPDX-License-Identifier: AGPL-3.0-only
//! An `EvictionToken` is consumed by `evict_in`: one decision is one removal, a second removal
//! needs a new read and a new decision.
use pigeon_core::{message_requests::EvictionToken, outbox::settings::OutboxSettings};
use pigeon_store::{database::Transaction, message_requests::evict_in};

fn probe(transaction: &Transaction<'_>, settings: &OutboxSettings, token: EvictionToken) {
    let _ = evict_in(transaction, settings, token, 1);
    let _ = evict_in(transaction, settings, token, 1);
}

fn main() {}
