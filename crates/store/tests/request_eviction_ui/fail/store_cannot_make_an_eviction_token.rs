// SPDX-License-Identifier: AGPL-3.0-only
//! The store cannot build an `EvictionToken` for a request it wants to evict: the fields are
//! private to `pigeon_core::message_requests`, so an eviction exists only for a decided token.
use pigeon_core::{message_requests::EvictionToken, outbox::settings::OutboxSettings};
use pigeon_store::{database::Transaction, message_requests::evict_in};

fn probe(transaction: &Transaction<'_>, settings: &OutboxSettings) {
    let token = EvictionToken {
        victim: [0; 32],
        head: Vec::new(),
        count: 0,
    };
    let _ = evict_in(transaction, settings, token, 1);
}

fn main() {}
