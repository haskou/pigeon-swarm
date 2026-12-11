// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: `admit` decides on the heads a caller read, the victim is named by the
//! token and `into_parts` hands the three facts over once. The control of the `eviction_token_*`
//! failures.
use pigeon_core::message_requests::{AccountBytes, Admission, HeadRead, RequestCap, admit};

fn probe(newcomer: &AccountBytes, count: usize, heads: &[HeadRead]) {
    match admit(RequestCap::FULL, newcomer, count, heads) {
        Ok(Admission::Room) | Err(_) => {}
        Ok(Admission::Evict(token)) => {
            let _victim: AccountBytes = *token.victim();
            let (_account, _head, _count) = token.into_parts();
        }
    }
}

fn main() {}
