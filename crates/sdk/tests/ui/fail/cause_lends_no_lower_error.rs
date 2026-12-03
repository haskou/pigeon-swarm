// SPDX-License-Identifier: AGPL-3.0-only
//! The lower error inside a cause of an SDK error is private (E0616): a client reads the
//! text of the cause and never the error of the lower crate.
use pigeon_sdk::error::StoreCause;

fn probe(cause: StoreCause) {
    let _ = cause.0;
}

fn main() {}
