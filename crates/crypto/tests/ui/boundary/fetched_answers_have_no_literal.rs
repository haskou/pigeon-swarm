// SPDX-License-Identifier: AGPL-3.0-only
//! Every answer of one rotation of the R3 fetch reaches the decision only
//! through `FetchedAnswers::from_node`, which takes the directory charter
//! (ADR 0025 section 9.7): the fields are private (E0451), so no crate builds a
//! set by hand from the lists it chose to keep.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers};

fn forge(account_id: &AccountId, kept: Vec<Vec<u8>>) -> FetchedAnswers {
    FetchedAnswers {
        account_id: *account_id,
        lists: kept,
        asked: AskedNodes::Every,
    }
}

fn main() {
    let _ = forge;
}
