// SPDX-License-Identifier: AGPL-3.0-only
//! Even the seam crate gets a set of answers only from
//! `FetchedAnswers::from_node` (ADR 0025 section 9.7): its fields are private
//! (E0451), so the charter cannot be skipped and the end of the rotation
//! cannot be written by hand.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers};

fn chosen(account_id: &AccountId, lists: Vec<Vec<u8>>) -> FetchedAnswers {
    FetchedAnswers {
        account_id: *account_id,
        lists,
        asked: AskedNodes::Every,
    }
}

fn main() {
    let _ = chosen;
}
