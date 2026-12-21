// SPDX-License-Identifier: AGPL-3.0-only
//! Every answer of one rotation of the R3 fetch reaches the decision only
//! through `FetchedAnswers::from_node`, which takes the directory charter
//! (ADR 0025 section 9.7): a call with the account, the lists and the end of
//! the rotation but no charter does not compile (E0061), so the SDK cannot make
//! a set of the lists it chose to keep.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};

fn keep_some(account_id: &AccountId, kept: Vec<FetchedDeviceList>) {
    let _ = FetchedAnswers::from_node(account_id, kept, AskedNodes::Every);
}

fn main() {
    let _ = keep_some;
}
