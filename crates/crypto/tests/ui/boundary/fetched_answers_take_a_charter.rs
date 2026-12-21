// SPDX-License-Identifier: AGPL-3.0-only
//! A set of answers is made only with the directory charter (ADR 0025 section
//! 9.7, ADR 0004 section 3): a call with the account, the lists and the end of
//! the rotation but no charter does not compile (E0061).
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};

fn forge(account_id: &AccountId, lists: Vec<FetchedDeviceList>) {
    let _ = FetchedAnswers::from_node(account_id, lists, AskedNodes::Every);
}

fn main() {
    let _ = forge;
}
