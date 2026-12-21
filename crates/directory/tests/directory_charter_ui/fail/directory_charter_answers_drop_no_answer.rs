// SPDX-License-Identifier: AGPL-3.0-only
//! Even the seam crate, which holds the charter and runs the rotation of the
//! R3 fetch, cannot take an answer out of the set it made (ADR 0025 section
//! 9.7): `FetchedAnswers` has no `remove`, `pop`, `retain` or `clear` (E0599),
//! so the set it returns is every answer it read.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_directory_charter::DirectoryCharter;

fn every_answer_but_the_fork(account_id: &AccountId, lists: Vec<FetchedDeviceList>) {
    let charter = DirectoryCharter::mint();
    if let Ok(mut answers) =
        FetchedAnswers::from_node(account_id, lists, AskedNodes::Every, &charter)
    {
        let _ = answers.remove(0);
        let _ = answers.pop();
        answers.retain(|_| true);
        answers.clear();
    }
}

fn main() {
    let _ = every_answer_but_the_fork;
}
