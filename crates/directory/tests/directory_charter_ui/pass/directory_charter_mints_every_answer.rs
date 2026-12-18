// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `directory_charter_answers_*` cases: the seam crate makes
//! the set of every answer of one rotation with the charter, which is the last
//! argument of `FetchedAnswers::from_node`, and ends a rotation early only by
//! saying so (ADR 0025 section 9.7). The constructor is only named, never run.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_directory_charter::DirectoryCharter;

const CHARTER: DirectoryCharter = DirectoryCharter::mint();

fn every_answer(
    account_id: &AccountId,
    lists: Vec<FetchedDeviceList>,
    asked: AskedNodes,
) -> Result<FetchedAnswers, RecordError> {
    FetchedAnswers::from_node(account_id, lists, asked, &CHARTER)
}

fn main() {
    let _ = every_answer;
    let _ = [AskedNodes::Every, AskedNodes::StoppedEarly];
}
