// SPDX-License-Identifier: AGPL-3.0-only
//! Neither type that holds a profile is `Debug`, so no log line can print what a profile holds.
use pigeon_sdk::{ConfirmedProfile, UnfinishedProfile};

fn probe(confirmed: &ConfirmedProfile, unfinished: &UnfinishedProfile) {
    let _ = format!("{confirmed:?} {unfinished:?}");
}

fn main() {}
