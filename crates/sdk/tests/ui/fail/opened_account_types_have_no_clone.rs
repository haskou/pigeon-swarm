// SPDX-License-Identifier: AGPL-3.0-only
//! None of the three types of an open is `Clone`: a confirmed profile is spent by one start.
use pigeon_sdk::{ConfirmedProfile, OpenedAccount, UnfinishedProfile};

fn needs_clone<T: Clone>() {}

fn probe() {
    needs_clone::<ConfirmedProfile>();
    needs_clone::<UnfinishedProfile>();
    needs_clone::<OpenedAccount>();
}

fn main() {}
