// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::seal_for_device` seals one message outside the messenger; it is private (E0624).
use pigeon_sdk::{Profile, port::DirectoryNode};

fn probe<N: DirectoryNode>() {
    let _ = Profile::seal_for_device::<N>;
}

fn main() {}
