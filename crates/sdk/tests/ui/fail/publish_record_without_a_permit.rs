// SPDX-License-Identifier: AGPL-3.0-only
//! A publication without the `SendPermit` of the removed-state refusal does
//! not compile, whatever comment or string names the refusal next to it (ADR
//! 0027 section 2.4; holder SL-HOLD-PS1114, S1, T5).
use pigeon_net::directory::RecordKind;
use pigeon_sdk::{directory::DirectoryClient, port::DirectoryNode};

async fn probe<N: DirectoryNode>(directory: &mut DirectoryClient<N>, record: Vec<u8>) {
    // refuse_sending_when_removed() named in a comment is no refusal.
    let _ = directory.publish_record(RecordKind::DeviceList, record).await;
}

fn main() {}
