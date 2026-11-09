// SPDX-License-Identifier: AGPL-3.0-only
//! A `DeviceList` is not fetched through `fetch_record`: its kind is no
//! `FetchKind`, so an own list cannot skip the observation step (ADR 0027
//! section 2.2; holder SL-HOLD-PS1114, D1, G4, T9).
use pigeon_net::directory::RecordKind;
use pigeon_sdk::{directory::DirectoryClient, port::DirectoryNode};

async fn probe<N: DirectoryNode>(directory: &mut DirectoryClient<N>, account_id: [u8; 32]) {
    let _ = directory.fetch_record(RecordKind::DeviceList, account_id).await;
}

fn main() {}
