// SPDX-License-Identifier: AGPL-3.0-only
//! A raw directory request needs the `ViaClient` that only `DirectoryClient`
//! makes: a hand-built `PublishRecord` on a raw node does not compile (holder
//! SL-HOLD-PS1114, B4, S7, T7).
use pigeon_net::directory::{DirectoryRequest, RecordKind};
use pigeon_sdk::port::DirectoryNode;

async fn probe<N: DirectoryNode>(node: &mut N, record: Vec<u8>) {
    let kind = RecordKind::DeviceList;
    let _ = node.request(DirectoryRequest::PublishRecord { kind, record }).await;
}

fn main() {}
