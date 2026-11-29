// SPDX-License-Identifier: AGPL-3.0-only
//! A raw directory request needs the `ViaClient`
//! that only `DirectoryClient` makes: a hand-built
//! `PublishRecord` on a raw node does not compile.
use pigeon_proto::directory::{DirectoryRequest, RecordKind};
use pigeon_sdk::port::DirectoryNode;

async fn probe<N: DirectoryNode>(node: &mut N, record: Vec<u8>) {
    let kind = RecordKind::DeviceList;
    let _ = node.request(DirectoryRequest::PublishRecord { kind, record }).await;
}

fn main() {}
