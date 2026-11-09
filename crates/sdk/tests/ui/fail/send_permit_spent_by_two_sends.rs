// SPDX-License-Identifier: AGPL-3.0-only
//! One `SendPermit` is spent by one send: a second publication with the same
//! permit uses a moved value, so a refusal made before an await cannot cover
//! the sends after it (ADR 0027 section 2.4; holder SL-HOLD-PS1114, S8, T4).
use pigeon_net::directory::RecordKind;
use pigeon_sdk::{
    directory::DirectoryClient,
    port::{DirectoryNode, SendPermit},
};

async fn probe<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    permit: SendPermit<'_>,
) {
    // The first send spends the permit.
    let _ = directory.publish_record(RecordKind::IdentityDoc, Vec::new(), permit).await;
    let _ = directory.publish_record(RecordKind::DeviceList, Vec::new(), permit).await;
}

fn main() {}
