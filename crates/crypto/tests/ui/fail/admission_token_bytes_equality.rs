// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_proto::mailbox_v1::AdmissionTokenBytes;

fn main() {
    fn same(left: &AdmissionTokenBytes, right: &AdmissionTokenBytes) -> bool {
        left == right
    }
    let _ = same;
}
