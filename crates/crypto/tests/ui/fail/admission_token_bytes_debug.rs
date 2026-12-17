// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_proto::mailbox_v1::AdmissionTokenBytes;

fn main() {
    fn print(secret: &AdmissionTokenBytes) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
