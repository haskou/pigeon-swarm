// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_proto::mailbox_v1::AdmissionTokenBytes;

fn assert_clone<T: Clone>() {}

fn main() {
    assert_clone::<AdmissionTokenBytes>();
    fn duplicate(secret: AdmissionTokenBytes) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
