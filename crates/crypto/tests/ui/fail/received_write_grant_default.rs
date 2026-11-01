// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn main() {
    fn build() -> ReceivedWriteGrant {
        ReceivedWriteGrant::default()
    }
    let _ = build;
}
