// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::WriteGrant;

fn main() {
    fn build() -> WriteGrant {
        WriteGrant::default()
    }
    let _ = build;
}
