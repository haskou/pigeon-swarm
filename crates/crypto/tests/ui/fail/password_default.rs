// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::password::Password;

fn main() {
    fn build() -> Password {
        Password::default()
    }
    let _ = build;
}
