// SPDX-License-Identifier: AGPL-3.0-only
// A `Protection` is never persisted or sent: it is the state of this process's
// unlock, so it has no `Serialize`.
use pigeon_crypto::local_protection::protection::Protection;

fn main() {
    fn encode(protection: &Protection) -> String {
        serde_json::to_string(protection).unwrap()
    }
    let _ = encode;
}
