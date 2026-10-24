// SPDX-License-Identifier: AGPL-3.0-only
// PS-490 F8: the binding is a transferable proof of contact; it has no `Serialize`.
use pigeon_crypto::session::binding::SessionBinding;

fn main() {
    fn encode(binding: &SessionBinding) -> String {
        serde_json::to_string(binding).unwrap()
    }
    let _ = encode;
}
