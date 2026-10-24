// SPDX-License-Identifier: AGPL-3.0-only
// PS-490 F8: the binding has no `Display`.
use pigeon_crypto::session::binding::SessionBinding;

fn main() {
    fn print(binding: &SessionBinding) -> String {
        format!("{binding}")
    }
    let _ = print;
}
