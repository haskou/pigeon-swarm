// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn main() {
    fn print(secret: &T1Value) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
