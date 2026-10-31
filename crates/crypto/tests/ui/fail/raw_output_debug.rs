// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::RawOutput;

fn main() {
    fn print(secret: &RawOutput) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
