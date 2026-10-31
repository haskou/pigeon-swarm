// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn main() {
    fn build() -> T1Value {
        T1Value::default()
    }
    let _ = build;
}
