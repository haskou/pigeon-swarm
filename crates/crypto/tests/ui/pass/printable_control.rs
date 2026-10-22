// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control: a dummy that is NOT secret compiles with every operation
//! the fail tests forbid, written the same way.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
struct Dummy {
    bytes: [u8; 4],
}

impl std::fmt::Display for Dummy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dummy")
    }
}

fn assert_clone<T: Clone>() {}
fn assert_copy<T: Copy>() {}
fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    fn print_debug(value: &Dummy) -> String {
        format!("{value:?}")
    }
    fn print_display(value: &Dummy) -> String {
        format!("{value}")
    }
    fn encode(value: &Dummy) -> String {
        serde_json::to_string(value).unwrap()
    }
    fn duplicate(value: Dummy) {
        let _ = value.clone();
    }
    fn same(a: &Dummy, b: &Dummy) -> bool {
        a == b
    }
    fn decode(text: &str) -> Dummy {
        serde_json::from_str(text).unwrap()
    }
    fn build() -> Dummy {
        Dummy::default()
    }
    assert_clone::<Dummy>();
    assert_copy::<Dummy>();
    assert_hash::<Dummy>();
    let _ = (
        print_debug,
        print_display,
        encode,
        duplicate,
        same,
        decode,
        build,
    );
}
