// SPDX-License-Identifier: AGPL-3.0-only
//! The same call in an integration test: the unit `test:integration_unit` is linted like the library.

use rand_spellings as _;

#[test]
fn draws() {
    let _: u8 = rand10::random();
}
