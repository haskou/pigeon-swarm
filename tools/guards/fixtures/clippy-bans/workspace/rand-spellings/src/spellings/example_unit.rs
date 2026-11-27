// SPDX-License-Identifier: AGPL-3.0-only
//! The same call in an example: the unit `example:example_unit` is linted like the library.

use rand_spellings as _;

fn main() {
    let _: u8 = rand10::random();
}
