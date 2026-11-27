// SPDX-License-Identifier: AGPL-3.0-only
//! The file half of a draw row: the package and the owner path of the draw function `random::fill`, in a
//! file that is not `src/random.rs`. The row does not apply, so the generator is refused.

mod random {
    pub fn fill(_buffer: &mut [u8]) {
        let _generator = rand09::rngs::OsRng; //~ RAND
    }
}

fn main() {
    random::fill(&mut []);
}
