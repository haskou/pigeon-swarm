// SPDX-License-Identifier: AGPL-3.0-only
//! The nonce source of the node: no row, so a `SysRng` is refused in the body of its `fill`, in its
//! signature and in a second function alike.

use rand10::TryRng as _;

pub trait NonceSource {
    fn fill(&self, bytes: &mut [u8; 4], held: Option<&rand10::rngs::SysRng>) -> Result<(), ()>; //~ RAND
}

pub struct SystemNonceSource;

impl NonceSource for SystemNonceSource {
    fn fill(&self, bytes: &mut [u8; 4], _held: Option<&rand10::rngs::SysRng>) -> Result<(), ()> { //~ RAND
        let mut source: rand10::rngs::SysRng = rand10::rngs::SysRng; //~ RAND
        source.try_fill_bytes(bytes).map_err(|_| ()) //~ RAND
    }
}

pub fn an_os_generator_outside_the_row() {
    let _generator = rand09::rngs::OsRng; //~ RAND
}
