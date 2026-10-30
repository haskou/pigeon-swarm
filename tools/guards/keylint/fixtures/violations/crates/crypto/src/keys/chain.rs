// SPDX-License-Identifier: AGPL-3.0-only
//! An outside macro reached from the body of a macro the adapter defines.

macro_rules! through_the_adapter { //~ KEY
    () => {
        crate::cases::macros::reexported!()
    };
}

pub fn call() -> u8 {
    through_the_adapter!() //~ KEY
}
