// SPDX-License-Identifier: AGPL-3.0-only
//! A macro the adapter defines (criterion 16): the definition and each use are errors, whatever the name.

macro_rules! local { //~ KEY
    () => {
        1_u8
    };
}

pub fn call() -> u8 {
    local!() //~ KEY
}
