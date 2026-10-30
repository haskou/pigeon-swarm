// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter defines no macro (criterion 16, SL-PS796-r5): `macro_rules!` and `macro` are refused in every
//! place the parser finds them, in every `cfg` branch and inside the arguments of other macros. Each
//! marked line is reported once.

macro_rules! plain_definition { //~ KEY
    () => {};
}

pub macro declarative_macro_item() {} //~ KEY

// A branch no unit compiles: the definition is dropped before the compiler sees it, the parser sees it.
#[cfg(all(test, not(test)))]
macro_rules! in_a_branch_no_unit_compiles { //~ KEY
    () => {};
}

pub fn inside_the_arguments_of_a_std_macro() {
    let _ = stringify!(macro_rules! in_stringify { () => {} }); //~ KEY
    let _ = stringify!(macro in_stringify_too() {}); //~ KEY
}

pub fn inside_a_block_in_the_arguments_of_a_std_macro() -> String {
    format!("{}", { macro_rules! in_a_block { () => { 1 } } 1 }) //~ KEY
}
