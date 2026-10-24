// SPDX-License-Identifier: AGPL-3.0-only
//! Spellings.
mod nested;
macro_rules! generated {
    () => {
        include!(concat!(env!("OUT_DIR"), "/from_macro.rs"));
    };
}
generated!();
std::include!(concat!(env!("OUT_DIR"), "/qualified.rs"));
