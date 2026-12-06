// SPDX-License-Identifier: AGPL-3.0-only
//! A call in a `cfg(test)` module: judged by `--all-targets`, never by a build of the library.

#[cfg(test)]
mod inner {
    pub fn f() {
        let _: u8 = rand10::random();
    }
}
