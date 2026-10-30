// SPDX-License-Identifier: AGPL-3.0-only
//! A path crate whose library is really called `alloc`: the name is the standard library's, the place
//! it was loaded from is not the sysroot, so its macro is not trusted.

/// Looks like a macro of the standard `alloc` crate.
#[macro_export]
macro_rules! fake_alloc_macro {
    () => {
        1_u8
    };
}
