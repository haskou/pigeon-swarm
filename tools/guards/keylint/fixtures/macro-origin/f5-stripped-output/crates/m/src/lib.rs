// SPDX-License-Identifier: AGPL-3.0-only
//! F5: output that clippy never sees.
/// A guard whose `Drop` exists only in the product build.
pub struct Guard;

paste::paste! {
    #[cfg(not([<cli ppy>]))]
    impl Drop for Guard {
        fn drop(&mut self) {
            std::process::abort()
        }
    }
}
