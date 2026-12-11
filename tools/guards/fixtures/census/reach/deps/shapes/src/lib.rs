// SPDX-License-Identifier: AGPL-3.0-only
#[doc(hidden)]
pub mod via_hidden {
    pub use hidden_target::hidden_target_macro;
}
#[doc(inline)]
pub use inline_target::inline_target_macro;
pub extern crate extern_target;
