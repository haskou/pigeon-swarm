// SPDX-License-Identifier: AGPL-3.0-only
// A re-export written by a macro of the crate.
// expect: struct `MacroKey` from private dependency 'libsignal_core' is re-exported
macro_rules! reexport {
    () => {
        pub use libsignal_protocol::PublicKey as MacroKey;
    };
}
reexport!();
