// SPDX-License-Identifier: AGPL-3.0-only
//! The boot session id of macOS (`kern.bootsessionuuid`), the boot field of a T1 name (spec
//! section 3.15.7): a keychain create already sent can still run after the adapter gave up, in
//! this boot only. The leaf returns the bytes the kernel wrote, as they are; the caller checks
//! the one form it accepts. On macOS the function is `read_boot_session_id`.

/// The bytes read at most: more than the 37 of the canonical form (36 characters and a NUL), so
/// a longer answer is seen as longer, never cut to fit.
pub const BUFFER_LENGTH: usize = 64;

#[cfg(target_os = "macos")]
pub use crate::sys::boot_session::read_boot_session_id;
