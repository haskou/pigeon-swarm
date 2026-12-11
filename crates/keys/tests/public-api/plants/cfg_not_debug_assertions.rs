// SPDX-License-Identifier: AGPL-3.0-only
// A function compiled only without debug assertions, as in --release.
// expect: type `PublicKey` from private dependency 'libsignal_core' in public interface
// profile: release
/// Hands out a libsignal key in release builds only.
#[cfg(not(debug_assertions))]
#[must_use]
pub fn release_only() -> libsignal_protocol::PublicKey {
    unimplemented!()
}
