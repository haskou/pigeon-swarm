// SPDX-License-Identifier: AGPL-3.0-only
// A public function that returns a libsignal type.
// expect: type `PublicKey` from private dependency 'libsignal_core' in public interface
/// Hands out a libsignal key.
#[must_use]
pub fn raw() -> libsignal_protocol::PublicKey {
    unimplemented!()
}
