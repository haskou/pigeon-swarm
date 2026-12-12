// SPDX-License-Identifier: AGPL-3.0-only
// A function that rustdoc never sees, so no listing shows it.
// expect: type `PublicKey` from private dependency 'libsignal_core' in public interface
/// Hands out a libsignal key outside rustdoc.
#[cfg(not(doc))]
#[must_use]
pub fn not_documented() -> libsignal_protocol::PublicKey {
    unimplemented!()
}
