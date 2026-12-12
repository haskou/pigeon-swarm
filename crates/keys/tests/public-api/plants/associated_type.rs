// SPDX-License-Identifier: AGPL-3.0-only
// A libsignal type as the associated type of a public trait.
// expect: type `PublicKey` from private dependency 'libsignal_core' in public interface
/// Names a key type.
pub trait Holder {
    /// The key type.
    type Key;
}
impl Holder for crate::curve::CurvePublicKey {
    type Key = libsignal_protocol::PublicKey;
}
