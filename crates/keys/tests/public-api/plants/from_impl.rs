// SPDX-License-Identifier: AGPL-3.0-only
// A conversion of a Pigeon key into a libsignal type.
// expect: type `PublicKey` from private dependency 'libsignal_core' in public interface
impl From<crate::curve::CurvePublicKey> for libsignal_protocol::PublicKey {
    fn from(_: crate::curve::CurvePublicKey) -> Self {
        unimplemented!()
    }
}
