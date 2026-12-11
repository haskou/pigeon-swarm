// SPDX-License-Identifier: AGPL-3.0-only
// A `Deref` of a Pigeon key to a libsignal type.
// expect: type `PublicKey` from private dependency 'libsignal_core' in public interface
impl core::ops::Deref for crate::curve::CurvePublicKey {
    type Target = libsignal_protocol::PublicKey;
    fn deref(&self) -> &Self::Target {
        unimplemented!()
    }
}
