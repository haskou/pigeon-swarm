// SPDX-License-Identifier: AGPL-3.0-only
//! The bound provisioning keeps its plaintext in wiped memory. The behaviour
//! over real libsignal sessions is in `session::linking::tests`.

use zeroize::ZeroizeOnDrop;

use super::*;

/// Binds the field types: a plaintext field that stops being wiped does not
/// compile. The session holds libsignal state, which libsignal does not wipe
/// (ADR 0001 section 3, residual risk); the other fields are public data.
#[test]
fn the_bound_provisioning_holds_its_plaintext_in_wiped_memory() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    type Fields = (
        Zeroizing<Vec<u8>>,
        Range<usize>,
        Session,
        RemoteDevice,
        IdentityPublicKey,
        bool,
    );
    fn fields(bound: BoundProvisioning) -> Fields {
        let BoundProvisioning {
            plaintext,
            frame,
            session,
            initiator,
            sender_identity,
            replied,
        } = bound;
        (
            plaintext,
            frame,
            session,
            initiator,
            sender_identity,
            replied,
        )
    }
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    let _ = fields;
}
