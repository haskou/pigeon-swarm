// SPDX-License-Identifier: AGPL-3.0-only
//! Stand-ins for the banned calls: clippy is not run here, only the attributes matter.

/// A signer.
pub struct Signer;

impl Signer {
    /// A banned method.
    pub fn device_list(&self) -> u32 {
        2
    }
}

/// A banned free function.
pub fn observe_kept(_signer: &Signer) -> u32 {
    1
}

/// Another banned free function, for the callee swap.
pub fn revoked_device_list(_signer: &Signer) -> u32 {
    3
}
