// SPDX-License-Identifier: AGPL-3.0-only
// A group re-export of a libsignal type and module.
// expect: struct `GroupKey` from private dependency 'libsignal_core' is re-exported
pub use libsignal_protocol::{PublicKey as GroupKey, kem as group_kem};
