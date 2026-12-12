// SPDX-License-Identifier: AGPL-3.0-only
// A re-export of a libsignal type under another name.
// expect: struct `RawKey` from private dependency 'libsignal_core' is re-exported
pub use libsignal_protocol::PublicKey as RawKey;
