// SPDX-License-Identifier: AGPL-3.0-only
// A re-export of a libsignal type under its own name.
// expect: struct `PublicKey` from private dependency 'libsignal_core' is re-exported
pub use libsignal_protocol::PublicKey;
