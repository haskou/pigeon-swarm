// SPDX-License-Identifier: AGPL-3.0-only
// A re-export of a libsignal module.
// expect: module `signal_kem` from private dependency 'libsignal_protocol' is re-exported
pub use libsignal_protocol::kem as signal_kem;
