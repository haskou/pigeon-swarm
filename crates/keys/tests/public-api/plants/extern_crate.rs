// SPDX-License-Identifier: AGPL-3.0-only
// A public `extern crate` of libsignal, which `clippy::pub_use` does not see.
// expect: crate `libsignal_protocol` from private dependency 'libsignal_protocol' is re-exported
pub extern crate libsignal_protocol;
