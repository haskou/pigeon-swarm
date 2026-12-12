// SPDX-License-Identifier: AGPL-3.0-only
// A re-export through a private alias of the crate.
// expect: struct `SelfKey` from private dependency 'libsignal_core' is re-exported
pub use self::lp::PublicKey as SelfKey;
use libsignal_protocol as lp;
