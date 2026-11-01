// SPDX-License-Identifier: AGPL-3.0-only
//! The control: the same macro with a string that does not name the atom. The rule is silent.

use swarm_derive::wire_type;

wire_type!(Wire = "[u8; 8]");

const _: () = assert!(size_of::<Wire>() == 8);
