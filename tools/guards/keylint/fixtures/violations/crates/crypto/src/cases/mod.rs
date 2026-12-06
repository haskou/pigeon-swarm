// SPDX-License-Identifier: AGPL-3.0-only
//! Planted violations, one module per family. A line that carries the marker comment is reported, no other line is.

mod channels;
mod containers;
mod conversions;
// A module outside the adapter whose file lies inside the adapter folder is outside: the module decides.
#[path = "../keys/declared_elsewhere.rs"]
mod declared_elsewhere;
mod inferred;
mod items;
mod literals;
mod macro_literals;
pub(crate) mod macros;
mod nodes;
mod release_only;
mod struct_literals;
