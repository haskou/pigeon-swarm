// SPDX-License-Identifier: AGPL-3.0-only
//! Macro origin, the compiler holder of PS-855 (SL-HOLD855, H-MO): every macro that expands in member
//! code and is not defined in the unit itself or in the standard library of the sysroot resolves, by
//! the file that defines it, to a reviewed row keyed by name, exact version, registry source and lock
//! checksum. A definition in a git, path, patched, vendored or generated file, or in another member,
//! resolves to no row and is refused.
//!
//! The driver (compiler) enumerates the expansions and files a [`MacroSection`]; everything that
//! decides lives here without a compiler: [`rows`] (the file), [`lock`] (the root `Cargo.lock`),
//! [`origin`] (definition file to locked package) and [`judge`] (one record, and the union of a run).

pub mod judge;
pub mod lock;
pub mod origin;
pub mod rows;

pub use judge::{Expanded, MacroSection, judge, union_problems};
pub use lock::Lock;
pub use origin::{Origin, resolve};
pub use rows::{Class, Rows};

#[cfg(test)]
mod tests;
