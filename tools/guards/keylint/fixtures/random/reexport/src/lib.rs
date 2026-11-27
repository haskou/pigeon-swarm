// SPDX-License-Identifier: AGPL-3.0-only
//! A member that hands the generator out under another name (c04). The `use` names no type, so this
//! library is clean and its dependents are analysed; every use of the name in a dependent is reported there.

pub use rand09::rngs::OsRng as Entropy;
