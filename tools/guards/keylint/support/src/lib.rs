// SPDX-License-Identifier: AGPL-3.0-only
//! Compiler-free parts of the lint: the per-unit reports the driver files, the check that every unit of
//! every workspace member reported, and the suppression-site judgement.
//!
//! Everything here builds on the stable toolchain and is exercised without a compiler, so a broken
//! check cannot hide behind a driver that never ran (`guards-and-source-rules.md`).

pub mod coverage;
pub mod location;
pub mod pinned_sites;
pub mod report;
pub mod suppressions;
pub mod unit_graph;
