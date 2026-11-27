// SPDX-License-Identifier: AGPL-3.0-only
//! Compiler-free parts of the key-type lint (PS-796, SL-PS799 holder): the key rows read from
//! `crates/crypto/clippy.toml`, the per-unit reports the driver files, the check that every unit of
//! every workspace member reported (doctests included), and the currency check of the key list against rustdoc JSON.
//!
//! Everything here builds on the stable toolchain and is exercised without a compiler, so a broken
//! check cannot hide behind a driver that never ran (`guards-and-source-rules.md`).

pub mod audit;
pub mod cfg_rules;
pub mod coverage;
pub mod currency;
pub mod doctest;
pub mod expansions;
pub mod location;
pub mod macro_origin;
pub mod pinned_sites;
pub mod random_report;
pub mod random_sites;
pub mod report;
pub mod rows;
pub mod suppressions;
pub mod trust;
pub mod unit_graph;
