// SPDX-License-Identifier: AGPL-3.0-only
//! The models of the client: the state of each flow as plain Rust.
//!
//! A model holds what a screen shows and decides what happens next. It names
//! no type of the UI runtime and none of the account library, does no I/O, and
//! can hold no secret: every model type derives `Debug` and `Clone`, which a
//! type with a secret text as a field cannot.
//!
//! No `match` over an enum in this module tree has a catch-all arm, be it `_`
//! or a name that binds the rest: a new state or event does not compile until
//! every site names it. The lint below refuses such an arm. A test of
//! `tests/source_rules.rs` holds the lint in this file and reads the tree for
//! a `_` arm.

#![deny(clippy::wildcard_enum_match_arm)]

pub mod account_at;
pub mod first_run;
pub mod node_copy;
pub mod removed;
pub mod settings;
pub mod shell;
pub mod username_words;
