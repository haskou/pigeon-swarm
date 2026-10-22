// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: `include!` resolved from the macro call site.

#[macro_use]
#[path = "a/b/c/m.rs"]
mod m;

inc!();
