// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: a bare `mod` token as a macro argument.

macro_rules! m { ($k:tt) => { $k x; } }
mod node_modules { m!(mod); }
