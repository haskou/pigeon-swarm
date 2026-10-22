// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: `mod x` as a macro argument, `;` added by the macro.

macro_rules! m { ($($t:tt)*) => { $($t)* ; } }
mod node_modules { m!(mod x); }
