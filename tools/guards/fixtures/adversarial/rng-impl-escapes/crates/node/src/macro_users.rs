// SPDX-License-Identifier: AGPL-3.0-only
//! Calls of the macros of `macro_defs.rs` that name no trait: nothing to
//! report here, the refusal is at the definition (PS-367).

crate::make_rng!(FirstWrapper);
make_rng!(SecondWrapper);
