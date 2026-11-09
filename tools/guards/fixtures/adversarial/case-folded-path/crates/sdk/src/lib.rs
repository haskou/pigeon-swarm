// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: folded spellings of `tests/` and `benches/`.

#[path = "../TESTS/folded.rs"]
mod upper_case;
#[path = "../teſts/folded_long_s.rs"]
mod long_s;
include!("../BENCHES/folded_bench.rs");
include!("../teſts/folded_inc.rs");
