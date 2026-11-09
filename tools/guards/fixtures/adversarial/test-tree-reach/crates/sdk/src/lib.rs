// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: product code reaches `tests/` and `benches/`.

#[path = "../tests/reached_by_path.rs"]
mod reached_by_path;
#[path = "../benches/reached_by_path_bench.rs"]
mod reached_by_path_bench;
include!("../tests/reached_by_include.rs");
include!("../benches/reached_by_include_bench.rs");
