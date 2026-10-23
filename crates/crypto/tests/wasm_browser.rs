// SPDX-License-Identifier: AGPL-3.0-only
//! The same cases as `wasm_node.rs`, run in headless Chromium through
//! `chromedriver` (ADR 0005 section 2.2 gate G1, card PS-068).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use wasm_bindgen_test::wasm_bindgen_test_configure;

mod support;
mod wasm_cases;

wasm_bindgen_test_configure!(run_in_browser);
