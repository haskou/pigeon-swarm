// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-crypto` on `wasm32-unknown-unknown`, run by `wasm-bindgen-test-runner`
//! on Node 22 or later (ADR 0005 section 2.2 gate G1, card PS-068). Natively it
//! compiles and runs nothing. The Chromium run is `wasm_browser.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;
mod wasm_cases;
