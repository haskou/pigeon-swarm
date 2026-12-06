// SPDX-License-Identifier: AGPL-3.0-only
//! Known limit, pinned as a pass (module docs of
//! `rngimpl.rs`, "Macros, derives and attributes"): a macro or derive from a
//! dependency that spells the trait in its own body writes the `impl` where
//! the guard cannot read it, and nothing here names a trait. It is closed by
//! dependency review, not by this scan.

other_crate::make_generators!(Wrapper);
crate::macros::implement!(Wrapper);

#[derive(DeriveGenerator)]
struct Derived;

// A `build.rs`-style writer: a plain call (not a macro) with the impl in a
// string, and an `include!` that names no trait (the generated-code rule covers it).
fn write_generated(out_dir: &std::path::Path) {
    let _ = std::fs::write(
        out_dir.join("generated_rng.rs"),
        "impl rand_core::RngCore for Generated {}",
    );
}
include!(concat!(env!("OUT_DIR"), "/generated_rng.rs"));

// Byte strings and strings with an undecoded escape are not read either.
implement!(b"RngCore", Wrapper);
implement!(br#"rand_core::CryptoRng"#, Wrapper);
implement!("\x52ngCore", Wrapper);
