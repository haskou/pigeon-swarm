// SPDX-License-Identifier: AGPL-3.0-only
//! Writes a macro definition into OUT_DIR.
fn main() {
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let text = "#[macro_export]\nmacro_rules! generated {\n    () => {\n        pub fn generated() {}\n    };\n}\n";
    std::fs::write(std::path::Path::new(&out).join("generated.rs"), text).expect("write");
}
