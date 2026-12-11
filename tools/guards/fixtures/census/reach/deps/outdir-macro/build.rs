// SPDX-License-Identifier: AGPL-3.0-only
use std::{env, fs, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    fs::write(
        out.join("generated.rs"),
        "#[macro_export]\nmacro_rules! generated {\n    () => {};\n}\n",
    )
    .expect("write the generated macro");
}
