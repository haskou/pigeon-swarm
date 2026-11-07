// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: a `cfg(test)` module (the test target is linted by `--all-targets`).

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn plant() {
        let _ = std::fs::write(Path::new("x"), b"");
    }
}
