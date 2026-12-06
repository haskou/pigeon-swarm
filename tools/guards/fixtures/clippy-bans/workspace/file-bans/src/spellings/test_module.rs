// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: a `cfg(test)` module (the test target is linted by `--all-targets`).

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn plant() {
        let _ = std::fs::write(Path::new("x"), b"");
    }
}
