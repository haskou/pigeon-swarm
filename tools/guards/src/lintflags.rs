// SPDX-License-Identifier: AGPL-3.0-only
//! Finds compiler flags that lower a guarded lint in build files (PS-098,
//! ADR 0002 section 5, follow-up 1): the `justfile`, cargo config files,
//! shell scripts, the `./dev` script and the dev image's `Dockerfile`.
//!
//! The whole file is split into words first, so a flag and its lint name may
//! sit on different lines (a multi-line `rustflags = [ … ]` array, a `\`
//! continuation in a recipe). The words are separated by blanks, quotes, `=`,
//! `,`, brackets and backslashes, so `RUSTFLAGS="-A clippy::all"`,
//! `rustflags = ["-A", "clippy::all"]` and `--allow=clippy::all` read alike.
//! Lint names are read like rustc reads them: `-` is `_`
//! (`-A clippy::disallowed-types` works), and the old names
//! ([`crate::rules::RENAMED_GUARDED_LINTS`]) stand for the current lint.
//!
//! # Known limitations
//!
//! Only the files the caller passes in are read; a flag assembled at run
//! time (`"-" "A"`), or in an environment variable set outside the
//! repository, is not seen. A flag name in a comment is reported too
//! (a false positive is cheaper than a hole).

use crate::lintconfig::ConfigHit;
use crate::rules::{NEGATIVE_CONTROL_FEATURE, WARNINGS_GROUP, guarded_lint, is_guarded_group};

/// Words of `text` with the 1-based line each starts on.
fn words(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut line = 1;
    let mut start_line = 1;
    for character in text.chars() {
        let separator = character.is_whitespace() || "\"'=,[]\\".contains(character);
        if separator {
            if !current.is_empty() {
                out.push((start_line, std::mem::take(&mut current)));
            }
        } else {
            if current.is_empty() {
                start_line = line;
            }
            current.push(character);
        }
        if character == '\n' {
            line += 1;
        }
    }
    if !current.is_empty() {
        out.push((start_line, current));
    }
    out
}

/// Findings in `text` (a `justfile`, a shell script, a cargo config file, a
/// `Dockerfile`): `-A <lint>`, `-A<lint>`, `--allow <lint>`, `--allow=<lint>`,
/// the same with `-W` / `--warn`, `--cap-lints allow|warn`, and any mention
/// of the negative-control feature of `pigeon-crypto`.
#[must_use]
pub fn flag_suppressions(text: &str) -> Vec<ConfigHit> {
    let words = words(text);
    let mut hits = Vec::new();
    for (position, (line, word)) in words.iter().enumerate() {
        let next = words.get(position + 1).map(|(_, next)| next.as_str());
        if let Some(detail) = flag_detail(word, next) {
            hits.push(ConfigHit {
                line: *line,
                detail,
            });
        }
        if word.contains(NEGATIVE_CONTROL_FEATURE) {
            hits.push(ConfigHit {
                line: *line,
                detail: format!(
                    "`{NEGATIVE_CONTROL_FEATURE}` is named in a build file; the examples behind it must never compile, so only `tests/clippy_disallowed.rs` of pigeon-crypto may turn it on"
                ),
            });
        }
    }
    hits
}

/// What the flag `word` (with the word after it) silences, if it matters.
fn flag_detail(word: &str, next: Option<&str>) -> Option<String> {
    if word == "--cap-lints" {
        return next
            .filter(|level| matches!(*level, "allow" | "warn"))
            .map(|level| {
                format!("`--cap-lints {level}` lowers every lint, the guarded ones included")
            });
    }
    let (flag, attached) = ["--allow", "--warn", "-A", "-W"]
        .iter()
        .find_map(|flag| word.strip_prefix(flag).map(|rest| (*flag, rest)))?;
    let lint = if attached.is_empty() { next? } else { attached };
    is_guarded_flag_lint(lint).then(|| format!("`{flag} {lint}` lowers a guarded lint"))
}

fn is_guarded_flag_lint(lint: &str) -> bool {
    match lint.strip_prefix("clippy::") {
        Some(name) => guarded_lint(name).is_some() || is_guarded_group(name),
        None => lint == WARNINGS_GROUP,
    }
}

#[cfg(test)]
mod tests {
    use super::flag_suppressions;

    fn lines(text: &str) -> Vec<usize> {
        flag_suppressions(text).iter().map(|hit| hit.line).collect()
    }

    #[test]
    fn every_way_to_lower_a_guarded_lint_by_flag_is_found() {
        for text in [
            "cargo clippy -- -A clippy::disallowed_types",
            "cargo clippy -- -Aclippy::disallowed_methods",
            "cargo clippy -- --allow clippy::all",
            "cargo clippy -- --allow=clippy::style",
            "cargo clippy -- -W clippy::disallowed_types",
            "cargo clippy -- --warn=clippy::disallowed_methods",
            "cargo clippy -- -A warnings",
            "RUSTFLAGS=\"-Awarnings\" cargo clippy",
            "RUSTFLAGS='-A clippy::all' cargo clippy",
            "rustflags = [\"-A\", \"clippy::disallowed_types\"]",
            "cargo clippy -- --cap-lints allow",
            "cargo clippy -- --cap-lints=warn",
            // Hyphenated and old names read like rustc reads them.
            "cargo clippy -- -A clippy::disallowed-types",
            "cargo clippy -- -Aclippy::disallowed-methods",
            "cargo clippy -- -A clippy::disallowed_type",
            "cargo clippy -- -A clippy::disallowed-method",
            "ENV RUSTFLAGS=\"-A clippy::disallowed_types\"",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_flag_split_across_lines_is_found_on_the_line_of_the_flag() {
        for (text, line) in [
            (
                "[build]\nrustflags = [\n  \"-A\",\n  \"clippy::disallowed_types\",\n]\n",
                3,
            ),
            (
                "clippy:\n    cargo clippy -- -A \\\n      clippy::disallowed_types\n",
                2,
            ),
            ("cargo clippy -- --allow \\\n  clippy::all\n", 1),
            ("cargo clippy -- \\\n  -Aclippy::disallowed-methods\n", 2),
        ] {
            assert_eq!(lines(text), vec![line], "{text}");
        }
    }

    #[test]
    fn the_line_of_a_flag_is_reported() {
        assert_eq!(lines("a\nb\ncargo clippy -A warnings\n"), vec![3]);
    }

    #[test]
    fn mentioning_the_negative_control_feature_is_a_finding() {
        for text in [
            "cargo clippy --features lint-negative-controls",
            "cargo test --features pigeon-crypto/lint-negative-controls",
            "cargo build -F lint-negative-controls",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn denying_flags_and_unrelated_options_are_not_findings() {
        let text = "\
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -- -D clippy::disallowed_types -A clippy::pedantic
cargo clippy -- -W clippy::pedantic
ls -A
grep -A 3 warnings file
cargo build --cap-lints deny
sort --allow
-A
";
        assert!(lines(text).is_empty(), "{:?}", flag_suppressions(text));
    }

    #[test]
    fn empty_text_has_no_flag_findings() {
        assert!(lines("").is_empty(), "nothing to find in nothing");
    }
}
