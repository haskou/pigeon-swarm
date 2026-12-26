// SPDX-License-Identifier: AGPL-3.0-only
//! Finds suppressions of the guarded lints in the `[lints]` tables of a
//! `Cargo.toml`, and enabling of the negative-control feature (ADR
//! 0002 section 5, follow-up 1). The attributes in `.rs` files are refused by
//! the compiler (`forbid` in `[workspace.lints.clippy]`).
//!
//! The scan is textual, line by line, because the guard carries no TOML
//! parser. It fails closed: a line of a lints table that is not
//! `key = value`, an inline table it cannot split, or a level it does not
//! recognise as `deny` or `forbid` is reported as a suppression.
//!
//! Every spelling of a lints table is read: `[lints.clippy]` with
//! `name = "allow"` or `name = { level = "allow" }`, `[lints.clippy.name]`
//! with a `level` key, the dotted `clippy.name = …` and `name.level = …`,
//! and inline tables at any height (`[lints] clippy = { name = … }`,
//! `lints.clippy = { … }`, `[workspace] lints = { … }`). Lint names are read
//! like rustc reads them: `-` is `_`, and the old names
//! ([`crate::rules::RENAMED_GUARDED_LINTS`]) stand for the current lint.
//!
//! # Known limitations
//!
//! A `[lints]` table pulled in through an `include` or a second manifest is
//! read only if that manifest is passed in too.

use crate::rules::{NEGATIVE_CONTROL_FEATURE, WARNINGS_GROUP, guarded_lint, is_guarded_group};

/// One finding in a configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigHit {
    /// 1-based line.
    pub line: usize,
    /// What is wrong, ready to print.
    pub detail: String,
}

/// Levels that keep a lint an error.
const STRICT_LEVELS: &[&str] = &["deny", "forbid"];

/// Whether the dotted `path` (a table plus a key) names a guarded lint, or a
/// group containing one, in a Cargo lints table: `lints.clippy.<name>` or
/// `lints.rust.warnings`, under any prefix (`workspace.`).
fn is_guarded_lint_path(path: &[String]) -> bool {
    let [.., lints, tool, name] = path else {
        return false;
    };
    if lints != "lints" {
        return false;
    }
    match tool.as_str() {
        "clippy" => guarded_lint(name).is_some() || is_guarded_group(name),
        "rust" => name == WARNINGS_GROUP,
        _ => false,
    }
}

/// Splits a TOML dotted key into its parts: quotes and spaces around the
/// parts are dropped, dots inside quotes do not split.
pub(crate) fn key_parts(key: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for character in key.chars() {
        match (quote, character) {
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '.') => parts.push(std::mem::take(&mut current).trim().to_owned()),
            (None, _) if character.is_whitespace() => {}
            _ => current.push(character),
        }
    }
    parts.push(current.trim().to_owned());
    parts
}

/// `line` without a trailing `# comment` (a `#` inside quotes stays).
pub(crate) fn without_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (index, character) in line.char_indices() {
        match (quote, character) {
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '#') => return &line[..index],
            _ => {}
        }
    }
    line
}

/// The string value of `level = "…"` (or of a bare `"…"`) in `value`.
fn level_of(value: &str) -> Option<String> {
    let text = value.trim();
    let text = if let Some(inner) = text.strip_prefix('{') {
        let inner = inner.strip_suffix('}')?;
        let (_, after_level) = inner.split_once("level")?;
        after_level.trim_start().strip_prefix('=')?.trim_start()
    } else {
        text
    };
    let quote = text.chars().next().filter(|k| *k == '"' || *k == '\'')?;
    let rest = &text[1..];
    Some(rest[..rest.find(quote)?].to_owned())
}

/// The `key = value` entries of the inline table `value` (`{ a = 1, b = { … } }`),
/// or `None` when it is not an inline table the scan can split.
pub(crate) fn inline_entries(value: &str) -> Option<Vec<(Vec<String>, String)>> {
    let inner = value.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut entries = Vec::new();
    let mut depth = 0_usize;
    let mut quote: Option<char> = None;
    let mut piece = String::new();
    let mut pieces = Vec::new();
    for character in inner.chars() {
        match (quote, character) {
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '{' | '[') => depth += 1,
            (None, '}' | ']') => depth = depth.checked_sub(1)?,
            (None, ',') if depth == 0 => {
                pieces.push(std::mem::take(&mut piece));
                continue;
            }
            _ => {}
        }
        piece.push(character);
    }
    if depth != 0 || quote.is_some() {
        return None;
    }
    pieces.push(piece);
    for piece in pieces.iter().filter(|piece| !piece.trim().is_empty()) {
        let (key, value) = piece.split_once('=')?;
        entries.push((key_parts(key), value.trim().to_owned()));
    }
    Some(entries)
}

/// The `(path, value)` leaves of `value` at `path`: an inline table is opened
/// unless `path` already names a guarded lint (its `level` is read from the
/// table as a whole). `None` when an inline table cannot be split.
fn leaves(path: Vec<String>, value: &str) -> Option<Vec<(Vec<String>, String)>> {
    if !value.trim().starts_with('{') || is_guarded_lint_path(&path) {
        return Some(vec![(path, value.to_owned())]);
    }
    let mut out = Vec::new();
    for (key, inner) in inline_entries(value)? {
        let mut child = path.clone();
        child.extend(key);
        out.extend(leaves(child, &inner)?);
    }
    Some(out)
}

/// Suppressions of guarded lints in the `[lints]` / `[workspace.lints]`
/// tables of `manifest` (the text of a `Cargo.toml`).
#[must_use]
pub fn manifest_suppressions(manifest: &str) -> Vec<ConfigHit> {
    let mut hits = Vec::new();
    let mut table: Vec<String> = Vec::new();
    // A `[lints.clippy.<name>]` table: where it started, and its `level`.
    let mut open_table: Option<(usize, Option<String>)> = None;
    for (index, raw) in manifest.lines().enumerate() {
        let line_number = index + 1;
        let line = without_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            finish_table(&mut open_table, &table, &mut hits);
            let header = header.trim_start_matches('[');
            let header = header.trim_end().trim_end_matches(']');
            table = key_parts(header);
            open_table = is_guarded_lint_path(&table).then_some((line_number, None));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if in_lints_table(&table) {
                hits.push(unreadable(line_number, line));
            }
            continue;
        };
        let mut path = table.clone();
        path.extend(key_parts(key));
        if let Some((_, level)) = open_table.as_mut()
            && key_parts(key) == ["level"]
        {
            *level = level_of(value);
        } else if path.iter().any(|part| part == "lints") {
            check_value(line_number, path, value, &mut hits);
        }
    }
    finish_table(&mut open_table, &table, &mut hits);
    hits
}

fn unreadable(line: usize, text: &str) -> ConfigHit {
    ConfigHit {
        line,
        detail: format!("cannot read `{text}` in a lints table"),
    }
}

/// Judges one `key = value` of a lints table, inline tables opened.
fn check_value(line: usize, path: Vec<String>, value: &str, hits: &mut Vec<ConfigHit>) {
    let Some(entries) = leaves(path, value) else {
        hits.push(unreadable(line, value));
        return;
    };
    for (path, value) in entries {
        if is_guarded_lint_path(&path) {
            check_level(line, &path, level_of(&value), hits);
        } else if path.last().is_some_and(|last| last == "level")
            && is_guarded_lint_path(&path[..path.len() - 1])
        {
            check_level(line, &path[..path.len() - 1], level_of(&value), hits);
        }
    }
}

fn in_lints_table(table: &[String]) -> bool {
    table.iter().any(|part| part == "lints")
}

fn check_level(line: usize, path: &[String], level: Option<String>, hits: &mut Vec<ConfigHit>) {
    if level
        .as_deref()
        .is_some_and(|level| STRICT_LEVELS.contains(&level))
    {
        return;
    }
    hits.push(ConfigHit {
        line,
        detail: format!(
            "`{}` is set to {} (only `deny` or `forbid` keep it an error)",
            path.join("."),
            level.map_or("a value the guard cannot read".to_owned(), |level| format!(
                "`{level}`"
            )),
        ),
    });
}

/// Judges a `[lints.clippy.<name>]` table when it ends.
fn finish_table(
    open_table: &mut Option<(usize, Option<String>)>,
    table: &[String],
    hits: &mut Vec<ConfigHit>,
) {
    if let Some((line, level)) = open_table.take() {
        check_level(line, table, level, hits);
    }
}

/// Lines of `manifest`, the manifest of `crate_name` (the label of the
/// manifest: a package name or the workspace label), that enable
/// [`NEGATIVE_CONTROL_FEATURE`]: the examples behind it must not compile, so
/// only the manifest of a crate in `negative_control_crates` (the closed list
/// [`crate::rules::NEGATIVE_CONTROL_CRATES`]) may name it, and
/// only as the definition of the feature (`[features]`, the key itself) and in
/// `required-features` of an `[[example]]`. Any other mention (a dependency's
/// `features`, another feature, a `default` array, `[[test]]` metadata) is a
/// finding. For every such crate but `pigeon-crypto` the definition must also
/// be exactly `[]`, so it cannot pull a dependency or a feature of another
/// crate along.
#[must_use]
pub fn negative_control_enabling(
    manifest: &str,
    crate_name: &str,
    negative_control_crates: &[&str],
) -> Vec<ConfigHit> {
    let may_name_it = negative_control_crates.contains(&crate_name);
    let may_pull_more = crate_name == crate::rules::CRYPTO_CRATE;
    let mut hits = Vec::new();
    let mut table = String::new();
    for (index, raw) in manifest.lines().enumerate() {
        let line = without_comment(raw).trim();
        if let Some(header) = line.strip_prefix('[') {
            header
                .trim_matches(|k| k == '[' || k == ']')
                .trim()
                .clone_into(&mut table);
            continue;
        }
        if !line.contains(NEGATIVE_CONTROL_FEATURE) {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let defines_it = table == "features" && key_parts(key) == [NEGATIVE_CONTROL_FEATURE];
        let defines_it_empty = defines_it && value.split_whitespace().collect::<String>() == "[]";
        let is_example_requirement = table == "example" && line.starts_with("required-features");
        let allowed = may_name_it
            && (is_example_requirement || (defines_it && (may_pull_more || defines_it_empty)));
        if !allowed {
            hits.push(ConfigHit {
                line: index + 1,
                detail: format!(
                    "`{NEGATIVE_CONTROL_FEATURE}` is enabled or named here; the examples behind it must never compile, so only the clippy control test of pigeon-crypto, pigeon-libp2p-client or pigeon-node may turn it on, on the command line, and only their own manifest may define it (as exactly `[]` in every one but pigeon-crypto)"
                ),
            });
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::{manifest_suppressions, negative_control_enabling};
    use crate::rules::NEGATIVE_CONTROL_CRATES;

    fn manifest_lines(text: &str) -> Vec<usize> {
        manifest_suppressions(text)
            .iter()
            .map(|hit| hit.line)
            .collect()
    }

    #[test]
    fn every_way_to_lower_a_guarded_lint_in_a_manifest_is_found() {
        for (text, line) in [
            ("[lints.clippy]\ndisallowed_types = \"allow\"\n", 2),
            ("[lints.clippy]\ndisallowed_methods = \"warn\"\n", 2),
            ("[lints.clippy]\nall = \"allow\"\n", 2),
            ("[lints.clippy]\nstyle = \"warn\"\n", 2),
            ("[lints.rust]\nwarnings = \"allow\"\n", 2),
            (
                "[workspace.lints.clippy]\ndisallowed_types = \"allow\"\n",
                2,
            ),
            (
                "[lints.clippy]\ndisallowed_types = { level = \"allow\", priority = 1 }\n",
                2,
            ),
            (
                "[lints.clippy]\ndisallowed_types = { priority = 1, level = 'warn' }\n",
                2,
            ),
            ("[lints.clippy]\n\"disallowed_types\" = \"allow\"\n", 2),
            ("[lints]\nclippy.disallowed_types = \"allow\"\n", 2),
            ("[lints]\nrust.warnings = \"allow\"\n", 2),
            ("[lints.clippy.disallowed_types]\nlevel = \"allow\"\n", 1),
            ("[lints.clippy.disallowed_types]\npriority = 1\n", 1),
            (
                "[lints.clippy]\ndisallowed_types = \"allow\" # not really\n",
                2,
            ),
            (
                "[ workspace . lints . clippy ]\ndisallowed_types = \"allow\"\n",
                2,
            ),
            // Old and hyphenated names.
            ("[lints.clippy]\ndisallowed_type = \"allow\"\n", 2),
            ("[lints.clippy]\ndisallowed_method = \"warn\"\n", 2),
            ("[lints.clippy]\ndisallowed-types = \"allow\"\n", 2),
            (
                "[lints.clippy]\n\"disallowed-methods\" = { level = \"allow\" }\n",
                2,
            ),
            // Dotted `level` under the lints table.
            ("[lints.clippy]\ndisallowed_types.level = \"allow\"\n", 2),
            ("[lints]\nclippy.disallowed_types.level = \"allow\"\n", 2),
            // Inline tables at any height.
            ("[lints]\nclippy = { disallowed_types = \"allow\" }\n", 2),
            (
                "[workspace.lints]\nclippy = { disallowed_methods = \"allow\" }\n",
                2,
            ),
            ("lints.clippy = { disallowed_types = \"allow\" }\n", 1),
            (
                "[workspace]\nlints = { clippy = { disallowed_types = \"allow\" } }\n",
                2,
            ),
            (
                "[lints]\nclippy = { pedantic = \"warn\", disallowed_types = { level = \"allow\", priority = 1 } }\n",
                2,
            ),
            ("[lints]\nrust = { warnings = \"allow\" }\n", 2),
            ("[lints]\nclippy = { disallowed-type = \"allow\" }\n", 2),
        ] {
            assert_eq!(manifest_lines(text), vec![line], "{text}");
        }
    }

    #[test]
    fn a_level_the_scan_cannot_read_is_a_finding() {
        for text in [
            "[lints.clippy]\ndisallowed_types = level\n",
            "[lints.clippy]\ndisallowed_types = 3\n",
            "[lints.clippy]\ndisallowed_types = { priority = 1 }\n",
            "[lints.clippy]\ndisallowed_types = \"alow\"\n",
            "[lints]\nclippy = { disallowed_types = \"allow\"\n",
            "[lints]\nclippy = { disallowed_types }\n",
        ] {
            assert_eq!(manifest_lines(text), vec![2], "{text}");
        }
    }

    #[test]
    fn a_line_the_scan_cannot_read_in_a_lints_table_is_a_finding() {
        assert_eq!(
            manifest_lines("[lints.clippy]\nthis is not toml\n"),
            vec![2]
        );
    }

    #[test]
    fn strict_levels_and_other_lints_are_not_findings() {
        let text = r#"
[package]
name = "x"
description = "disallowed_types = allow"
# disallowed_types = "allow"

[lints]
workspace = true

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
disallowed_types = "deny"
disallowed_methods = { level = "forbid", priority = 2 }
disallowed_type = "deny"
unwrap_used = "allow"
all = "deny"

[lints.clippy.style]
level = "deny"

[lints.rust]
missing_docs = "allow"
warnings = "deny"

[workspace.lints]
clippy = { disallowed_types = "deny", pedantic = { level = "warn", priority = -1 } }
rust = { missing_docs = "deny" }

[dependencies]
all = "1"
warnings = "allow"
foo = { version = "1", features = ["a", "b"], default-features = false }
"#;
        assert!(
            manifest_lines(text).is_empty(),
            "{:?}",
            manifest_suppressions(text)
        );
    }

    #[test]
    fn an_empty_manifest_has_no_findings() {
        assert!(manifest_lines("").is_empty(), "nothing to find in nothing");
    }

    fn feature_lines(text: &str, crate_name: &str) -> Vec<usize> {
        negative_control_enabling(text, crate_name, NEGATIVE_CONTROL_CRATES)
            .iter()
            .map(|hit| hit.line)
            .collect()
    }

    #[test]
    fn only_a_listed_manifest_may_define_the_negative_control_feature() {
        let defined = "[features]\nlint-negative-controls = [\"dep:argon2\"]\n\n[[example]]\nname = \"x\"\nrequired-features = [\"lint-negative-controls\"]\n";
        assert!(
            feature_lines(defined, "pigeon-crypto").is_empty(),
            "the definition"
        );
        for other in [
            "pigeon-core",
            "pigeon-cli",
            "pigeon-sdk-node",
            "(workspace)",
        ] {
            assert_eq!(feature_lines(defined, other), vec![2, 6], "{other}");
        }
    }

    #[test]
    fn the_node_manifest_may_define_the_feature_only_as_an_empty_list() {
        let allowed = "[features]\nlint-negative-controls = []\n\n[[example]]\nname = \"x\"\nrequired-features = [\"lint-negative-controls\"]\n";
        assert!(feature_lines(allowed, "pigeon-node").is_empty(), "the pass");
        let spaced = "[features]\nlint-negative-controls = [ ]  # nothing\n";
        assert!(feature_lines(spaced, "pigeon-node").is_empty(), "spaced");
        for (text, line) in [
            (
                "[features]\nlint-negative-controls = [\"pigeon-crypto/lint-negative-controls\"]\n",
                2,
            ),
            ("[features]\nlint-negative-controls = [\"dep:argon2\"]\n", 2),
            ("[features]\nlint-negative-controls = [\n]\n", 2),
            (
                "[features]\nlint-negative-controls = [\n  \"pigeon-crypto/test-support\",\n]\n",
                2,
            ),
            ("[features]\nlint-negative-controls = true\n", 2),
            ("[features]\nlint-negative-controls\n", 2),
        ] {
            assert_eq!(feature_lines(text, "pigeon-node"), vec![line], "{text}");
        }
    }

    #[test]
    fn enabling_the_negative_control_feature_anywhere_else_is_a_finding() {
        for (text, line) in [
            (
                "[dependencies]\npigeon-crypto = { path = \"../crypto\", features = [\"lint-negative-controls\"] }\n",
                2,
            ),
            ("[features]\ndefault = [\"lint-negative-controls\"]\n", 2),
            (
                "[features]\ndefault = [\n  \"lint-negative-controls\",\n]\n",
                3,
            ),
            (
                "[features]\nall = [\"pigeon-crypto/lint-negative-controls\"]\n",
                2,
            ),
            ("[package.metadata.x]\nf = \"lint-negative-controls\"\n", 2),
            (
                "[features]\nlint-negative-controls = []\nextra = [\"lint-negative-controls\"]\n",
                3,
            ),
            (
                "[[test]]\nname = \"t\"\nrequired-features = [\"lint-negative-controls\"]\n",
                3,
            ),
        ] {
            assert_eq!(feature_lines(text, "pigeon-crypto"), vec![line], "{text}");
            assert_eq!(feature_lines(text, "pigeon-node"), vec![line], "{text}");
        }
    }

    #[test]
    fn a_crate_outside_the_list_cannot_enable_the_feature_of_the_node() {
        for (text, line) in [
            (
                "[dependencies]\npigeon-node = { path = \"../node\", features = [\"lint-negative-controls\"] }\n",
                2,
            ),
            (
                "[features]\nfixture = [\"pigeon-node/lint-negative-controls\"]\n",
                2,
            ),
            ("[features]\nlint-negative-controls = []\n", 2),
        ] {
            for outside in ["pigeon-core", "pigeon-cli", "pigeon-sdk-node"] {
                assert_eq!(
                    feature_lines(text, outside),
                    vec![line],
                    "{outside}: {text}"
                );
            }
        }
    }

    #[test]
    fn the_list_of_negative_control_crates_is_exactly_crypto_libp2p_client_and_node() {
        assert_eq!(
            NEGATIVE_CONTROL_CRATES,
            ["pigeon-crypto", "pigeon-libp2p-client", "pigeon-node"],
            "a fourth crate is a reviewed change of the closed list"
        );
    }
}
