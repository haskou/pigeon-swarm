// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed macro crates: the rows of `[bans] allow` in the root `deny.toml` whose `reason` starts
//! with `reviewed:` (what the macros convert, where the output goes). A row marked `listed-only:` or
//! with no reason is in the closed package list but reviewed for nothing, so a macro of it that expands in
//! the key adapter is refused. `just census` holds the two kinds of text against the packages that
//! export a macro, and judges the macros that members can invoke; this module reads them for the
//! adapter check of the driver.

use std::collections::BTreeSet;
use std::path::Path;
use toml::{Table, Value};

/// The start of the `reason` of a reviewed row.
pub const REVIEWED_PREFIX: &str = "reviewed:";

/// Packages that no review can clear: an identifier joiner can spell a `cfg` atom from pieces that no text
/// names, and a toolchain discriminator expands differently on the lint nightly and the product stable. A
/// reviewed row for one of them is an error. Twin of `FORBIDDEN_PACKAGES` in
/// `tools/guards/src/clippycfg/locks.rs` and of the census (`tools/guards/key-bans/census.sh`), which holds
/// the same three names against the rows.
pub const NEVER_REVIEWED: [&str; 3] = ["paste", "pastey", "rustversion"];

/// The `(name, version)` of every row of `[bans] allow` that carries reviewed text; the version has
/// its `=` removed.
///
/// # Errors
/// The text is not TOML, has no `[bans] allow` list, or a reviewed row has no name or no `=x.y.z`
/// version (a member row, which has none, is never reviewed text), or a reviewed row names a package of
/// [`NEVER_REVIEWED`].
pub fn reviewed_packages(deny: &str) -> Result<BTreeSet<(String, String)>, String> {
    let table: Table = deny
        .parse()
        .map_err(|error| format!("deny.toml: {error}"))?;
    let rows = table
        .get("bans")
        .and_then(|bans| bans.get("allow"))
        .and_then(Value::as_array)
        .ok_or("deny.toml has no [bans] allow list")?;
    let mut reviewed = BTreeSet::new();
    for row in rows {
        let reason = row
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !reason.starts_with(REVIEWED_PREFIX) {
            continue;
        }
        let name = row.get("name").and_then(Value::as_str);
        let version = row
            .get("version")
            .and_then(Value::as_str)
            .and_then(|version| version.strip_prefix('='));
        let (Some(name), Some(version)) = (name, version) else {
            return Err(format!(
                "a reviewed row has no name or no =x.y.z version: {row}"
            ));
        };
        if NEVER_REVIEWED.contains(&name) {
            return Err(format!(
                "`{name}` has a reviewed row, and no review clears it: replace the dependency"
            ));
        }
        reviewed.insert((name.to_owned(), version.to_owned()));
    }
    Ok(reviewed)
}

/// True when `text` is `major.minor.patch` followed by nothing or by a `-pre` or `+build` part.
fn is_version(text: &str) -> bool {
    let core = text.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Splits the folder name of a registry package (`serde_derive-1.0.228`) into its name and version.
#[must_use]
pub fn split_package_folder(folder: &str) -> Option<(String, String)> {
    folder
        .match_indices('-')
        .map(|(index, _)| index)
        .find(|&index| is_version(&folder[index + 1..]))
        .map(|index| (folder[..index].to_owned(), folder[index + 1..].to_owned()))
}

/// The package that `source_file` belongs to when it lies in a crates.io source folder of the cargo
/// home (`<home>/registry/src/<index>/<name>-<version>/...`), else `None`: a path, git, patched or
/// generated definition has no such place.
#[must_use]
pub fn registry_package(source_file: &Path, cargo_home: &Path) -> Option<(String, String)> {
    let below = source_file
        .strip_prefix(cargo_home.join("registry").join("src"))
        .ok()?;
    let mut parts = below.components();
    parts.next()?;
    split_package_folder(parts.next()?.as_os_str().to_str()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DENY: &str = r#"
[bans]
allow = [
    { name = "pigeon-core" },
    { name = "async-trait", version = "=0.1.92", reason = "reviewed: rewrites async fns" },
    { name = "paste", version = "=1.0.15", reason = "listed-only: exports macro_rules paste" },
    { name = "plain", version = "=1.0.0" },
]
"#;

    #[test]
    fn only_rows_with_reviewed_text_are_reviewed() {
        let rows = reviewed_packages(DENY).expect("rows");
        assert_eq!(
            rows.into_iter().collect::<Vec<_>>(),
            [("async-trait".to_owned(), "0.1.92".to_owned())]
        );
    }

    #[test]
    fn a_reviewed_row_without_a_pinned_version_is_refused() {
        let text = "[bans]\nallow = [{ name = \"x\", reason = \"reviewed: y\" }]\n";
        assert!(reviewed_packages(text).is_err());
        let text =
            "[bans]\nallow = [{ name = \"x\", version = \"1.0.0\", reason = \"reviewed: y\" }]\n";
        assert!(reviewed_packages(text).is_err());
    }

    #[test]
    fn a_reviewed_row_for_a_joiner_or_a_discriminator_is_refused() {
        for name in NEVER_REVIEWED {
            let text = format!(
                "[bans]\nallow = [{{ name = \"{name}\", version = \"=1.0.0\", reason = \"reviewed: y\" }}]\n"
            );
            let error = reviewed_packages(&text).expect_err(name);
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn a_missing_list_or_bad_toml_is_an_error() {
        assert!(reviewed_packages("[bans]\n").is_err());
        assert!(reviewed_packages("not toml [").is_err());
    }

    #[test]
    fn package_folders_split_at_the_version() {
        let split =
            |text| split_package_folder(text).map(|(name, version)| format!("{name} {version}"));
        assert_eq!(
            split("async-trait-0.1.92").as_deref(),
            Some("async-trait 0.1.92")
        );
        assert_eq!(
            split("serde_derive-1.0.228").as_deref(),
            Some("serde_derive 1.0.228")
        );
        assert_eq!(
            split("foo-2d-1.2.3-rc.1").as_deref(),
            Some("foo-2d 1.2.3-rc.1")
        );
        assert_eq!(split("nodash"), None);
        assert_eq!(split("name-1.2"), None);
    }

    #[test]
    fn only_a_crates_io_source_folder_names_a_package() {
        let home = Path::new("/usr/local/cargo");
        let package = |file: &str| registry_package(Path::new(file), home);
        assert_eq!(
            package("/usr/local/cargo/registry/src/index.crates.io-1/paste-1.0.15/src/lib.rs"),
            Some(("paste".to_owned(), "1.0.15".to_owned()))
        );
        assert_eq!(package("/w/crates/macros/src/lib.rs"), None);
        assert_eq!(
            package("/usr/local/cargo/git/checkouts/x/abc/paste-1.0.15/src/lib.rs"),
            None
        );
        assert_eq!(
            package("/usr/local/cargo/registry/src/index.crates.io-1"),
            None
        );
    }
}
