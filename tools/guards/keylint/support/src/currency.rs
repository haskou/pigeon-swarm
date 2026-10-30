// SPDX-License-Identifier: AGPL-3.0-only
//! Currency of the key-type list (SL-PS799 holder, KEY TYPES): the key rows of `clippy.toml` plus a
//! reviewed closed exclusion list must equal the set of public types that the key modules of
//! `libsignal-core` and `libsignal-protocol` define at the locked revision, read from their rustdoc
//! JSON. A new public type in those modules, a removed or renamed key type, and a libsignal bump
//! without a reviewed regeneration of the exclusion file (its stamp is the locked revision) all fail.

use crate::rows::KeyPath;
use serde_json::Value;
use std::collections::BTreeSet;
use thiserror::Error;
use toml::{Table, Value as TomlValue};

/// The reviewed file that closes the list: the revision it was reviewed against, the modules whose
/// public types it covers, and the types in them that are not key types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusions {
    /// The libsignal revision (git commit) the list was reviewed for.
    pub libsignal_rev: String,
    /// Module paths (`libsignal_core::curve`) whose public types must all be classified.
    pub modules: Vec<String>,
    /// Types of those modules that are not key types, as full defining paths.
    pub excluded: BTreeSet<String>,
}

/// Why the currency check failed or could not run.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CurrencyError {
    /// An input file is malformed.
    #[error("{0}")]
    Input(String),
    /// The reviewed stamp and the lockfile disagree on the libsignal revision.
    #[error(
        "exclusion file is stamped for libsignal {stamp} but Cargo.lock pins {locked}: regenerate and review the list"
    )]
    Stamp {
        /// Revision in the exclusion file.
        stamp: String,
        /// Revision in `Cargo.lock`.
        locked: String,
    },
    /// The classification is not exact: the lines name each unclassified or stale entry.
    #[error("key-type list is out of date:\n{}", .0.join("\n"))]
    Mismatch(Vec<String>),
}

impl Exclusions {
    /// Parses the exclusion file.
    ///
    /// # Errors
    /// Malformed TOML, a missing key, a wrong type, or a repeated entry.
    pub fn parse(text: &str) -> Result<Self, CurrencyError> {
        let bad = |message: &str| CurrencyError::Input(format!("exclusion file: {message}"));
        let document: Table = text
            .parse()
            .map_err(|error: toml::de::Error| bad(error.message()))?;
        let strings = |key: &str| -> Result<Vec<String>, CurrencyError> {
            let array = document
                .get(key)
                .and_then(TomlValue::as_array)
                .ok_or_else(|| bad(&format!("missing array `{key}`")))?;
            array
                .iter()
                .map(|entry| {
                    entry
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| bad(&format!("`{key}` holds a non-string")))
                })
                .collect()
        };
        let libsignal_rev = document
            .get("libsignal-rev")
            .and_then(TomlValue::as_str)
            .ok_or_else(|| bad("missing string `libsignal-rev`"))?
            .to_owned();
        let modules = strings("modules")?;
        let excluded_list = strings("excluded")?;
        let excluded: BTreeSet<String> = excluded_list.iter().cloned().collect();
        if excluded.len() != excluded_list.len() {
            return Err(bad("`excluded` lists a type twice"));
        }
        if modules.is_empty() {
            return Err(bad("`modules` is empty"));
        }
        Ok(Self {
            libsignal_rev,
            modules,
            excluded,
        })
    }
}

/// The revision of the libsignal packages in a `Cargo.lock` text: every `libsignal-*` package from the
/// libsignal git repository must carry the same one.
///
/// # Errors
/// Malformed lockfile, no libsignal package, or two revisions.
pub fn locked_revision(lock: &str) -> Result<String, CurrencyError> {
    let bad = |message: String| CurrencyError::Input(format!("Cargo.lock: {message}"));
    let document: Table = lock
        .parse()
        .map_err(|error: toml::de::Error| bad(error.message().to_owned()))?;
    let packages = document
        .get("package")
        .and_then(TomlValue::as_array)
        .ok_or_else(|| bad("no [[package]] table".to_owned()))?;
    let mut revisions = BTreeSet::new();
    for package in packages {
        let source = package
            .get("source")
            .and_then(TomlValue::as_str)
            .unwrap_or("");
        if source.starts_with("git+https://github.com/signalapp/libsignal") {
            let revision = source.rsplit('#').next().unwrap_or("");
            revisions.insert(revision.to_owned());
        }
    }
    let mut found = revisions.into_iter();
    match (found.next(), found.next()) {
        (Some(revision), None) => Ok(revision),
        (None, _) => Err(bad("no libsignal package".to_owned())),
        (Some(first), Some(second)) => Err(bad(format!(
            "libsignal packages at two revisions ({first}, {second})"
        ))),
    }
}

/// The public types (structs, enums, unions, type aliases) that one crate's rustdoc JSON defines in
/// the listed modules, as full defining paths (`libsignal_core::curve::PublicKey`).
///
/// # Errors
/// The JSON is not rustdoc output.
pub fn public_types(
    rustdoc_json: &str,
    modules: &[String],
) -> Result<BTreeSet<String>, CurrencyError> {
    let bad = |message: &str| CurrencyError::Input(format!("rustdoc JSON: {message}"));
    let document: Value =
        serde_json::from_str(rustdoc_json).map_err(|error| bad(&error.to_string()))?;
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("no `paths` object"))?;
    let index = document
        .get("index")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("no `index` object"))?;
    let mut types = BTreeSet::new();
    for (identifier, summary) in paths {
        if summary.get("crate_id").and_then(Value::as_u64) != Some(0) {
            continue;
        }
        let kind = summary
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("a path has no kind"))?;
        if !matches!(kind, "struct" | "enum" | "union" | "type_alias") {
            continue;
        }
        let segments: Vec<&str> = summary
            .get("path")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("a path has no segments"))?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let full = segments.join("::");
        let in_scope = modules
            .iter()
            .any(|module| full.starts_with(&format!("{module}::")));
        let public = index
            .get(identifier)
            .and_then(|item| item.get("visibility"))
            .and_then(Value::as_str)
            == Some("public");
        if in_scope && public {
            types.insert(full);
        }
    }
    Ok(types)
}

/// Checks that `key_paths` (as written in `clippy.toml`, possibly re-export paths) together with the
/// reviewed exclusions classify exactly `documented` (the defining paths found in rustdoc JSON).
///
/// A key row matches a documented type by crate and final name within the covered modules: the row
/// `libsignal_protocol::IdentityKey` is the re-export of `libsignal_protocol::identity_key::IdentityKey`.
///
/// # Errors
/// [`CurrencyError::Stamp`] when the stamp differs from the lock, [`CurrencyError::Mismatch`] when a
/// documented type is unclassified, a row names no documented type, or an exclusion is stale or also a key.
pub fn check(
    key_paths: &[KeyPath],
    exclusions: &Exclusions,
    documented: &BTreeSet<String>,
    locked_rev: &str,
) -> Result<(), CurrencyError> {
    if exclusions.libsignal_rev != locked_rev {
        return Err(CurrencyError::Stamp {
            stamp: exclusions.libsignal_rev.clone(),
            locked: locked_rev.to_owned(),
        });
    }
    let mut lines = Vec::new();
    let mut keys_found: BTreeSet<&String> = BTreeSet::new();
    for path in key_paths {
        let (crate_name, name) = (&path.0[0], path.0.last().map_or("", String::as_str));
        let matches: Vec<&String> = documented
            .iter()
            .filter(|full| {
                full.starts_with(&format!("{crate_name}::"))
                    && full.rsplit("::").next() == Some(name)
            })
            .collect();
        match matches.as_slice() {
            [] => lines.push(format!(
                "key row `{}` names no public type of the covered modules",
                path.display()
            )),
            [only] => {
                keys_found.insert(only);
            }
            several => lines.push(format!(
                "key row `{}` is ambiguous: {}",
                path.display(),
                several
                    .iter()
                    .map(|path| path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    for full in documented {
        let key = keys_found.contains(full);
        let excluded = exclusions.excluded.contains(full);
        if key && excluded {
            lines.push(format!("`{full}` is both a key row and excluded"));
        } else if !key && !excluded {
            lines.push(format!(
                "`{full}` is a public type of a key module that is neither a key row nor excluded"
            ));
        }
    }
    for stale in exclusions.excluded.difference(documented) {
        lines.push(format!(
            "excluded `{stale}` is not a public type of the covered modules any more"
        ));
    }
    if lines.is_empty() {
        Ok(())
    } else {
        Err(CurrencyError::Mismatch(lines))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXCLUSIONS: &str = r#"
libsignal-rev = "abc"
modules = ["libsignal_core::curve", "libsignal_protocol::identity_key"]
excluded = ["libsignal_core::curve::KeyType"]
"#;

    fn doc(items: &[(&str, &str, &str, bool)]) -> String {
        let mut paths = serde_json::Map::new();
        let mut index = serde_json::Map::new();
        for (position, (crate_id, path, kind, public)) in items.iter().enumerate() {
            let id = position.to_string();
            let segments: Vec<&str> = path.split("::").collect();
            let crate_number: u64 = crate_id.parse().expect("crate id");
            paths.insert(
                id.clone(),
                serde_json::json!({"crate_id": crate_number, "path": segments, "kind": kind}),
            );
            index.insert(
                id,
                serde_json::json!({"visibility": if *public { "public" } else { "crate" }}),
            );
        }
        serde_json::json!({"paths": paths, "index": index}).to_string()
    }

    fn modules() -> Vec<String> {
        vec![
            "libsignal_core::curve".to_owned(),
            "libsignal_protocol::identity_key".to_owned(),
        ]
    }

    fn rows(paths: &[&str]) -> Vec<KeyPath> {
        paths
            .iter()
            .map(|path| KeyPath(path.split("::").map(str::to_owned).collect()))
            .collect()
    }

    fn documented(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn public_types_of_the_covered_modules_are_listed_by_defining_path() {
        let json = doc(&[
            ("0", "libsignal_core::curve::PublicKey", "struct", true),
            ("0", "libsignal_core::curve::KeyType", "enum", true),
            ("0", "libsignal_core::curve::helper", "function", true),
            ("0", "libsignal_core::curve::Hidden", "struct", false),
            ("0", "libsignal_core::other::Thing", "struct", true),
            ("1", "std::vec::Vec", "struct", true),
        ]);
        let found = public_types(&json, &modules()).expect("rustdoc json");
        assert_eq!(
            found,
            documented(&[
                "libsignal_core::curve::PublicKey",
                "libsignal_core::curve::KeyType"
            ])
        );
    }

    #[test]
    fn rustdoc_json_without_paths_is_refused() {
        assert!(public_types("{}", &modules()).is_err());
        assert!(public_types("nope", &modules()).is_err());
    }

    #[test]
    fn a_classified_set_passes_and_a_reexport_row_matches_its_definition() {
        let all = documented(&[
            "libsignal_core::curve::PublicKey",
            "libsignal_core::curve::KeyType",
            "libsignal_protocol::identity_key::IdentityKey",
        ]);
        let keys = rows(&[
            "libsignal_core::curve::PublicKey",
            "libsignal_protocol::IdentityKey",
        ]);
        let exclusions = Exclusions::parse(EXCLUSIONS).expect("exclusions");
        assert_eq!(check(&keys, &exclusions, &all, "abc"), Ok(()));
    }

    #[test]
    fn a_new_public_type_that_nobody_classified_fails() {
        let all = documented(&[
            "libsignal_core::curve::PublicKey",
            "libsignal_core::curve::KeyType",
            "libsignal_core::curve::Fresh",
        ]);
        let keys = rows(&["libsignal_core::curve::PublicKey"]);
        let exclusions = Exclusions::parse(EXCLUSIONS).expect("exclusions");
        let Err(CurrencyError::Mismatch(lines)) = check(&keys, &exclusions, &all, "abc") else {
            panic!("expected a mismatch")
        };
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("curve::Fresh"));
    }

    #[test]
    fn a_key_row_that_names_nothing_fails() {
        let all = documented(&["libsignal_core::curve::KeyType"]);
        let keys = rows(&["libsignal_core::curve::PublicKey"]);
        let exclusions = Exclusions::parse(EXCLUSIONS).expect("exclusions");
        let Err(CurrencyError::Mismatch(lines)) = check(&keys, &exclusions, &all, "abc") else {
            panic!("expected a mismatch")
        };
        assert!(lines[0].contains("names no public type"));
    }

    #[test]
    fn a_stale_exclusion_fails() {
        let all = documented(&["libsignal_core::curve::PublicKey"]);
        let keys = rows(&["libsignal_core::curve::PublicKey"]);
        let exclusions = Exclusions::parse(EXCLUSIONS).expect("exclusions");
        let Err(CurrencyError::Mismatch(lines)) = check(&keys, &exclusions, &all, "abc") else {
            panic!("expected a mismatch")
        };
        assert!(lines[0].contains("not a public type"));
    }

    #[test]
    fn a_type_that_is_both_key_and_excluded_fails() {
        let all = documented(&["libsignal_core::curve::KeyType"]);
        let keys = rows(&["libsignal_core::curve::KeyType"]);
        let exclusions = Exclusions::parse(EXCLUSIONS).expect("exclusions");
        assert!(matches!(
            check(&keys, &exclusions, &all, "abc"),
            Err(CurrencyError::Mismatch(_))
        ));
    }

    #[test]
    fn a_libsignal_bump_without_a_regenerated_stamp_fails() {
        let all = documented(&[
            "libsignal_core::curve::PublicKey",
            "libsignal_core::curve::KeyType",
        ]);
        let keys = rows(&["libsignal_core::curve::PublicKey"]);
        let exclusions = Exclusions::parse(EXCLUSIONS).expect("exclusions");
        assert!(matches!(
            check(&keys, &exclusions, &all, "def"),
            Err(CurrencyError::Stamp { .. })
        ));
    }

    #[test]
    fn exclusion_files_with_missing_or_repeated_entries_are_refused() {
        assert!(Exclusions::parse("modules = [\"a::b\"]\nexcluded = []").is_err());
        assert!(Exclusions::parse("libsignal-rev = \"a\"\nmodules = []\nexcluded = []").is_err());
        assert!(
            Exclusions::parse(
                "libsignal-rev = \"a\"\nmodules = [\"a::b\"]\nexcluded = [\"x\", \"x\"]"
            )
            .is_err()
        );
        assert!(
            Exclusions::parse("libsignal-rev = \"a\"\nmodules = [\"a::b\"]\nexcluded = [3]")
                .is_err()
        );
    }

    #[test]
    fn the_locked_revision_is_the_one_of_the_libsignal_packages() {
        let lock = "[[package]]\nname = \"a\"\nsource = \"git+https://github.com/signalapp/libsignal?rev=r1#r1\"\n\n[[package]]\nname = \"b\"\nsource = \"git+https://github.com/signalapp/libsignal?rev=r1#r1\"\n\n[[package]]\nname = \"c\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(locked_revision(lock).as_deref(), Ok("r1"));
    }

    #[test]
    fn two_libsignal_revisions_or_none_are_refused() {
        let two = "[[package]]\nname = \"a\"\nsource = \"git+https://github.com/signalapp/libsignal?rev=r1#r1\"\n\n[[package]]\nname = \"b\"\nsource = \"git+https://github.com/signalapp/libsignal?rev=r2#r2\"\n";
        assert!(locked_revision(two).is_err());
        assert!(locked_revision("[[package]]\nname = \"c\"\nsource = \"registry+x\"\n").is_err());
    }
}
