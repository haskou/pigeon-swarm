// SPDX-License-Identifier: AGPL-3.0-only
//! Path decisions of the lint, kept free of the compiler so they have unit tests: whether a source
//! file lies inside the key adapter directory, and the entry file of a unit relative to its package.

use std::path::{Component, Path, PathBuf};

/// Makes `path` absolute against `base` and removes `.` and `..` components without touching the file
/// system. A `..` that would climb above the root stays at the root, so no path escapes by climbing.
#[must_use]
pub fn normalize(path: &Path, base: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut result = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other.as_os_str()),
        }
    }
    result
}

/// The Cargo package that owns the key adapter (ADR 0004: `crates/crypto`).
pub const ADAPTER_PACKAGE: &str = "pigeon-crypto";

/// The entry of the adapter unit, relative to its package: the library root (a normal build or `--test`).
pub const ADAPTER_ENTRY: &str = "src/lib.rs";

/// The library root of the adapter package, relative to the repository root. The adapter folder is the
/// `keys` folder next to it (PS-785 A2).
pub const ADAPTER_ROOT_FILE: &str = "crates/crypto/src/lib.rs";

/// What the driver learned about the unit it compiles.
pub struct UnitFacts<'a> {
    /// The Cargo package (`CARGO_PKG_NAME`).
    pub package: &'a str,
    /// The entry file relative to the package folder.
    pub entry: &'a str,
    /// The root source file as cargo passed it.
    pub input: &'a Path,
}

/// True only for the library of the adapter package at its place in the repository: the package is
/// [`ADAPTER_PACKAGE`], the entry is [`ADAPTER_ENTRY`], and the root file is `root`/[`ADAPTER_ROOT_FILE`].
/// Every other unit is outside, whatever its crate name or its folders are called: a test, example or
/// bench named like the library, or another package with a `keys` folder, must not be taken for the
/// adapter (SL-PS796 round 2, finding 1).
#[must_use]
pub fn is_adapter_unit(unit: &UnitFacts<'_>, base: &Path, root: &Path) -> bool {
    unit.package == ADAPTER_PACKAGE
        && unit.entry == ADAPTER_ENTRY
        && normalize(unit.input, base) == normalize(&root.join(ADAPTER_ROOT_FILE), base)
}

/// The adapter folder (`keys` next to the library root), normalized against `base`.
#[must_use]
pub fn adapter_directory(module: &str, base: &Path, root: &Path) -> PathBuf {
    normalize(&root.join(ADAPTER_ROOT_FILE), base).with_file_name(module)
}

/// True when `file` lies inside `keys_directory` after both are normalized against `base`.
///
/// Only whole directory components count: `src/keys_extra/a.rs` is not inside `src/keys`. The
/// directory itself is not a file inside it.
#[must_use]
pub fn file_is_inside(file: &Path, keys_directory: &Path, base: &Path) -> bool {
    let file = normalize(file, base);
    let directory = normalize(keys_directory, base);
    file != directory && file.starts_with(&directory)
}

/// The entry file of a unit as a package-relative string with `/` separators, or `None` when the file
/// is not under the manifest directory.
#[must_use]
pub fn unit_entry(manifest_directory: &Path, base: &Path, input: &Path) -> Option<String> {
    let input = normalize(input, base);
    let manifest_directory = normalize(manifest_directory, base);
    let relative = input.strip_prefix(&manifest_directory).ok()?;
    let parts: Vec<String> = relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "/w";

    fn inside(file: &str) -> bool {
        file_is_inside(
            Path::new(file),
            Path::new("crates/crypto/src/keys"),
            Path::new(BASE),
        )
    }

    #[test]
    fn a_file_below_the_adapter_directory_is_inside() {
        assert!(inside("crates/crypto/src/keys/curve.rs"));
        assert!(inside("/w/crates/crypto/src/keys/deep/er/test_support.rs"));
    }

    #[test]
    fn a_file_beside_or_above_the_adapter_directory_is_outside() {
        assert!(!inside("crates/crypto/src/lib.rs"));
        assert!(!inside("crates/crypto/src/keys.rs"));
        assert!(!inside("crates/crypto/src/keys"));
    }

    #[test]
    fn a_sibling_directory_with_the_same_prefix_is_outside() {
        assert!(!inside("crates/crypto/src/keys_extra/a.rs"));
        assert!(!inside("crates/crypto/src/keysight/a.rs"));
    }

    #[test]
    fn a_path_that_climbs_out_of_the_adapter_directory_is_outside() {
        assert!(!inside("crates/crypto/src/keys/../outside.rs"));
        assert!(!inside("crates/crypto/src/keys/../../tests/outside.rs"));
    }

    #[test]
    fn a_climbing_path_that_returns_inside_is_inside() {
        assert!(inside("crates/crypto/src/keys/a/../curve.rs"));
    }

    #[test]
    fn climbing_above_the_root_stays_at_the_root() {
        assert_eq!(
            normalize(Path::new("../../../x"), Path::new("/w")),
            PathBuf::from("/x")
        );
    }

    const ROOT: &str = "/w";

    fn is_adapter(package: &str, entry: &str, input: &str, root: &str) -> bool {
        is_adapter_unit(
            &UnitFacts {
                package,
                entry,
                input: Path::new(input),
            },
            Path::new(BASE),
            Path::new(root),
        )
    }

    #[test]
    fn the_library_of_the_adapter_package_at_its_place_is_the_adapter() {
        assert!(is_adapter(
            "pigeon-crypto",
            "src/lib.rs",
            "crates/crypto/src/lib.rs",
            ROOT
        ));
        assert!(is_adapter(
            "pigeon-crypto",
            "src/lib.rs",
            "/w/crates/crypto/src/lib.rs",
            ROOT
        ));
    }

    #[test]
    fn another_package_at_the_adapter_place_is_outside() {
        assert!(!is_adapter(
            "pigeon-impostor",
            "src/lib.rs",
            "crates/crypto/src/lib.rs",
            ROOT
        ));
    }

    #[test]
    fn another_entry_of_the_adapter_package_is_outside() {
        assert!(!is_adapter(
            "pigeon-crypto",
            "src/shadow.rs",
            "crates/crypto/src/lib.rs",
            ROOT
        ));
        assert!(!is_adapter(
            "pigeon-crypto",
            "tests/pigeon_crypto.rs",
            "crates/crypto/src/lib.rs",
            ROOT
        ));
    }

    #[test]
    fn the_adapter_package_at_another_place_is_outside() {
        assert!(!is_adapter(
            "pigeon-crypto",
            "src/lib.rs",
            "crates/impostor/src/lib.rs",
            ROOT
        ));
        assert!(!is_adapter(
            "pigeon-crypto",
            "src/lib.rs",
            "crates/crypto/src/lib.rs",
            "/elsewhere"
        ));
        assert!(!is_adapter(
            "pigeon-crypto",
            "src/lib.rs",
            "crates/crypto/tests/../../impostor/src/lib.rs",
            ROOT
        ));
    }

    #[test]
    fn the_adapter_folder_is_the_keys_folder_next_to_the_library_root() {
        assert_eq!(
            adapter_directory("keys", Path::new(BASE), Path::new(ROOT)),
            PathBuf::from("/w/crates/crypto/src/keys")
        );
    }

    #[test]
    fn a_unit_entry_is_relative_to_its_package() {
        let manifest = Path::new("/w/crates/crypto");
        let entry = unit_entry(
            manifest,
            Path::new(BASE),
            Path::new("crates/crypto/tests/it.rs"),
        );
        assert_eq!(entry.as_deref(), Some("tests/it.rs"));
    }

    #[test]
    fn an_entry_outside_the_package_has_no_relative_name() {
        let manifest = Path::new("/w/crates/crypto");
        assert_eq!(
            unit_entry(
                manifest,
                Path::new(BASE),
                Path::new("crates/core/src/lib.rs")
            ),
            None
        );
    }
}
