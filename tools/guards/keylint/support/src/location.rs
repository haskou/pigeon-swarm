// SPDX-License-Identifier: AGPL-3.0-only
//! Path decisions of the lint, kept free of the compiler so they have unit tests: the normal form of a
//! path, and the entry file of a unit relative to its package.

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

    #[test]
    fn a_relative_path_is_joined_to_the_base_and_its_dots_are_removed() {
        assert_eq!(
            normalize(Path::new("crates/./a/../b.rs"), Path::new(BASE)),
            PathBuf::from("/w/crates/b.rs")
        );
        assert_eq!(
            normalize(Path::new("/v/./c/d/../e.rs"), Path::new(BASE)),
            PathBuf::from("/v/c/e.rs")
        );
    }

    #[test]
    fn climbing_above_the_root_stays_at_the_root() {
        assert_eq!(
            normalize(Path::new("../../../x"), Path::new("/w")),
            PathBuf::from("/x")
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
