// SPDX-License-Identifier: AGPL-3.0-only
//! Which macro-defining crates may expand inside the key adapter, decided by where the crate comes from
//! and never by what it is called (PS-796 criterion 11, SL-PS785-rescope).
//!
//! The standard library is trusted by the sysroot it is read from (the driver checks that, it needs the
//! compiler). A registry crate is trusted when it is on the reviewed list in `trusted-macro-crates.toml`,
//! the source file that defines the macro lies in the locked release below the cargo registry
//! (`<cargo home>/registry/src/<index>/<package>-<version>/`), and the root `Cargo.lock` has exactly that
//! package and version from a `registry+` source. A path dependency, a `[patch]`, a vendored copy or a
//! renamed crate lies elsewhere or is not in the lock as a registry package, so none of them passes.

use serde::Deserialize;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// The reviewed list, compiled into the driver and the checks so the two cannot disagree.
pub const TRUSTED_LIST: &str = include_str!("../../trusted-macro-crates.toml");

/// Why the trust inputs could not be read or a macro is not trusted.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustError {
    /// The reviewed list is not valid or is empty.
    #[error("trusted-macro-crates.toml: {0}")]
    List(String),
    /// `Cargo.lock` is not valid.
    #[error("Cargo.lock: {0}")]
    Lock(String),
    /// Neither `CARGO_HOME` nor `HOME` is known, so the registry cannot be located.
    #[error("neither CARGO_HOME nor HOME is set, so the cargo registry cannot be located")]
    NoCargoHome,
    /// The macro's source file is not in a trusted place.
    #[error("{0}")]
    NotTrusted(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    registry: Vec<ListEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListEntry {
    package: String,
    reason: String,
}

/// The reviewed registry packages, by Cargo package name.
///
/// # Errors
/// The text is not the expected TOML, is empty, repeats a package or has an entry without a reason.
pub fn parse_list(text: &str) -> Result<Vec<String>, TrustError> {
    let file: ListFile =
        toml::from_str(text).map_err(|error| TrustError::List(error.to_string()))?;
    if file.registry.is_empty() {
        return Err(TrustError::List("no registry package listed".to_owned()));
    }
    let mut packages: Vec<String> = Vec::new();
    for entry in file.registry {
        if entry.package.is_empty() || entry.reason.trim().is_empty() {
            return Err(TrustError::List(
                "an entry has no package or no reason".to_owned(),
            ));
        }
        if packages.contains(&entry.package) {
            return Err(TrustError::List(format!(
                "package `{}` is listed twice",
                entry.package
            )));
        }
        packages.push(entry.package);
    }
    Ok(packages)
}

/// The library (crate) name Cargo gives a package: hyphens become underscores.
#[must_use]
pub fn library_name(package: &str) -> String {
    package.replace('-', "_")
}

/// One package of `Cargo.lock` that comes from a registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedRegistryPackage {
    /// Package name.
    pub name: String,
    /// Locked version.
    pub version: String,
}

/// The packages of a `Cargo.lock` text whose `source` starts with `registry+` (or `sparse+`).
///
/// # Errors
/// The text is not valid TOML or a package lacks a name or a version.
pub fn locked_registry_packages(lock: &str) -> Result<Vec<LockedRegistryPackage>, TrustError> {
    let document: toml::Table = lock
        .parse()
        .map_err(|error: toml::de::Error| TrustError::Lock(error.message().to_owned()))?;
    let packages = document
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| TrustError::Lock("no [[package]] entries".to_owned()))?;
    let mut found = Vec::new();
    for package in packages {
        let text = |key: &str| package.get(key).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (text("name"), text("version")) else {
            return Err(TrustError::Lock(
                "a package has no name or version".to_owned(),
            ));
        };
        if text("source")
            .is_some_and(|source| source.starts_with("registry+") || source.starts_with("sparse+"))
        {
            found.push(LockedRegistryPackage {
                name: name.to_owned(),
                version: version.to_owned(),
            });
        }
    }
    Ok(found)
}

/// Reads the root `Cargo.lock` of the repository being analysed.
///
/// # Errors
/// The file is missing, unreadable or not a lockfile: nothing could then be trusted.
pub fn read_lock(root: &Path) -> Result<Vec<LockedRegistryPackage>, TrustError> {
    let path = root.join("Cargo.lock");
    let text = std::fs::read_to_string(&path)
        .map_err(|error| TrustError::Lock(format!("cannot read {}: {error}", path.display())))?;
    locked_registry_packages(&text)
}

/// The cargo home: `CARGO_HOME`, else `$HOME/.cargo`.
///
/// # Errors
/// Neither variable is set (or the set one is empty).
pub fn cargo_home(cargo_home: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf, TrustError> {
    match (
        cargo_home.filter(|v| !v.is_empty()),
        home.filter(|v| !v.is_empty()),
    ) {
        (Some(directory), _) => Ok(PathBuf::from(directory)),
        (None, Some(home)) => Ok(Path::new(home).join(".cargo")),
        (None, None) => Err(TrustError::NoCargoHome),
    }
}

/// Decides whether the file that defines a macro is the source of a trusted locked registry release, and
/// returns the package name. `source_file` must be an absolute path of the form
/// `<cargo_home>/registry/src/<index>/<package>-<version>/<file>`.
///
/// # Errors
/// The file is elsewhere, the package is not on the reviewed list, or the lock has no registry package of
/// that name and version.
pub fn trusted_registry_package(
    source_file: &Path,
    cargo_home: &Path,
    trusted: &[String],
    locked: &[LockedRegistryPackage],
) -> Result<String, TrustError> {
    let refuse = |why: &str| {
        TrustError::NotTrusted(format!(
            "{} is not a source file of a trusted locked registry crate: {why}",
            source_file.display()
        ))
    };
    let registry = cargo_home.join("registry").join("src");
    let relative = source_file
        .strip_prefix(&registry)
        .map_err(|_| refuse(&format!("it is not below {}", registry.display())))?;
    let mut parts = relative.components().filter_map(|part| match part {
        Component::Normal(name) => name.to_str(),
        _ => None,
    });
    let (Some(_index), Some(release)) = (parts.next(), parts.next()) else {
        return Err(refuse(
            "the path has no `<index>/<package>-<version>` folder",
        ));
    };
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
        || parts.next().is_none()
    {
        return Err(refuse(
            "the path is not a plain file below a release folder",
        ));
    }
    let package = locked
        .iter()
        .find(|package| format!("{}-{}", package.name, package.version) == release)
        .ok_or_else(|| {
            refuse(&format!(
                "`{release}` is not a registry package of Cargo.lock"
            ))
        })?;
    if !trusted.contains(&package.name) {
        return Err(refuse(&format!(
            "package `{}` is not on the reviewed list",
            package.name
        )));
    }
    Ok(package.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/usr/local/cargo";

    #[test]
    fn the_reviewed_list_states_what_a_new_entry_is_reviewed_for() {
        // Criterion 16: the adapter defines no macro, so the macros of these crates are the only ones
        // that can rebuild an attribute from pieces; the header of the list names the property the
        // security review of a new entry checks, and a header that loses it fails here.
        assert!(
            TRUSTED_LIST.contains("never splits and rejoins an ident with a tt"),
            "the header of trusted-macro-crates.toml must state the review property"
        );
        assert!(parse_list(TRUSTED_LIST).is_ok());
    }

    fn trusted() -> Vec<String> {
        vec!["proptest".to_owned(), "async-trait".to_owned()]
    }

    fn lock() -> Vec<LockedRegistryPackage> {
        locked_registry_packages(
            "[[package]]\nname = \"proptest\"\nversion = \"1.12.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
             [[package]]\nname = \"async-trait\"\nversion = \"0.1.92\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
             [[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
             [[package]]\nname = \"pigeon-evil\"\nversion = \"0.0.0\"\n",
        )
        .expect("lock")
    }

    fn check(path: &str) -> Result<String, TrustError> {
        trusted_registry_package(Path::new(path), Path::new(HOME), &trusted(), &lock())
    }

    #[test]
    fn the_shipped_list_names_the_two_registry_crates_the_adapter_uses() {
        assert_eq!(
            parse_list(TRUSTED_LIST).expect("list"),
            vec!["proptest".to_owned(), "async-trait".to_owned()]
        );
    }

    #[test]
    fn a_locked_release_below_the_registry_is_trusted() {
        assert_eq!(
            check(
                "/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/proptest-1.12.0/src/sugar.rs"
            ),
            Ok("proptest".to_owned())
        );
        assert_eq!(
            check(
                "/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/async-trait-0.1.92/src/lib.rs"
            ),
            Ok("async-trait".to_owned())
        );
    }

    #[test]
    fn a_path_dependency_named_like_a_trusted_crate_is_refused() {
        for path in [
            "crates/proptest/src/lib.rs",
            "/work/evil/proptest-1.12.0/src/lib.rs",
            "/work/registry/src/x/proptest-1.12.0/src/lib.rs",
            "/usr/local/cargo/git/checkouts/proptest-1.12.0/src/lib.rs",
        ] {
            assert!(check(path).is_err(), "{path}");
        }
    }

    #[test]
    fn another_version_than_the_locked_one_is_refused() {
        assert!(
            check("/usr/local/cargo/registry/src/x/proptest-1.99.0/src/lib.rs").is_err(),
            "a copy of another release of the same crate is not the locked one"
        );
    }

    #[test]
    fn a_registry_package_off_the_list_and_a_path_package_of_the_lock_are_refused() {
        assert!(check("/usr/local/cargo/registry/src/x/serde-1.0.0/src/lib.rs").is_err());
        assert!(check("/usr/local/cargo/registry/src/x/pigeon-evil-0.0.0/src/lib.rs").is_err());
    }

    #[test]
    fn a_path_that_climbs_out_of_the_release_or_stops_at_the_folder_is_refused() {
        for path in [
            "/usr/local/cargo/registry/src/x/proptest-1.12.0",
            "/usr/local/cargo/registry/src/x",
            "/usr/local/cargo/registry/src/x/proptest-1.12.0/../../../../../evil.rs",
        ] {
            assert!(check(path).is_err(), "{path}");
        }
    }

    #[test]
    fn the_cargo_home_comes_from_cargo_home_then_home_and_fails_without_both() {
        assert_eq!(
            cargo_home(Some(OsStr::new("/a")), Some(OsStr::new("/h"))),
            Ok(PathBuf::from("/a"))
        );
        assert_eq!(
            cargo_home(None, Some(OsStr::new("/h"))),
            Ok(PathBuf::from("/h/.cargo"))
        );
        assert_eq!(
            cargo_home(Some(OsStr::new("")), None),
            Err(TrustError::NoCargoHome)
        );
    }

    #[test]
    fn a_malformed_list_or_lock_is_refused() {
        for text in [
            "",
            "[[registry]]\npackage = \"a\"\n",
            "[[registry]]\npackage = \"a\"\nreason = \"x\"\nextra = 1\n",
            "[[registry]]\npackage = \"a\"\nreason = \"x\"\n[[registry]]\npackage = \"a\"\nreason = \"y\"\n",
            "[[registry]]\npackage = \"\"\nreason = \"x\"\n",
        ] {
            assert!(parse_list(text).is_err(), "{text}");
        }
        assert!(locked_registry_packages("not toml [").is_err());
        assert!(locked_registry_packages("version = 4\n").is_err());
        assert!(locked_registry_packages("[[package]]\nname = \"a\"\n").is_err());
    }

    #[test]
    fn a_root_without_a_lockfile_is_refused() {
        let root =
            std::env::temp_dir().join(format!("keylint-trust-nolock-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("scratch folder");
        let outcome = read_lock(&root);
        std::fs::remove_dir_all(&root).expect("remove");
        assert!(matches!(outcome, Err(TrustError::Lock(_))), "{outcome:?}");
    }

    #[test]
    fn the_library_name_replaces_hyphens() {
        assert_eq!(library_name("async-trait"), "async_trait");
    }
}
