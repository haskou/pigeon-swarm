// SPDX-License-Identifier: AGPL-3.0-only
//! The root `Cargo.lock` as the origin check reads it: name, version, source, checksum and the
//! dependency edges, so a macro's definition file can be tied to exactly one locked registry release
//! and the expansion-time closure of a procedural-macro crate can be walked.

use std::collections::BTreeSet;
use std::path::Path;
use thiserror::Error;

/// One `[[package]]` of the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Package name.
    pub name: String,
    /// Locked version.
    pub version: String,
    /// `source`, absent for a path package.
    pub source: Option<String>,
    /// `checksum`, present for registry packages.
    pub checksum: Option<String>,
    /// The `dependencies` entries as cargo writes them.
    pub dependencies: Vec<String>,
}

/// Why the lock could not be read or walked.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LockError {
    /// The file is missing or not a lock.
    #[error("Cargo.lock: {0}")]
    Read(String),
    /// A dependency entry names no package or more than one.
    #[error(
        "Cargo.lock: the dependency entry `{entry}` of {owner} does not name exactly one package"
    )]
    Edge {
        /// The entry.
        entry: String,
        /// `name version` of the package that has it.
        owner: String,
    },
}

/// A parsed lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    /// Every package, in file order.
    pub packages: Vec<Package>,
}

impl Lock {
    /// Reads `<root>/Cargo.lock`.
    ///
    /// # Errors
    /// The file cannot be read or parsed.
    pub fn read(root: &Path) -> Result<Self, LockError> {
        let path = root.join("Cargo.lock");
        let text = std::fs::read_to_string(&path)
            .map_err(|error| LockError::Read(format!("cannot read {}: {error}", path.display())))?;
        Self::parse(&text)
    }

    /// Parses lock text.
    ///
    /// # Errors
    /// The text is not TOML or a package has no name or version.
    pub fn parse(text: &str) -> Result<Self, LockError> {
        let document: toml::Table = text
            .parse()
            .map_err(|error: toml::de::Error| LockError::Read(error.message().to_owned()))?;
        let entries = document
            .get("package")
            .and_then(toml::Value::as_array)
            .ok_or_else(|| LockError::Read("no [[package]] entries".to_owned()))?;
        let mut packages = Vec::new();
        for entry in entries {
            let text = |key: &str| entry.get(key).and_then(toml::Value::as_str);
            let (Some(name), Some(version)) = (text("name"), text("version")) else {
                return Err(LockError::Read(
                    "a package has no name or version".to_owned(),
                ));
            };
            let dependencies = entry
                .get("dependencies")
                .and_then(toml::Value::as_array)
                .map_or_else(Vec::new, |list| {
                    list.iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                });
            packages.push(Package {
                name: name.to_owned(),
                version: version.to_owned(),
                source: text("source").map(str::to_owned),
                checksum: text("checksum").map(str::to_owned),
                dependencies,
            });
        }
        Ok(Self { packages })
    }

    /// The packages with this name and version (more than one only for two sources).
    #[must_use]
    pub fn find(&self, name: &str, version: &str) -> Vec<&Package> {
        self.packages
            .iter()
            .filter(|package| package.name == name && package.version == version)
            .collect()
    }

    /// The package a dependency entry (`name`, `name version` or `name version (source)`) of `owner`
    /// names.
    fn resolve(&self, entry: &str, owner: &Package) -> Result<&Package, LockError> {
        let mut parts = entry.splitn(3, ' ');
        let name = parts.next().unwrap_or_default();
        let version = parts.next();
        let source = parts
            .next()
            .and_then(|rest| rest.strip_prefix('('))
            .and_then(|rest| rest.strip_suffix(')'));
        let mut found = self.packages.iter().filter(|package| {
            package.name == name
                && version.is_none_or(|wanted| package.version == wanted)
                && source.is_none_or(|wanted| package.source.as_deref() == Some(wanted))
        });
        match (found.next(), found.next()) {
            (Some(package), None) => Ok(package),
            _ => Err(LockError::Edge {
                entry: entry.to_owned(),
                owner: format!("{} {}", owner.name, owner.version),
            }),
        }
    }

    /// Every package reachable from `start` through dependency entries of any kind, `start` excluded,
    /// as `(name, version)`. This is what a procedural-macro crate and its build script can load.
    ///
    /// # Errors
    /// A dependency entry does not name exactly one package.
    pub fn closure(&self, start: &Package) -> Result<BTreeSet<(String, String)>, LockError> {
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        let mut queue = vec![start];
        while let Some(package) = queue.pop() {
            for entry in &package.dependencies {
                let next = self.resolve(entry, package)?;
                if next.name == start.name && next.version == start.version {
                    continue;
                }
                if seen.insert((next.name.clone(), next.version.clone())) {
                    queue.push(next);
                }
            }
        }
        Ok(seen)
    }
}
