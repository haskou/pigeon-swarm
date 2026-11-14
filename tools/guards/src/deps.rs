// SPDX-License-Identifier: AGPL-3.0-only
//! The dependency rules: direction ([`Rule::Direction`]), path dependencies
//! ([`Rule::PathDep`]), local packages of the resolved graph
//! ([`Rule::LocalPackage`]), cryptographic libraries ([`Rule::Crypto`]),
//! image-codec libraries ([`Rule::CodecDependency`]),
//! the `rand` series of `pigeon-crypto` ([`Rule::CryptoRand`]) and of every
//! other crate ([`Rule::Rand09OutsideCrypto`]), the
//! dependency renames of `pigeon-crypto` ([`Rule::CryptoRename`]) and
//! target-specific dependencies ([`Rule::PlatformCfg`]).

use crate::error::{Error, FileAction};
use crate::lockfile;
use crate::metadata::{
    Member, array_field, dependency_kind, optional_string_field, string_array_field, string_field,
};
use crate::report::{Options, Report, Rule};
use crate::rules;
use crate::scope::resolve;
use crate::vendored;
use serde_json::Value;
use std::path::Path;

/// Checks one direct dependency of `member` against the direction, path and
/// crypto rules.
pub(crate) fn check_dependency(
    member: &Member<'_>,
    dependency: &Value,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<(), Error> {
    let crate_name = member.name;
    let allowed = rules::allowed_deps(crate_name);
    let dependency_name = string_field(dependency, "name")?;
    let kind = dependency_kind(dependency)?;
    let internal = rules::is_known_crate(dependency_name)
        || members.iter().any(|other| other.name == dependency_name)
        || dependency_name.starts_with("pigeon-");
    if internal && !allowed.is_some_and(|edges| edges.contains(&dependency_name)) {
        match rules::dev_only_edge_feature(crate_name, dependency_name) {
            Some(feature) => {
                check_dev_only_edge(crate_name, dependency_name, feature, dependency, report)?;
            }
            None => report.push(
                Rule::Direction,
                crate_name,
                format!(
                    "depends on {dependency_name} ({kind}), against spec §2.2; allowed: [{}]",
                    allowed.unwrap_or(&[]).join(", ")
                ),
            ),
        }
    }
    if let Some(path) = optional_string_field(dependency, "path")? {
        let location = resolve(Path::new(path));
        let is_member = members
            .iter()
            .any(|other| other.name == dependency_name && other.directory == location);
        if !is_member {
            report.push(
                Rule::PathDep,
                crate_name,
                format!(
                    "path dependency on {dependency_name} ({kind}) at {path}, which is not a workspace member: only members may be path dependencies (no local helpers, no spike code)"
                ),
            );
        }
    }
    if crate_name != rules::CRYPTO_CRATE && rules::is_crypto_package(dependency_name) {
        let alias = optional_string_field(dependency, "rename")?
            .map(|alias| format!(" (as `{alias}`)"))
            .unwrap_or_default();
        report.push(
            Rule::Crypto,
            crate_name,
            format!(
                "depends on cryptographic library {dependency_name}{alias} ({kind}); only {} may (spec §2.2)",
                rules::CRYPTO_CRATE
            ),
        );
    }
    if crate_name != rules::CODEC_CRATE && rules::is_codec_package(dependency_name) {
        let alias = optional_string_field(dependency, "rename")?
            .map(|alias| format!(" (as `{alias}`)"))
            .unwrap_or_default();
        report.push(
            Rule::CodecDependency,
            crate_name,
            format!(
                "depends on image-codec library {dependency_name}{alias} ({kind}); only {} may (ADR 0017 section 4)",
                rules::CODEC_CRATE
            ),
        );
    }
    if crate_name == rules::CRYPTO_CRATE && dependency_name == rules::RAND_PACKAGE {
        check_crypto_rand(dependency, kind, report)?;
    }
    if crate_name != rules::CRYPTO_CRATE && dependency_name == rules::RAND_PACKAGE {
        check_other_rand(crate_name, dependency, kind, report)?;
    }
    if crate_name == rules::CRYPTO_CRATE {
        check_crypto_rename(dependency_name, dependency, kind, report)?;
    }
    Ok(())
}

/// A dev-only edge of [`rules::DEV_ONLY_EDGES`] (ADR 0004 section 9) holds
/// only as a `[dev-dependencies]` entry whose features are exactly
/// `[feature]`: the same edge under `[dependencies]` or `[build-dependencies]`,
/// with no feature or with any other feature, is a direction violation.
fn check_dev_only_edge(
    crate_name: &str,
    dependency_name: &str,
    feature: &str,
    dependency: &Value,
    report: &mut Report,
) -> Result<(), Error> {
    let kind = dependency_kind(dependency)?;
    let features = string_array_field(dependency, "features")?;
    if kind == "dev" && features == [feature] {
        return Ok(());
    }
    report.push(
        Rule::Direction,
        crate_name,
        format!(
            "depends on {dependency_name} ({kind}, features [{}]): ADR 0004 section 9 allows this edge only under [dev-dependencies] with features = [\"{feature}\"]",
            features.join(", ")
        ),
    );
    Ok(())
}

/// `pigeon-crypto` renames no dependency but those of
/// [`rules::CRYPTO_ALLOWED_RENAMES`]. `cargo metadata` gives the alias of
/// every `package = …` entry as `rename`, also when it comes from a
/// `{ workspace = true }` key, in every kind; a `rename` that is not a
/// string is an error, not a pass.
fn check_crypto_rename(
    package: &str,
    dependency: &Value,
    kind: &str,
    report: &mut Report,
) -> Result<(), Error> {
    let Some(alias) = optional_string_field(dependency, "rename")? else {
        return Ok(()); // named by its package name: nothing hidden
    };
    if rules::CRYPTO_ALLOWED_RENAMES.contains(&(alias, package)) {
        return Ok(());
    }
    report.push(
        Rule::CryptoRename,
        rules::CRYPTO_CRATE,
        format!(
            "Cargo.toml: renames {package} as `{alias}` ({kind}); {} may rename only {}: its public-inventory test finds libsignal by crate name, which an alias hides",
            rules::CRYPTO_CRATE,
            rules::CRYPTO_ALLOWED_RENAMES
                .iter()
                .map(|(alias, package)| format!("`{alias}` = {package}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    Ok(())
}

/// ADR 0001 rule 9 (amendment A3): `pigeon-crypto` names `rand` only in the
/// 0.9 series. `cargo metadata` gives every dependency entry by its real
/// package name with its requirement already resolved, so this one check
/// covers `rand = "0.10"`, `rand = { workspace = true }` when the workspace
/// entry is 0.10, and a renamed `package = "rand"` entry. Every kind counts
/// (normal, build and dev), like every other dependency rule.
fn check_crypto_rand(dependency: &Value, kind: &str, report: &mut Report) -> Result<(), Error> {
    let requirement = string_field(dependency, "req")?;
    if rules::requirement_stays_in_series(requirement, rules::CRYPTO_RAND_SERIES) {
        return Ok(());
    }
    let alias = optional_string_field(dependency, "rename")?
        .map(|alias| format!(" as `{alias}`"))
        .unwrap_or_default();
    let (major, minor) = rules::CRYPTO_RAND_SERIES;
    report.push(
        Rule::CryptoRand,
        rules::CRYPTO_CRATE,
        format!(
            "Cargo.toml: depends on rand `{requirement}`{alias} ({kind}); ADR 0001 rule 9 lets {} name only rand {major}.{minor} (one `^`, `~` or `=` requirement in that series, the workspace key `rand09`), never 0.10",
            rules::CRYPTO_CRATE
        ),
    );
    Ok(())
}

/// ADR 0001 rule 9 (amendment A3): a crate other than `pigeon-crypto` names
/// `rand` only in the 0.10 series; the 0.9 that libsignal's signatures take
/// stays inside `pigeon-crypto`. Like [`check_crypto_rand`] it reads the
/// resolved requirement of `cargo metadata`, so the workspace key `rand09`,
/// a renamed `package = "rand"` entry and a direct `rand = "0.9"` are one
/// case, in every dependency kind. A loose requirement (`>=0.9`, `*`) is
/// refused too: the guard does not prove what it resolves to.
fn check_other_rand(
    crate_name: &str,
    dependency: &Value,
    kind: &str,
    report: &mut Report,
) -> Result<(), Error> {
    let requirement = string_field(dependency, "req")?;
    if rules::requirement_stays_in_series(requirement, rules::OTHER_RAND_SERIES) {
        return Ok(());
    }
    let alias = optional_string_field(dependency, "rename")?
        .map(|alias| format!(" as `{alias}`"))
        .unwrap_or_default();
    let (major, minor) = rules::OTHER_RAND_SERIES;
    report.push(
        Rule::Rand09OutsideCrypto,
        crate_name,
        format!(
            "Cargo.toml: depends on rand `{requirement}`{alias} ({kind}); ADR 0001 rule 9 lets only {} name rand 0.9 (the workspace key `rand09`); other crates name only rand {major}.{minor} (one `^`, `~` or `=` requirement in that series)",
            rules::CRYPTO_CRATE
        ),
    );
    Ok(())
}

/// The names under which `member`'s code can reach the `rand` crate: `rand`
/// itself (also reachable through a dependency that re-exports it) and the
/// alias of every renamed `package = "rand"` entry, sorted.
pub(crate) fn rand_crate_names(member: &Member<'_>) -> Result<Vec<String>, Error> {
    package_names(member, rules::RAND_PACKAGE)
}

/// The names under which `member`'s code can reach the package `package`:
/// its own name (also reachable through a dependency that re-exports it) and
/// the alias of every renamed `package = "…"` entry, in any dependency
/// kind, sorted.
pub(crate) fn package_names(member: &Member<'_>, package: &str) -> Result<Vec<String>, Error> {
    let mut names = vec![package.to_owned()];
    for dependency in array_field(member.package, "dependencies")? {
        if string_field(dependency, "name")? == package
            && let Some(alias) = optional_string_field(dependency, "rename")?
        {
            names.push(alias.to_owned());
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// A dependency under `[target.'…'.dependencies]` is a platform difference.
pub(crate) fn check_target_dependency(
    crate_name: &str,
    dependency: &Value,
    report: &mut Report,
) -> Result<(), Error> {
    if let Some(target) = optional_string_field(dependency, "target")? {
        report.push(
            Rule::PlatformCfg,
            crate_name,
            format!(
                "Cargo.toml: target-specific dependency {} ({}) under [target.'{target}'] (spec §2.2: platform differences go in {})",
                string_field(dependency, "name")?,
                dependency_kind(dependency)?,
                rules::PLATFORM_CRATE
            ),
        );
    }
    Ok(())
}

/// The packages of `<workspace root>/Cargo.lock`.
///
/// # Errors
/// If the file cannot be read or is not in the format the guard reads.
pub(crate) fn read_lock(workspace_root: &Path) -> Result<Vec<lockfile::LockedPackage>, Error> {
    let path = workspace_root.join("Cargo.lock");
    let text = std::fs::read_to_string(&path)
        .map_err(|source| Error::io(FileAction::Read, &path, source))?;
    lockfile::packages(&text).map_err(|format| Error::MalformedLock {
        path,
        line: format.line,
        reason: format.reason,
    })
}

/// Every source-less package of `<workspace root>/Cargo.lock` must be a
/// workspace member or a row of [`rules::VENDORED_PACKAGES`] that [`vendored::problems`] admits,
/// and every member must be in the lock. A row whose directory exists but has no source-less
/// package is an [`Error::StaleVendoredRow`] when `options.require_all_members` is set (fixtures
/// have no such directory).
///
/// Returns the number of locked packages checked.
pub(crate) fn check_local_packages(
    workspace_root: &Path,
    members: &[Member<'_>],
    options: &Options,
    report: &mut Report,
) -> Result<usize, Error> {
    let packages = read_lock(workspace_root)?;
    let local = |name: &str, version: &str| {
        packages.iter().any(|package| {
            package.source.is_none() && package.name == name && package.version == version
        })
    };
    if let Some(missing) = members
        .iter()
        .find(|member| !local(member.name, member.version))
    {
        return Err(Error::MemberNotInLock {
            crate_name: missing.name.to_owned(),
            version: missing.version.to_owned(),
        });
    }
    if options.require_all_members
        && let Some(stale) = rules::VENDORED_PACKAGES.iter().find(|row| {
            !local(row.name, row.version) && workspace_root.join(row.directory).is_dir()
        })
    {
        return Err(Error::StaleVendoredRow(stale.name));
    }
    for package in packages.iter().filter(|package| package.source.is_none()) {
        if members
            .iter()
            .any(|member| member.name == package.name && member.version == package.version)
        {
            continue;
        }
        let row = rules::VENDORED_PACKAGES
            .iter()
            .find(|row| row.name == package.name && row.version == package.version);
        let Some(row) = row else {
            report.push(
                Rule::LocalPackage,
                &package.name,
                format!(
                    "Cargo.lock:{}: local package {} {} (no source) is not a workspace member: a path dependency, [patch] or [replace] entry points at local code that no guard scans",
                    package.line, package.name, package.version
                ),
            );
            continue;
        };
        for problem in vendored::problems(row, workspace_root, &options.dependency_metadata)? {
            report.push(
                Rule::LocalPackage,
                &package.name,
                format!(
                    "Cargo.lock:{}: vendored package {} {} at {}: {problem}",
                    package.line, package.name, package.version, row.directory
                ),
            );
        }
    }
    Ok(packages.len())
}
