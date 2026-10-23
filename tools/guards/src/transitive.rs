// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::TransitiveCrypto`] (PS-237, ADR 0004 section 6): only
//! `pigeon-crypto` may have a native cryptographic toolkit
//! ([`rules::TRANSITIVE_CRYPTO_PATTERNS`]) anywhere in its dependency
//! closure, not just as a direct dependency, apart from the entries of
//! `tools/guards/crypto-exceptions.txt` ([`crate::exceptions`]).
//!
//! The closure comes from `Cargo.lock`, which is the resolved graph and is
//! available offline (so it works on hand-written fixtures); see
//! [`crate::closure`] for the walk and for what a gateway is. The lock is
//! feature-unified over the whole workspace, so it cannot say which member
//! enabled the feature behind a gateway path; a second check closes that
//! gap: a member that has no entry of its own for a `dependency` and
//! `feature` and enables that feature on the dependency is a violation, as
//! a dependency entry (`features = [...]`) or through its `[features]`
//! table (`<key>/<feature>` and `<key>?/<feature>`, `<key>` the rename or
//! the name).
//!
//! The list is checked against the workspace and the lock, and a mismatch is
//! an [`Error::CryptoExceptions`], never a pass: the member must exist and
//! may not be `pigeon-crypto`, it must list the dependency as a normal
//! dependency with the feature, the lock entry of the member must name a
//! crates.io package of that name, and every package must be reached below
//! that gateway by the walk of the entry's own member.

use crate::closure::{Graph, report_hits};
use crate::deps::read_lock;
use crate::error::{Error, FileAction};
use crate::exceptions::{self, Exception};
use crate::metadata::{
    Member, array_field, dependency_kind, optional_string_field, string_array_field, string_field,
};
use crate::report::{Report, Rule};
use crate::rules;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// Runs the rule over every member except [`rules::CRYPTO_CRATE`].
///
/// Returns the number of package visits (one per member and state), so a
/// pass can be shown to have walked something.
pub(crate) fn check(
    workspace_root: &Path,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<usize, Error> {
    let exceptions_path = workspace_root.join(rules::CRYPTO_EXCEPTIONS_PATH);
    let exceptions = read_exceptions(&exceptions_path)?;
    let locked = read_lock(workspace_root)?;
    let graph = Graph::build(workspace_root, &locked, members)?;
    let mut gateways = Vec::with_capacity(exceptions.len());
    for exception in &exceptions {
        gateways.push(validate(exception, members, &graph, &exceptions_path)?);
    }
    // `(entry index, walking member, package)` of every excused package.
    let mut used: BTreeSet<(usize, String, String)> = BTreeSet::new();
    let mut visited = 0;
    for member in members.iter().filter(|m| m.name != rules::CRYPTO_CRATE) {
        check_feature_holders(member, &exceptions, report)?;
        let walk = graph.walk(member, &exceptions, &gateways);
        visited += walk.visited;
        report_hits(member, &graph, &walk, report);
        used.extend(
            walk.excused
                .into_iter()
                .map(|(index, package)| (index, member.name.to_owned(), package)),
        );
    }
    check_every_entry_is_used(&exceptions, &used, &exceptions_path)?;
    Ok(visited)
}

/// Every package of every entry must be excused during the walk of the
/// entry's own member; otherwise the entry is stale.
fn check_every_entry_is_used(
    exceptions: &[Exception],
    used: &BTreeSet<(usize, String, String)>,
    path: &Path,
) -> Result<(), Error> {
    for (index, exception) in exceptions.iter().enumerate() {
        for package in &exception.packages {
            if !used.contains(&(index, exception.member.clone(), package.clone())) {
                return Err(entry_error(
                    path,
                    exception,
                    format!(
                        "`{package}` is not reached below `{}` from {}: the entry is stale (remove it)",
                        exception.dependency, exception.member
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// The entries of the allow-list file; an absent file is an empty list.
fn read_exceptions(path: &Path) -> Result<Vec<Exception>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(Error::io(FileAction::Read, path, source)),
    };
    exceptions::parse(&text).map_err(|format| Error::CryptoExceptions {
        path: path.to_owned(),
        line: format.line,
        reason: format.reason,
    })
}

fn entry_error(path: &Path, exception: &Exception, reason: String) -> Error {
    Error::CryptoExceptions {
        path: path.to_owned(),
        line: exception.line,
        reason,
    }
}

/// An entry must name a real member (not the crypto crate, which needs no
/// exception), a normal dependency of it that lists the feature, a crates.io
/// package of that name in the member's lock entry, and packages of the
/// lock. Returns the gateway packages of the entry.
fn validate(
    exception: &Exception,
    members: &[Member<'_>],
    graph: &Graph<'_>,
    path: &Path,
) -> Result<BTreeSet<usize>, Error> {
    let fail = |reason: String| Err(entry_error(path, exception, reason));
    if exception.member == rules::CRYPTO_CRATE {
        return fail(format!(
            "{} may have any toolkit and needs no exception",
            rules::CRYPTO_CRATE
        ));
    }
    let Some(member) = members.iter().find(|m| m.name == exception.member) else {
        return fail(format!("`{}` is not a workspace member", exception.member));
    };
    if !lists_feature_as_normal_dependency(member, &exception.dependency, &exception.feature)? {
        return fail(format!(
            "{} has no normal dependency on `{}` with the feature `{}` (a dev or build dependency does not count)",
            exception.member, exception.dependency, exception.feature
        ));
    }
    for package in &exception.packages {
        if !graph.contains_name(package) {
            return fail(format!("`{package}` is not a package of Cargo.lock"));
        }
    }
    let gateway = graph.gateway_of(exception);
    if gateway.is_empty() {
        return fail(format!(
            "the lock entry of {} names no crates.io package `{}` (the gateway must come from {})",
            exception.member,
            exception.dependency,
            rules::CRATES_IO_SOURCE
        ));
    }
    Ok(gateway)
}

/// Whether `member` has a normal dependency entry on `dependency` that
/// lists `feature` (as `cargo metadata` resolves it, workspace entries
/// included).
fn lists_feature_as_normal_dependency(
    member: &Member<'_>,
    dependency: &str,
    feature: &str,
) -> Result<bool, Error> {
    for entry in array_field(member.package, "dependencies")? {
        if string_field(entry, "name")? == dependency
            && dependency_kind(entry)? == "normal"
            && string_array_field(entry, "features")?.contains(&feature)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reports each way `member` enables a `(dependency, feature)` of the list
/// that it has no entry of its own for.
fn check_feature_holders(
    member: &Member<'_>,
    exceptions: &[Exception],
    report: &mut Report,
) -> Result<(), Error> {
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    for exception in exceptions {
        let key = (exception.dependency.as_str(), exception.feature.as_str());
        if !seen.insert(key) {
            continue;
        }
        let same_feature = || {
            exceptions
                .iter()
                .filter(move |e| (e.dependency.as_str(), e.feature.as_str()) == key)
        };
        if same_feature().any(|e| e.member == member.name) {
            continue;
        }
        let allowed: BTreeSet<&str> = same_feature().map(|e| e.member.as_str()).collect();
        let linked: BTreeSet<&str> = same_feature()
            .flat_map(|e| e.packages.iter().map(String::as_str))
            .collect();
        let linked = linked.into_iter().collect::<Vec<_>>().join(", ");
        let allowed = allowed.into_iter().collect::<Vec<_>>().join(", ");
        for how in ways_to_enable(member, key.0, key.1)? {
            report.push(
                Rule::TransitiveCrypto,
                member.name,
                format!(
                    "Cargo.toml: {how}, which links {}; only {} may (ADR 0004 section 6, {})",
                    linked,
                    allowed,
                    rules::CRYPTO_EXCEPTIONS_PATH
                ),
            );
        }
    }
    Ok(())
}

/// How `member` enables `feature` of `dependency`: in a dependency entry,
/// or in a `[features]` value `<key>/<feature>` or `<key>?/<feature>`
/// where `<key>` is the rename or the name of such an entry.
fn ways_to_enable(
    member: &Member<'_>,
    dependency: &str,
    feature: &str,
) -> Result<Vec<String>, Error> {
    let mut ways = Vec::new();
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for entry in array_field(member.package, "dependencies")? {
        if string_field(entry, "name")? != dependency {
            continue;
        }
        keys.insert(optional_string_field(entry, "rename")?.unwrap_or(dependency));
        if string_array_field(entry, "features")?.contains(&feature) {
            ways.push(format!(
                "enables feature `{feature}` of {dependency} ({})",
                dependency_kind(entry)?
            ));
        }
    }
    let Some(Value::Object(table)) = member.package.get("features") else {
        return Err(Error::MissingField {
            field: "features".into(),
            expected: "object",
        });
    };
    for (name, values) in table {
        let Value::Array(values) = values else {
            return Err(Error::WrongFieldType {
                field: format!("features.{name}"),
                expected: "string array",
                found: values.to_string(),
            });
        };
        for value in values {
            let text = value.as_str().ok_or_else(|| Error::WrongFieldType {
                field: format!("features.{name}"),
                expected: "string array",
                found: value.to_string(),
            })?;
            if keys.iter().any(|key| {
                text == format!("{key}/{feature}") || text == format!("{key}?/{feature}")
            }) {
                ways.push(format!(
                    "feature `{name}` of [features] enables `{text}` (feature `{feature}` of {dependency})"
                ));
            }
        }
    }
    Ok(ways)
}

#[cfg(test)]
mod tests {
    use super::{Exception, Graph, report_hits};
    use crate::error::Error;
    use crate::lockfile::LockedPackage;
    use crate::metadata::Member;
    use crate::report::{Report, Rule};
    use crate::rules;
    use serde_json::json;
    use std::path::{Path, PathBuf};

    fn package(name: &str, version: &str, local: bool, dependencies: &[&str]) -> LockedPackage {
        LockedPackage {
            name: name.into(),
            version: version.into(),
            source: (!local).then(|| rules::CRATES_IO_SOURCE.to_owned()),
            dependencies: dependencies.iter().map(|d| (*d).to_owned()).collect(),
            line: 1,
        }
    }

    fn member<'a>(name: &'a str, package: &'a serde_json::Value) -> Member<'a> {
        Member {
            name,
            version: "0.0.0",
            package,
            directory: PathBuf::new(),
        }
    }

    fn exception() -> Exception {
        Exception {
            member: "pigeon-store".into(),
            dependency: "rusqlite".into(),
            feature: "f".into(),
            packages: vec!["openssl-sys".into()],
            line: 1,
        }
    }

    /// The violations found for `pigeon-store` over `locked`.
    fn found(locked: &[LockedPackage], exceptions: &[Exception]) -> Vec<String> {
        let json = json!({});
        let store = member("pigeon-store", &json);
        let graph = Graph::build(Path::new("."), locked, std::slice::from_ref(&store)).unwrap();
        let gateways: Vec<_> = exceptions.iter().map(|e| graph.gateway_of(e)).collect();
        let walk = graph.walk(&store, exceptions, &gateways);
        let mut report = Report::default();
        report_hits(&store, &graph, &walk, &mut report);
        assert!(
            report
                .violations
                .iter()
                .all(|v| v.rule == Rule::TransitiveCrypto)
        );
        report.violations.into_iter().map(|v| v.detail).collect()
    }

    #[test]
    fn a_cycle_in_the_lock_ends_the_walk() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["a"]),
            package("a", "1.0.0", false, &["b"]),
            package("b", "1.0.0", false, &["a", "openssl-sys"]),
            package("openssl-sys", "0.9.0", false, &[]),
        ];
        let details = found(&locked, &[]);
        assert_eq!(details.len(), 1, "{details:?}");
        assert!(
            details[0].contains("(pigeon-store -> a -> b -> openssl-sys)"),
            "{details:?}"
        );
    }

    #[test]
    fn the_same_package_is_excused_below_the_gateway_and_reported_elsewhere() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["rusqlite", "wrapper"]),
            package("rusqlite", "0.40.2", false, &["openssl-sys"]),
            package("wrapper", "1.0.0", false, &["openssl-sys"]),
            package("openssl-sys", "0.9.0", false, &[]),
        ];
        let details = found(&locked, &[exception()]);
        assert_eq!(details.len(), 1, "{details:?}");
        assert!(
            details[0].contains("(pigeon-store -> wrapper -> openssl-sys)"),
            "{details:?}"
        );
    }

    #[test]
    fn a_toolkit_package_below_the_gateway_that_is_not_listed_is_reported() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["rusqlite"]),
            package("rusqlite", "0.40.2", false, &["openssl-sys", "boring-sys"]),
            package("openssl-sys", "0.9.0", false, &[]),
            package("boring-sys", "4.0.0", false, &[]),
        ];
        let details = found(&locked, &[exception()]);
        assert_eq!(details.len(), 1, "{details:?}");
        assert!(details[0].contains("boring-sys 4.0.0"), "{details:?}");
    }

    #[test]
    fn the_walk_does_not_enter_other_workspace_members() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["pigeon-crypto"]),
            package("pigeon-crypto", "0.0.0", true, &["openssl-sys"]),
            package("openssl-sys", "0.9.0", false, &[]),
        ];
        let json = json!({});
        let members = [
            member("pigeon-store", &json),
            member("pigeon-crypto", &json),
        ];
        let graph = Graph::build(Path::new("."), &locked, &members).unwrap();
        let walk = graph.walk(&members[0], &[], &[]);
        assert!(walk.hits.is_empty());
        assert_eq!(walk.visited, 1);
    }

    #[test]
    fn a_versioned_entry_picks_the_package_of_that_version() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["dep 2.0.0"]),
            package("dep", "1.0.0", false, &["openssl-sys"]),
            package("dep", "2.0.0", false, &[]),
            package("openssl-sys", "0.9.0", false, &[]),
        ];
        let details = found(&locked, &[]);
        assert!(details.is_empty(), "{details:?}");
    }

    #[test]
    fn a_dependency_missing_from_the_lock_is_an_error() {
        let locked = [package("pigeon-store", "0.0.0", true, &["ghost"])];
        let json = json!({});
        let store = member("pigeon-store", &json);
        let error = Graph::build(Path::new("."), &locked, std::slice::from_ref(&store))
            .err()
            .expect("must be rejected");
        assert!(
            matches!(&error, Error::LockDependency { reason, .. } if reason.contains("`ghost`")),
            "{error}"
        );
    }

    #[test]
    fn an_entry_that_names_two_packages_is_an_error() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["dep"]),
            package("dep", "1.0.0", false, &[]),
            package("dep", "2.0.0", false, &[]),
        ];
        let json = json!({});
        let store = member("pigeon-store", &json);
        let error = Graph::build(Path::new("."), &locked, std::slice::from_ref(&store))
            .err()
            .expect("must be rejected");
        assert!(
            error.to_string().contains("more than one package"),
            "{error}"
        );
    }

    fn entry(member: &str, dependency: &str, feature: &str, packages: &[&str]) -> Exception {
        Exception {
            member: member.into(),
            dependency: dependency.into(),
            feature: feature.into(),
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            line: 1,
        }
    }

    #[test]
    fn two_entries_on_one_gateway_each_excuse_their_packages() {
        let locked = [
            package("pigeon-store", "0.0.0", true, &["libp2p"]),
            package("libp2p", "0.57.1", false, &["ring", "aws-lc-rs"]),
            package("ring", "0.17.0", false, &[]),
            package("aws-lc-rs", "1.0.0", false, &[]),
        ];
        let entries = [
            entry("pigeon-store", "libp2p", "noise", &["ring"]),
            entry("pigeon-store", "libp2p", "quic", &["aws-lc-rs"]),
        ];
        let details = found(&locked, &entries);
        assert!(details.is_empty(), "{details:?}");
        // One entry alone leaves the other package reported.
        let details = found(&locked, &entries[..1]);
        assert_eq!(details.len(), 1, "{details:?}");
        assert!(details[0].contains("aws-lc-rs"), "{details:?}");
    }

    #[test]
    fn a_package_is_excused_by_any_entry_of_the_gateway_it_passed() {
        // Another member's entry on the same gateway excuses the package
        // for the store too; usage is tracked per entry and walking member.
        let locked = [
            package("pigeon-store", "0.0.0", true, &["libp2p"]),
            package("pigeon-node", "0.0.0", true, &["libp2p"]),
            package("libp2p", "0.57.1", false, &["ring"]),
            package("ring", "0.17.0", false, &[]),
        ];
        let json = json!({});
        let members = [member("pigeon-store", &json), member("pigeon-node", &json)];
        let graph = Graph::build(Path::new("."), &locked, &members).unwrap();
        let entries = [
            entry("pigeon-store", "libp2p", "noise", &["ring"]),
            entry("pigeon-node", "libp2p", "noise", &["ring"]),
        ];
        let gateways: Vec<_> = entries.iter().map(|e| graph.gateway_of(e)).collect();
        let walk = graph.walk(&members[0], &entries, &gateways);
        assert!(walk.hits.is_empty());
        let excused: Vec<_> = walk.excused.iter().map(|(index, _)| *index).collect();
        assert_eq!(excused, [0, 1]);
    }

    #[test]
    fn a_git_package_with_the_gateway_name_is_not_the_gateway() {
        let mut git = package("rusqlite", "0.40.2", false, &["openssl-sys"]);
        git.source = Some("git+https://example.invalid/rusqlite".to_owned());
        let locked = [
            package(
                "pigeon-store",
                "0.0.0",
                true,
                &["rusqlite 0.40.2 (registry+https://github.com/rust-lang/crates.io-index)"],
            ),
            package(
                "pigeon-node",
                "0.0.0",
                true,
                &["rusqlite 0.40.2 (git+https://example.invalid/rusqlite)"],
            ),
            package("rusqlite", "0.40.2", false, &["openssl-sys"]),
            git,
            package("openssl-sys", "0.9.0", false, &[]),
        ];
        let json = json!({});
        let members = [member("pigeon-store", &json), member("pigeon-node", &json)];
        let graph = Graph::build(Path::new("."), &locked, &members).unwrap();
        let entries = [entry("pigeon-store", "rusqlite", "f", &["openssl-sys"])];
        let gateways: Vec<_> = entries.iter().map(|e| graph.gateway_of(e)).collect();
        assert_eq!(gateways[0].len(), 1);
        let store = graph.walk(&members[0], &entries, &gateways);
        assert!(store.hits.is_empty());
        let node = graph.walk(&members[1], &entries, &gateways);
        assert_eq!(node.hits.len(), 1);
    }

    fn crate_with(
        dependencies: &serde_json::Value,
        features: &serde_json::Value,
    ) -> serde_json::Value {
        json!({"dependencies": dependencies, "features": features})
    }

    fn ways(package: &serde_json::Value) -> Vec<String> {
        let m = member("pigeon-node", package);
        super::ways_to_enable(&m, "rusqlite", "sqlcipher").unwrap()
    }

    #[test]
    fn the_features_table_enables_a_feature_in_both_spellings_and_through_a_rename() {
        let plain = json!([{"name": "rusqlite", "features": [], "kind": null}]);
        for (value, expected) in [
            ("rusqlite/sqlcipher", 1),
            ("rusqlite?/sqlcipher", 1),
            ("rusqlite/other", 0),
            ("other/sqlcipher", 0),
            ("dep:rusqlite", 0),
        ] {
            let package = crate_with(&plain, &json!({"sql": [value]}));
            assert_eq!(ways(&package).len(), expected, "{value}");
        }
        let renamed = json!([{"name": "rusqlite", "rename": "sql", "features": []}]);
        let package = crate_with(
            &renamed,
            &json!({"a": ["sql/sqlcipher"], "b": ["sql?/sqlcipher"], "c": ["rusqlite/sqlcipher"]}),
        );
        assert_eq!(ways(&package).len(), 2);
    }

    #[test]
    fn a_dependency_entry_with_the_feature_counts_in_every_kind() {
        for kind in [json!(null), json!("dev"), json!("build")] {
            let deps = json!([{"name": "rusqlite", "features": ["sqlcipher"], "kind": kind}]);
            let package = crate_with(&deps, &json!({}));
            assert_eq!(ways(&package).len(), 1, "{kind}");
        }
    }

    #[test]
    fn a_features_table_that_is_not_an_object_is_an_error() {
        let package = json!({"dependencies": []});
        let m = member("pigeon-node", &package);
        assert!(super::ways_to_enable(&m, "rusqlite", "f").is_err());
        let package = json!({"dependencies": [], "features": {"a": "x"}});
        let m = member("pigeon-node", &package);
        assert!(super::ways_to_enable(&m, "rusqlite", "f").is_err());
    }

    #[test]
    fn only_a_normal_dependency_satisfies_an_entry() {
        for (kind, expected) in [
            (json!(null), true),
            (json!("dev"), false),
            (json!("build"), false),
        ] {
            let package = crate_with(
                &json!([{"name": "rusqlite", "features": ["sqlcipher"], "kind": kind}]),
                &json!({}),
            );
            let m = member("pigeon-store", &package);
            assert_eq!(
                super::lists_feature_as_normal_dependency(&m, "rusqlite", "sqlcipher").unwrap(),
                expected,
                "{kind}"
            );
        }
    }
}
