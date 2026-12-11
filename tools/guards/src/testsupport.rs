// SPDX-License-Identifier: AGPL-3.0-only
//! The `test-support` feature of every workspace crate that declares one ([`Rule::TestSupport`]).
//!
//! A crate exposes its test doubles and test-only constructors behind a
//! `test-support` feature (`pigeon-platform`, `pigeon-crypto`, `pigeon-sdk`,
//! `pigeon-store`, and every leaf that declares it). A product build must never
//! compile them, so the feature may be enabled from `[dev-dependencies]` only.
//! The rule reads the crates from the workspace: a member whose `[features]`
//! table has the feature is guarded, and a crate that adds one is covered with
//! no change here. The report name of a crate is `<name>-test-support`, with the
//! `pigeon-` prefix of the package dropped.
//!
//! `cargo metadata` lists one entry per dependency kind and target, with
//! `package = "…"` renames and `workspace = true` inheritance already
//! resolved, so every manifest spelling reaches [`check_dependency`] as the
//! same shape: the real package name, the `kind` and the effective `features`.
//! Four ways to enable the feature outside dev-dependencies are covered:
//! - the feature named on a normal or build dependency entry (any `target`);
//! - another feature of the guarded crate that enables it
//!   (`sim = ["test-support"]`);
//! - a feature of the depending crate that forwards it
//!   (`my-feature = ["pigeon-platform/test-support"]`);
//! - the `default` feature of the guarded crate itself, reported on that crate
//!   ([`check_default`]): every build of it would carry the test-only items.
//!
//! The one forward that passes is the `test-support` feature of a guarded
//! crate that forwards to another guarded crate: [`check_default`] and the
//! dependency entries hold the forwarding crate's own feature to
//! dev-dependencies, so the chain stays dev-only. A forward from any other
//! feature is reported where it is written.

use crate::error::Error;
use crate::metadata::{
    Member, array_field, dependency_kind, optional_string_field, string_array_field, string_field,
};
use crate::report::{Report, Rule};
use crate::rules;
use serde_json::Value;
use std::collections::BTreeSet;

/// One workspace crate that declares a `test-support` feature.
pub(crate) struct Guarded<'a> {
    /// The package that owns the feature.
    crate_name: &'a str,
    /// The rule reported for this crate.
    rule: Rule,
    /// The features of the crate that compile the test-only items: its
    /// `test-support` feature and every feature that (transitively) enables it.
    enabling: BTreeSet<String>,
}

/// Every member that declares the feature, in member order, with the features
/// that reach it.
pub(crate) fn guarded_crates<'a>(members: &[Member<'a>]) -> Result<Vec<Guarded<'a>>, Error> {
    let mut guarded = Vec::new();
    for member in members {
        let features = feature_table(member.package)?;
        if features
            .iter()
            .any(|(name, _)| *name == rules::TEST_SUPPORT_FEATURE)
        {
            guarded.push(Guarded {
                crate_name: member.name,
                rule: Rule::test_support(member.name),
                enabling: enabling_features(&features),
            });
        }
    }
    Ok(guarded)
}

/// The features among `features` that compile the test-only items: the
/// `test-support` feature and every feature that (transitively) enables it.
fn enabling_features(features: &[(&str, Vec<&str>)]) -> BTreeSet<String> {
    let mut reaching = BTreeSet::from([rules::TEST_SUPPORT_FEATURE.to_owned()]);
    loop {
        let before = reaching.len();
        for (name, values) in features {
            if values.iter().any(|value| reaching.contains(*value)) {
                reaching.insert((*name).to_owned());
            }
        }
        if reaching.len() == before {
            return reaching;
        }
    }
}

/// Reports a guarded crate whose own `default` feature enables the test-only
/// items. Without this, a crate with no dependent (an application) or a
/// dependent that turns `default-features` off would carry them unreported.
pub(crate) fn check_default(guarded: &Guarded<'_>, report: &mut Report) {
    if guarded.enabling.contains("default") {
        report.push(
            guarded.rule,
            guarded.crate_name,
            format!(
                "Cargo.toml: its `default` feature enables `{}`; the test-only items may be enabled from [dev-dependencies] only (remove it from `default`)",
                rules::TEST_SUPPORT_FEATURE
            ),
        );
    }
}

/// Reports a dependency entry of `member_name` on `guarded`'s crate that
/// enables the test-only items outside `[dev-dependencies]`. Other entries are
/// skipped.
pub(crate) fn check_dependency(
    member_name: &str,
    dependency: &Value,
    guarded: &Guarded<'_>,
    report: &mut Report,
) -> Result<(), Error> {
    if string_field(dependency, "name")? != guarded.crate_name || member_name == guarded.crate_name
    {
        return Ok(());
    }
    let kind = dependency_kind(dependency)?;
    if kind == "dev" {
        return Ok(());
    }
    let enabling = &guarded.enabling;
    let enabled: Vec<&str> = string_array_field(dependency, "features")?
        .into_iter()
        .filter(|feature| enabling.contains(*feature))
        .collect();
    if enabled.is_empty() {
        return Ok(());
    }
    let target = optional_string_field(dependency, "target")?
        .map(|target| format!(" under [target.'{target}']"))
        .unwrap_or_default();
    report.push(
        guarded.rule,
        member_name,
        format!(
            "Cargo.toml: enables {} feature `{}` ({kind}{target}); its test-only items may be enabled from [dev-dependencies] only (move the entry or the feature there)",
            guarded.crate_name,
            enabled.join("`, `"),
        ),
    );
    Ok(())
}

/// Reports a `[features]` entry of `member` that forwards a feature of
/// `guarded`'s crate (`pigeon-platform/test-support`,
/// `alias?/test-support`), whatever the kind of the dependency it names.
pub(crate) fn check_forwarding(
    member: &Member<'_>,
    guarded: &Guarded<'_>,
    report: &mut Report,
) -> Result<(), Error> {
    if member.name == guarded.crate_name {
        return Ok(());
    }

    let mut aliases = BTreeSet::new();
    for dependency in array_field(member.package, "dependencies")? {
        if string_field(dependency, "name")? == guarded.crate_name {
            aliases.insert(
                optional_string_field(dependency, "rename")?
                    .unwrap_or(guarded.crate_name)
                    .to_owned(),
            );
        }
    }
    for (feature, values) in feature_table(member.package)? {
        // The member declares this feature, so it is a guarded crate itself: it may forward
        // its own `test-support` to another guarded crate, because the rule keeps that
        // feature out of product builds.
        if feature == rules::TEST_SUPPORT_FEATURE {
            continue;
        }
        for value in values {
            let Some((alias, forwarded)) = value.split_once('/') else {
                continue;
            };
            let alias = alias.strip_suffix('?').unwrap_or(alias);
            if aliases.contains(alias) && guarded.enabling.contains(forwarded) {
                report.push(
                    guarded.rule,
                    member.name,
                    format!(
                        "Cargo.toml: feature `{feature}` forwards `{value}`; its test-only items may be enabled from [dev-dependencies] only"
                    ),
                );
            }
        }
    }
    Ok(())
}

/// The `[features]` table of `package` as `(feature, values)`, strictly.
fn feature_table(package: &Value) -> Result<Vec<(&str, Vec<&str>)>, Error> {
    let table = package
        .get("features")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::MissingField {
            field: "features".to_owned(),
            expected: "object",
        })?;
    table
        .iter()
        .map(|(name, values)| {
            let values = values
                .as_array()
                .and_then(|items| items.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
                .ok_or_else(|| Error::WrongFieldType {
                    field: format!("features.{name}"),
                    expected: "string array",
                    found: values.to_string(),
                })?;
            Ok((name.as_str(), values))
        })
        .collect()
}
