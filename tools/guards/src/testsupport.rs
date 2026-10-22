// SPDX-License-Identifier: AGPL-3.0-only
//! The `test-support` feature of `pigeon-platform` ([`Rule::PlatformTestSupport`]).
//!
//! `pigeon-platform` exposes its test doubles (`FixedClock`, `ManualClock`)
//! behind the `test-support` feature. A product build must never compile
//! them, so the feature may be enabled from `[dev-dependencies]` only.
//!
//! `cargo metadata` lists one entry per dependency kind and target, with
//! `package = "…"` renames and `workspace = true` inheritance already
//! resolved, so every manifest spelling reaches [`check`] as the same
//! shape: the real package name, the `kind` and the effective `features`.
//! Four ways to enable the feature outside dev-dependencies are covered:
//! - the feature named on a normal or build dependency entry (any `target`);
//! - another `pigeon-platform` feature that enables it (`sim = ["test-support"]`);
//! - the implicit `default` feature when it reaches it and
//!   `default-features` is not turned off;
//! - a feature of the depending crate that forwards it
//!   (`my-feature = ["pigeon-platform/test-support"]`).
//!
//! A feature of the depending crate that is itself enabled only from a dev
//! build is not tracked: the forward is reported where it is written.

use crate::error::Error;
use crate::metadata::{
    Member, array_field, dependency_kind, optional_string_field, string_array_field, string_field,
};
use crate::report::{Report, Rule};
use crate::rules;
use serde_json::Value;
use std::collections::BTreeSet;

/// The features of `pigeon-platform` that compile the test doubles: the
/// `test-support` feature and every platform feature that (transitively)
/// enables it. When `pigeon-platform` is not a member, just the feature
/// itself.
pub(crate) fn enabling_features(members: &[Member<'_>]) -> Result<BTreeSet<String>, Error> {
    let mut reaching = BTreeSet::from([rules::PLATFORM_TEST_SUPPORT_FEATURE.to_owned()]);
    let Some(platform) = members
        .iter()
        .find(|member| member.name == rules::PLATFORM_CRATE)
    else {
        return Ok(reaching);
    };
    let features = feature_table(platform.package)?;
    loop {
        let before = reaching.len();
        for (name, values) in &features {
            if values.iter().any(|value| reaching.contains(*value)) {
                reaching.insert((*name).to_owned());
            }
        }
        if reaching.len() == before {
            return Ok(reaching);
        }
    }
}

/// Reports a `pigeon-platform` dependency entry of `member` that enables
/// the test doubles outside `[dev-dependencies]`. Other entries are skipped.
pub(crate) fn check_dependency(
    member_name: &str,
    dependency: &Value,
    enabling: &BTreeSet<String>,
    report: &mut Report,
) -> Result<(), Error> {
    if string_field(dependency, "name")? != rules::PLATFORM_CRATE
        || member_name == rules::PLATFORM_CRATE
    {
        return Ok(());
    }
    let kind = dependency_kind(dependency)?;
    if kind == "dev" {
        return Ok(());
    }
    let mut enabled: Vec<&str> = string_array_field(dependency, "features")?
        .into_iter()
        .filter(|feature| enabling.contains(*feature))
        .collect();
    let uses_default = dependency
        .get("uses_default_features")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::MissingField {
            field: "uses_default_features".to_owned(),
            expected: "boolean",
        })?;
    if uses_default && enabling.contains("default") {
        enabled.push("default");
    }
    if enabled.is_empty() {
        return Ok(());
    }
    let target = optional_string_field(dependency, "target")?
        .map(|target| format!(" under [target.'{target}']"))
        .unwrap_or_default();
    report.push(
        Rule::PlatformTestSupport,
        member_name,
        format!(
            "Cargo.toml: enables {} feature `{}` ({kind}{target}); the test doubles may be enabled from [dev-dependencies] only (move the entry or the feature there)",
            rules::PLATFORM_CRATE,
            enabled.join("`, `"),
        ),
    );
    Ok(())
}

/// Reports a `[features]` entry of `member` that forwards a
/// `pigeon-platform` feature of `enabling` (`pigeon-platform/test-support`,
/// `alias?/test-support`), whatever the kind of the dependency it names.
pub(crate) fn check_forwarding(
    member: &Member<'_>,
    enabling: &BTreeSet<String>,
    report: &mut Report,
) -> Result<(), Error> {
    if member.name == rules::PLATFORM_CRATE {
        return Ok(());
    }
    let mut aliases = BTreeSet::new();
    for dependency in array_field(member.package, "dependencies")? {
        if string_field(dependency, "name")? == rules::PLATFORM_CRATE {
            aliases.insert(
                optional_string_field(dependency, "rename")?
                    .unwrap_or(rules::PLATFORM_CRATE)
                    .to_owned(),
            );
        }
    }
    for (feature, values) in feature_table(member.package)? {
        for value in values {
            let Some((alias, forwarded)) = value.split_once('/') else {
                continue;
            };
            let alias = alias.strip_suffix('?').unwrap_or(alias);
            if aliases.contains(alias) && enabling.contains(forwarded) {
                report.push(
                    Rule::PlatformTestSupport,
                    member.name,
                    format!(
                        "Cargo.toml: feature `{feature}` forwards `{value}`; the {} test doubles may be enabled from [dev-dependencies] only",
                        rules::PLATFORM_CRATE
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
