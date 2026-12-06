// SPDX-License-Identifier: AGPL-3.0-only
//! The `test-support` features of `pigeon-platform`, `pigeon-crypto`,
//! `pigeon-sdk` and `pigeon-darwin` ([`Rule::PlatformTestSupport`],
//! [`Rule::CryptoTestSupport`], [`Rule::SdkTestSupport`],
//! [`Rule::DarwinTestSupport`]).
//!
//! `pigeon-platform` exposes its test doubles (`FixedClock`, `ManualClock`),
//! `pigeon-crypto` its test-only constructors
//! (`TemporaryIdentity::generate_with_registration_id`) and `pigeon-sdk` the
//! device-key accessor of its integration tests (`Profile::device_key_for_test`)
//! and `pigeon-darwin` the attacher of the attach tests (`test_support::try_attach`)
//! behind a `test-support` feature. A product build must never compile them, so
//! the feature may be enabled from `[dev-dependencies]` only.
//!
//! `cargo metadata` lists one entry per dependency kind and target, with
//! `package = "…"` renames and `workspace = true` inheritance already
//! resolved, so every manifest spelling reaches [`check_dependency`] as the
//! same shape: the real package name, the `kind` and the effective `features`.
//! Four ways to enable the feature outside dev-dependencies are covered:
//! - the feature named on a normal or build dependency entry (any `target`);
//! - another feature of the guarded crate that enables it
//!   (`sim = ["test-support"]`);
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

/// One workspace crate whose `test-support` feature must stay out of product
/// builds.
pub(crate) struct Guarded {
    /// The package that owns the feature.
    crate_name: &'static str,
    /// The rule reported for this crate.
    rule: Rule,
    /// What the feature exposes, for the report.
    exposes: &'static str,
}

/// The guarded crates: the platform test doubles, the crypto test-only
/// constructors, the sdk device-key accessor and the darwin attacher.
const GUARDED: &[Guarded] = &[
    Guarded {
        crate_name: rules::PLATFORM_CRATE,
        rule: Rule::PlatformTestSupport,
        exposes: "the test doubles",
    },
    Guarded {
        crate_name: rules::CRYPTO_CRATE,
        rule: Rule::CryptoTestSupport,
        exposes: "the test-only constructors",
    },
    Guarded {
        crate_name: rules::SDK_CRATE,
        rule: Rule::SdkTestSupport,
        exposes: "the device-key accessor",
    },
    Guarded {
        crate_name: rules::DARWIN_CRATE,
        rule: Rule::DarwinTestSupport,
        exposes: "the attacher of the attach tests",
    },
];

/// Every guarded crate, in report order.
pub(crate) fn guarded_crates() -> impl Iterator<Item = &'static Guarded> {
    GUARDED.iter()
}

/// The features of `guarded`'s crate that compile the test-only items: its
/// `test-support` feature and every feature that (transitively) enables it.
/// When the crate is not a member, just the feature itself.
pub(crate) fn enabling_features(
    members: &[Member<'_>],
    guarded: &Guarded,
) -> Result<BTreeSet<String>, Error> {
    let mut reaching = BTreeSet::from([rules::TEST_SUPPORT_FEATURE.to_owned()]);
    let Some(guarded_member) = members
        .iter()
        .find(|member| member.name == guarded.crate_name)
    else {
        return Ok(reaching);
    };
    let features = feature_table(guarded_member.package)?;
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

/// Reports a dependency entry of `member_name` on `guarded`'s crate that
/// enables the test-only items outside `[dev-dependencies]`. Other entries are
/// skipped.
pub(crate) fn check_dependency(
    member_name: &str,
    dependency: &Value,
    guarded: &Guarded,
    enabling: &BTreeSet<String>,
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
        guarded.rule,
        member_name,
        format!(
            "Cargo.toml: enables {} feature `{}` ({kind}{target}); {} may be enabled from [dev-dependencies] only (move the entry or the feature there)",
            guarded.crate_name,
            enabled.join("`, `"),
            guarded.exposes,
        ),
    );
    Ok(())
}

/// Reports a `[features]` entry of `member` that forwards a feature of
/// `guarded`'s crate (`pigeon-platform/test-support`,
/// `alias?/test-support`), whatever the kind of the dependency it names.
pub(crate) fn check_forwarding(
    member: &Member<'_>,
    guarded: &Guarded,
    enabling: &BTreeSet<String>,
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
        for value in values {
            let Some((alias, forwarded)) = value.split_once('/') else {
                continue;
            };
            let alias = alias.strip_suffix('?').unwrap_or(alias);
            if aliases.contains(alias) && enabling.contains(forwarded) {
                report.push(
                    guarded.rule,
                    member.name,
                    format!(
                        "Cargo.toml: feature `{feature}` forwards `{value}`; {} may be enabled from [dev-dependencies] only",
                        guarded.exposes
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
