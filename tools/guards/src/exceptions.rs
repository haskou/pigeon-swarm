// SPDX-License-Identifier: AGPL-3.0-only
//! The allow-list of the transitive-crypto rule (PS-237, ADR 0004 section
//! 6): the only place where a cryptographic toolkit
//! ([`crate::rules::TRANSITIVE_CRYPTO_PATTERNS`]) may be in the dependency
//! closure of a crate other than `pigeon-crypto`.
//!
//! The file is `tools/guards/crypto-exceptions.txt` under the workspace
//! root. It holds blank lines, `#` comments and entries of exactly this
//! shape, with every key present once and in any order:
//!
//! ```text
//! allow member=pigeon-store dependency=rusqlite feature=bundled-sqlcipher-vendored-openssl packages=openssl-src,openssl-sys
//! ```
//!
//! - `member`: the workspace crate that enables the feature;
//! - `dependency`: the package that carries the feature (the gateway);
//! - `feature`: the feature of that package the member enables;
//! - `packages`: the toolkit packages that may be reached below the gateway.
//!
//! Several entries may name the same member (one per feature) or the same
//! dependency (one per member); only the same member, dependency and feature
//! twice is an error.
//!
//! Anything else is an error, never skipped: an unknown key, a missing or
//! repeated key, an empty value, a package that is not a native toolkit per
//! the rule's list, or the same member, dependency and feature twice.

use crate::rules;

/// One allowed exception.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// The workspace crate that enables the feature.
    pub member: String,
    /// The package that carries the feature.
    pub dependency: String,
    /// The feature of [`Exception::dependency`] the member enables.
    pub feature: String,
    /// The toolkit packages that may be reached below the dependency.
    pub packages: Vec<String>,
    /// 1-based line of the entry.
    pub line: usize,
}

/// A line of the allow-list the reader does not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    /// 1-based line.
    pub line: usize,
    /// What is wrong.
    pub reason: String,
}

const KEYS: [&str; 4] = ["member", "dependency", "feature", "packages"];

fn error(line: usize, reason: impl Into<String>) -> FormatError {
    FormatError {
        line,
        reason: reason.into(),
    }
}

/// Every entry of `text`, in file order.
///
/// # Errors
/// On any line that is not blank, a comment or a well-formed entry (see the
/// module docs), or an entry repeated.
pub fn parse(text: &str) -> Result<Vec<Exception>, FormatError> {
    let mut out: Vec<Exception> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = index + 1;
        let content = raw_line.trim();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        let entry = entry(content, line)?;
        if let Some(earlier) = out.iter().find(|earlier| {
            (&earlier.member, &earlier.dependency, &earlier.feature)
                == (&entry.member, &entry.dependency, &entry.feature)
        }) {
            return Err(error(
                line,
                format!(
                    "the same exception is listed twice (first on line {})",
                    earlier.line
                ),
            ));
        }
        out.push(entry);
    }
    Ok(out)
}

fn entry(content: &str, line: usize) -> Result<Exception, FormatError> {
    let mut words = content.split_whitespace();
    if words.next() != Some("allow") {
        return Err(error(
            line,
            format!(
                "expected `allow member=… dependency=… feature=… packages=…`, found `{content}`"
            ),
        ));
    }
    let mut values: [Option<&str>; 4] = [None; 4];
    for word in words {
        let (key, value) = word
            .split_once('=')
            .ok_or_else(|| error(line, format!("expected `key=value`, found `{word}`")))?;
        let slot = KEYS.iter().position(|known| *known == key).ok_or_else(|| {
            error(
                line,
                format!("unknown key `{key}` (known: {})", KEYS.join(", ")),
            )
        })?;
        if values[slot].replace(value).is_some() {
            return Err(error(line, format!("key `{key}` given twice")));
        }
        if !is_plain(value, key == "packages") {
            return Err(error(line, format!("bad value `{value}` for `{key}`")));
        }
    }
    let [
        Some(member),
        Some(dependency),
        Some(feature),
        Some(packages),
    ] = values
    else {
        let missing: Vec<&str> = KEYS
            .iter()
            .zip(values)
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| *key)
            .collect();
        return Err(error(
            line,
            format!("missing key(s): {}", missing.join(", ")),
        ));
    };
    let packages = toolkit_packages(packages, line)?;
    Ok(Exception {
        member: member.to_owned(),
        dependency: dependency.to_owned(),
        feature: feature.to_owned(),
        packages,
        line,
    })
}

/// A non-empty value of package-name characters (and `,` in a list).
fn is_plain(value: &str, list: bool) -> bool {
    !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') || (list && c == ',')
        })
}

/// The packages of a `packages=` list: each one a toolkit per the rule's
/// list, none repeated.
fn toolkit_packages(list: &str, line: usize) -> Result<Vec<String>, FormatError> {
    let mut packages: Vec<String> = Vec::new();
    for package in list.split(',') {
        if package.is_empty() {
            return Err(error(line, "empty package name in `packages`"));
        }
        if !rules::is_transitive_crypto_package(package) {
            return Err(error(
                line,
                format!(
                    "`{package}` is not a native cryptographic toolkit the rule walks for ({}), so there is nothing to allow",
                    rules::TRANSITIVE_CRYPTO_PATTERNS.join(", ")
                ),
            ));
        }
        if packages.iter().any(|earlier| earlier == package) {
            return Err(error(line, format!("package `{package}` listed twice")));
        }
        packages.push(package.to_owned());
    }
    Ok(packages)
}

#[cfg(test)]
mod tests {
    use super::{Exception, parse};

    const ENTRY: &str = "allow member=pigeon-store dependency=rusqlite feature=bundled-sqlcipher-vendored-openssl packages=openssl-src,openssl-sys";

    fn reason(text: &str) -> String {
        parse(text).expect_err("must be rejected").reason
    }

    #[test]
    fn the_documented_entry_is_read() {
        let text = format!("# SPDX\n\n{ENTRY}\n");
        assert_eq!(
            parse(&text).unwrap(),
            vec![Exception {
                member: "pigeon-store".into(),
                dependency: "rusqlite".into(),
                feature: "bundled-sqlcipher-vendored-openssl".into(),
                packages: vec!["openssl-src".into(), "openssl-sys".into()],
                line: 3,
            }]
        );
    }

    #[test]
    fn an_empty_file_is_an_empty_list() {
        for text in ["", "# only a comment\n\n"] {
            let entries = parse(text).unwrap();
            assert!(entries.is_empty(), "{entries:?}");
        }
    }

    #[test]
    fn keys_may_come_in_any_order() {
        let text = "allow packages=openssl-sys feature=f dependency=d member=m";
        assert_eq!(parse(text).unwrap()[0].member, "m");
    }

    #[test]
    fn a_line_that_is_not_an_entry_is_an_error() {
        assert!(reason("pigeon-store rusqlite").contains("expected `allow"));
        assert!(
            reason("deny member=a dependency=b feature=c packages=openssl")
                .contains("expected `allow")
        );
        assert!(reason("allow").contains("missing key(s)"));
    }

    #[test]
    fn an_unknown_key_is_an_error() {
        let text = format!("{ENTRY} reason=because");
        assert!(reason(&text).contains("unknown key `reason`"));
    }

    #[test]
    fn a_missing_key_is_an_error_naming_it() {
        let text = "allow member=a dependency=b packages=openssl";
        assert!(reason(text).contains("missing key(s): feature"));
    }

    #[test]
    fn a_repeated_key_is_an_error() {
        assert!(reason(&format!("{ENTRY} member=other")).contains("given twice"));
    }

    #[test]
    fn a_word_without_equals_is_an_error() {
        assert!(reason(&format!("{ENTRY} stray")).contains("expected `key=value`"));
    }

    #[test]
    fn empty_and_odd_values_are_errors() {
        assert!(
            reason("allow member= dependency=b feature=c packages=openssl").contains("bad value")
        );
        assert!(
            reason("allow member=a dependency=b feature=c packages=openssl,")
                .contains("empty package")
        );
        assert!(
            reason("allow member=a/b dependency=b feature=c packages=openssl")
                .contains("bad value")
        );
        assert!(
            reason("allow member=a dependency=b,c feature=c packages=openssl")
                .contains("bad value")
        );
    }

    #[test]
    fn a_package_that_is_not_a_native_toolkit_is_an_error() {
        let text = "allow member=a dependency=b feature=c packages=openssl-sys,rustls";
        assert!(reason(text).contains("`rustls` is not a native cryptographic toolkit"));
    }

    #[test]
    fn a_repeated_package_is_an_error() {
        let text = "allow member=a dependency=b feature=c packages=openssl-sys,openssl-sys";
        assert!(reason(text).contains("listed twice"));
    }

    #[test]
    fn the_same_exception_twice_is_an_error_with_the_first_line() {
        let text = format!("{ENTRY}\n{ENTRY}\n");
        let error = parse(&text).unwrap_err();
        assert_eq!(error.line, 2);
        assert!(error.reason.contains("first on line 1"));
    }
}
