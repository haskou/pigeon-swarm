// SPDX-License-Identifier: AGPL-3.0-only
//! The audit clippy pass over the key adapter (PS-796 criterion 12, SL-PS785-r2 finding 3).
//!
//! `crates/crypto/src/keys/mod.rs` switches `clippy::disallowed_types` and `clippy::disallowed_methods`
//! off for the whole adapter, because the adapter is the one place that names libsignal's key types. The
//! switch is lint-wide, so in the normal clippy pass it also silences every other row of
//! `crates/crypto/clippy.toml` inside `src/keys` (`SystemTime::now`, the argon2 and ML-DSA rows). The
//! switch is `#![cfg_attr(not(pigeon_keys_audit), allow(...))]`: this pass compiles `pigeon-crypto` with
//! `--cfg pigeon_keys_audit`, which lifts it, against a `clippy.toml` generated from the real one without
//! the rows tagged `(PS-785)` (the key bans). What clippy reports there is exactly what the adapter may
//! not do: resolved paths, so a `use ... as`, `<T>::now()` or a method call is seen like any other.
//!
//! The pass runs [`PASSES`]: the default features and `--features test-support`, each in the dev profile and
//! in the release profile (PS-796 SL-PS796-r4 N2, criterion 15). The default-feature runs lint the library
//! alone (`--lib`): the crate has a dev-dependency on itself with `test-support`, so a run that builds a dev
//! unit (`--all-targets`) compiles it with the feature on and never sees the shipped product, the
//! `cfg(not(feature = "test-support"))` branch (PS-964). The test-support runs lint every target. A
//! `cfg(not(debug_assertions))` branch exists only in the release runs; the closed cfg set of the adapter
//! admits the first and refuses the second, and the release runs keep the pass honest if a cfg ever
//! reaches the adapter by a route the parser pass cannot read.
//!
//! This is the one place that points clippy at another configuration directory, on purpose and for this
//! pass only (the guard `Rule::ClippyBans` pins the self-test `tools/dev/clippy-conf-dir-selftest.sh`,
//! which names this exception).

use crate::cfg_rules::AUDIT_ATOM;
use crate::rows::LIBSIGNAL_CRATE_PREFIX;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use toml::{Table, Value};

/// The tag in the `reason` of a row that only the key adapter may step over.
pub const ADAPTER_TAG: &str = "(PS-785)";

/// The configuration file the pass filters, relative to the repository root.
pub const CLIPPY_TOML: &str = "crates/crypto/clippy.toml";

/// The package the pass checks.
pub const PACKAGE: &str = "pigeon-crypto";

/// The features the extra passes turn on: the ones the adapter has code behind (`feature = "test-support"`).
/// The default-feature passes turn on none and build the library alone, so `not(feature = "test-support")`
/// is compiled there and only there: a run with a dev unit would enable the feature through the self
/// dev-dependency of the crate (PS-832, PS-964). `--all-features` is not used because
/// `lint-negative-controls` compiles deliberate violations of every `clippy.toml` row (`tests/forbidden_ml_dsa_seed_calls.rs`), which must never build clean. A test pins
/// the feature table of the crate, so a new feature has to be classified here.
pub const AUDIT_FEATURES: &str = "test-support";

/// The features of the package that the pass does not turn on, on purpose (see [`AUDIT_FEATURES`]).
pub const EXCLUDED_FEATURES: [&str; 1] = ["lint-negative-controls"];

/// One clippy run of the audit pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    /// The features to turn on (`--features`), `None` for the default features only.
    pub features: Option<&'static str>,
    /// The release profile (`--release`, `debug_assertions` off) instead of the dev profile.
    pub release: bool,
}

impl Pass {
    /// A short name for messages: `default dev`, `test-support release`.
    #[must_use]
    pub fn label(&self) -> String {
        format!(
            "{} {}",
            self.features.unwrap_or("default"),
            if self.release { "release" } else { "dev" }
        )
    }
}

/// Every run of the pass: both feature sets in both profiles. The default-feature runs (library only) see
/// the branch `not(feature = "test-support")`, the release runs see `not(debug_assertions)`, and each branch
/// is invisible to the other runs; the test-support runs also build the test targets.
pub const PASSES: [Pass; 4] = [
    Pass {
        features: None,
        release: false,
    },
    Pass {
        features: Some(AUDIT_FEATURES),
        release: false,
    },
    Pass {
        features: None,
        release: true,
    },
    Pass {
        features: Some(AUDIT_FEATURES),
        release: true,
    },
];

/// Why the pass could not run or the generated file is wrong. Every case fails the pass.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditError {
    /// The source file is not readable TOML.
    #[error("{0}")]
    Source(String),
    /// A row of a `disallowed-*` array is neither a string nor a table with a string `path`.
    #[error("row {index} of `{key}` has no string `path`")]
    BadRow {
        /// The array.
        key: String,
        /// The position in the array.
        index: usize,
    },
    /// A row carries [`ADAPTER_TAG`] but its path is not a libsignal item. The tag removes a row from the
    /// audit pass, so it is held to the key rows: a free-text edit of a `reason` must not switch a
    /// non-key ban (`SystemTime::now`) off inside `src/keys`.
    #[error(
        "the row `{path}` carries {ADAPTER_TAG} but is not a `{LIBSIGNAL_CRATE_PREFIX}*` path: only key rows may be removed from the audit pass"
    )]
    TaggedRowOutsideLibsignal {
        /// The path of the row.
        path: String,
    },
    /// The file has no row tagged for the adapter, so the pass would check what the main pass checks.
    #[error("{CLIPPY_TOML} has no row tagged {ADAPTER_TAG}: the filter would remove nothing")]
    NothingTagged,
    /// The generated file does not hold exactly the untagged rows of the source.
    #[error("the generated configuration is wrong: {0}")]
    Generated(String),
    /// A file operation or the clippy process failed.
    #[error("{0}")]
    Io(String),
}

/// The generated configuration and what the filter did.
#[derive(Debug, PartialEq, Eq)]
pub struct Generated {
    /// The text of the generated `clippy.toml`.
    pub text: String,
    /// Rows kept (not tagged).
    pub kept: usize,
    /// Rows removed (tagged).
    pub removed: usize,
}

fn is_row_array(key: &str, value: &Value) -> bool {
    key.starts_with("disallowed-") && value.is_array()
}

/// True when the row's `reason` carries [`ADAPTER_TAG`]. A plain string row has no reason and is kept.
fn tagged(row: &Value) -> bool {
    row.get("reason")
        .and_then(Value::as_str)
        .is_some_and(|reason| reason.contains(ADAPTER_TAG))
}

fn row_path(row: &Value) -> Option<&str> {
    row.as_str()
        .or_else(|| row.get("path").and_then(Value::as_str))
}

/// Every row of every `disallowed-*` array as (key, row), in file order.
fn rows(table: &Table) -> Result<Vec<(String, Value)>, AuditError> {
    let mut found = Vec::new();
    for (key, value) in table {
        if !is_row_array(key, value) {
            continue;
        }
        for (index, row) in value.as_array().into_iter().flatten().enumerate() {
            if row_path(row).is_none() {
                return Err(AuditError::BadRow {
                    key: key.clone(),
                    index,
                });
            }
            found.push((key.clone(), row.clone()));
        }
    }
    Ok(found)
}

/// Generates the audit configuration: the source with every row tagged [`ADAPTER_TAG`] removed from its
/// `disallowed-*` arrays and every other key and row kept. The result is read back and compared with the
/// source: it must hold exactly the untagged rows, none tagged, and nothing else may have changed, so a
/// filter that drops an untagged row, or keeps a tagged one, fails here.
///
/// # Errors
/// The source is not valid, has a malformed row or no tagged row, or the check of the result fails.
pub fn generate(source: &str) -> Result<Generated, AuditError> {
    let table: Table = source
        .parse()
        .map_err(|error: toml::de::Error| AuditError::Source(error.to_string()))?;
    let source_rows = rows(&table)?;
    refuse_tagged_rows_outside_libsignal(&source_rows)?;
    let mut output = table.clone();
    let mut removed = 0;
    for (key, value) in &mut output {
        if !is_row_array(key, value) {
            continue;
        }
        let Some(array) = value.as_array_mut() else {
            continue;
        };
        let before = array.len();
        array.retain(|row| !tagged(row));
        removed += before - array.len();
    }
    if removed == 0 {
        return Err(AuditError::NothingTagged);
    }
    let text =
        toml::to_string(&output).map_err(|error| AuditError::Generated(error.to_string()))?;
    check(&table, &source_rows, &text, removed)?;
    let kept = source_rows.len() - removed;
    Ok(Generated {
        text,
        kept,
        removed,
    })
}

/// Positive rule for the tag: a row that carries it is a key row, whose path starts at a libsignal crate.
fn refuse_tagged_rows_outside_libsignal(source_rows: &[(String, Value)]) -> Result<(), AuditError> {
    for (_, row) in source_rows {
        let path = row_path(row).unwrap_or_default();
        if tagged(row) && !path.starts_with(LIBSIGNAL_CRATE_PREFIX) {
            return Err(AuditError::TaggedRowOutsideLibsignal {
                path: path.to_owned(),
            });
        }
    }
    Ok(())
}

/// Reads the generated text back and compares it with the source.
fn check(
    source: &Table,
    source_rows: &[(String, Value)],
    text: &str,
    removed: usize,
) -> Result<(), AuditError> {
    let wrong = |message: String| Err(AuditError::Generated(message));
    let read: Table = text
        .parse()
        .map_err(|error: toml::de::Error| AuditError::Generated(error.to_string()))?;
    let read_rows = rows(&read)?;
    let untagged: Vec<&(String, Value)> =
        source_rows.iter().filter(|(_, row)| !tagged(row)).collect();
    if read_rows.iter().any(|(_, row)| tagged(row)) {
        return wrong("a tagged row is still in it".to_owned());
    }
    if read_rows.len() != untagged.len() || !untagged.iter().all(|row| read_rows.contains(row)) {
        return wrong(format!(
            "it holds {} rows, the source has {} untagged rows (an untagged row was dropped or invented)",
            read_rows.len(),
            untagged.len()
        ));
    }
    if source_rows.len() - read_rows.len() != removed {
        return wrong("the number of removed rows does not match".to_owned());
    }
    for (key, value) in source {
        if !is_row_array(key, value) && read.get(key) != Some(value) {
            return wrong(format!("the key `{key}` changed"));
        }
    }
    if read.keys().any(|key| !source.contains_key(key)) {
        return wrong("it has a key the source does not".to_owned());
    }
    Ok(())
}

/// Writes the generated configuration as `clippy.toml` into `directory` (created if missing).
///
/// # Errors
/// The source file is unreadable, the generation fails or the file cannot be written.
pub fn write_configuration(root: &Path, directory: &Path) -> Result<Generated, AuditError> {
    let source_path = root.join(CLIPPY_TOML);
    let source = std::fs::read_to_string(&source_path).map_err(|error| {
        AuditError::Io(format!("cannot read {}: {error}", source_path.display()))
    })?;
    let generated = generate(&source)?;
    std::fs::create_dir_all(directory).map_err(|error| {
        AuditError::Io(format!("cannot create {}: {error}", directory.display()))
    })?;
    let target = directory.join("clippy.toml");
    std::fs::write(&target, &generated.text)
        .map_err(|error| AuditError::Io(format!("cannot write {}: {error}", target.display())))?;
    Ok(generated)
}

/// Reads `directory/clippy.toml` back and requires it to be the generated text: clippy named a
/// directory without that file would fall back to another configuration or to none, and the pass would
/// check less than it claims without saying so.
///
/// # Errors
/// The file is missing, unreadable or differs from `generated`.
pub fn verify_written(directory: &Path, generated: &Generated) -> Result<(), AuditError> {
    let path = directory.join("clippy.toml");
    let text = std::fs::read_to_string(&path)
        .map_err(|error| AuditError::Io(format!("cannot read back {}: {error}", path.display())))?;
    if text == generated.text {
        Ok(())
    } else {
        Err(AuditError::Generated(format!(
            "{} is not the configuration that was generated",
            path.display()
        )))
    }
}

/// The clippy command of one run of the pass, run in `root`: `pigeon-crypto` with the library alone for the
/// default features and every target for `test-support` (one target selection per run, see the module
/// documentation), the features and profile of `pass`, the audit cfg set, and `configuration` as the
/// configuration directory (this pass only). `--no-deps` keeps the generated configuration off the workspace dependencies
/// (`pigeon-platform`), which answer to their own rows; the adapter and the code it expands stay judged.
#[must_use]
pub fn clippy_command(root: &Path, configuration: &Path, pass: Pass) -> Command {
    let mut command = Command::new("cargo");
    command
        .current_dir(root)
        .args(["clippy", "--locked", "-p", PACKAGE, "--no-deps"])
        .arg(pass.features.map_or("--lib", |_| "--all-targets"))
        .args(pass.release.then_some("--release"))
        .args(
            pass.features
                .map(|features| format!("--features={features}")),
        )
        .args(["--", "--cfg", AUDIT_ATOM, "-D", "warnings"])
        .env("CLIPPY_CONF_DIR", configuration);
    command
}

/// The command that removes `pigeon-crypto` from the target folder in the profile of `pass`, run in `root`.
/// Cargo decides that a unit is fresh from the mtime of its sources against the build time it recorded, so
/// an edit with an old mtime (`rsync -a`, `touch -d`, a restored copy) would leave the result of an earlier
/// run standing on a reused target folder; the clean makes every run compile the adapter again (PS-953).
#[must_use]
pub fn clean_command(root: &Path, pass: Pass) -> Command {
    let mut command = Command::new("cargo");
    command
        .current_dir(root)
        .args(["clean", "--locked", "-p", PACKAGE])
        .args(pass.release.then_some("--release"));
    command
}

/// The two commands of one run of the pass, in the order they run.
#[derive(Debug)]
pub struct PassCommands {
    /// Removes the package from the target folder in the profile of the run; a refusal ends the pass.
    pub clean: Command,
    /// The lint run itself.
    pub lint: Command,
}

/// The commands of one run: the clean first, then the lint with the generated configuration.
#[must_use]
pub fn pass_commands(root: &Path, configuration: &Path, pass: Pass) -> PassCommands {
    PassCommands {
        clean: clean_command(root, pass),
        lint: clippy_command(root, configuration, pass),
    }
}

/// Runs the whole pass: generates the configuration below `directory` and, once per entry of [`PASSES`],
/// cleans the package in the profile of the entry and then runs clippy with the configuration. A clean that
/// fails ends the pass at once (a lint after it could judge a stale build); every lint run is made, so one
/// report names every run that failed.
///
/// # Errors
/// The configuration cannot be generated, a clean or clippy cannot start, a clean fails, or clippy reports
/// anything in some run.
pub fn run(root: &Path, directory: &Path) -> Result<Generated, AuditError> {
    let generated = write_configuration(root, directory)?;
    verify_written(directory, &generated)?;
    let mut failed = Vec::new();
    for pass in PASSES {
        let PassCommands {
            mut clean,
            mut lint,
        } = pass_commands(root, directory, pass);
        let cleaned = clean
            .status()
            .map_err(|error| AuditError::Io(format!("cannot start cargo clean: {error}")))?;
        if !cleaned.success() {
            return Err(AuditError::Io(format!(
                "cargo clean of {PACKAGE} failed ({cleaned}) before the {} run",
                pass.label()
            )));
        }
        let status = lint
            .status()
            .map_err(|error| AuditError::Io(format!("cannot start cargo clippy: {error}")))?;
        if !status.success() {
            failed.push(format!("{} ({status})", pass.label()));
        }
    }
    if failed.is_empty() {
        Ok(generated)
    } else {
        Err(AuditError::Io(format!(
            "the audit clippy pass found code in src/keys that the {PACKAGE} clippy.toml forbids, in: {}",
            failed.join(", ")
        )))
    }
}

/// A one-line summary of what the generated file holds, for the log.
#[must_use]
pub fn summary(generated: &Generated, directory: &Path) -> String {
    let mut line = String::new();
    let _ = write!(
        line,
        "audit configuration {}: {} rows kept, {} key rows removed",
        directory.join("clippy.toml").display(),
        generated.kept,
        generated.removed
    );
    line
}

/// The default folder for the generated configuration: next to the cargo target directory.
#[must_use]
pub fn default_directory(target_directory: Option<&std::ffi::OsStr>) -> PathBuf {
    let base = target_directory.map_or_else(|| PathBuf::from("target"), PathBuf::from);
    base.join("keylint-audit")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = r#"
allow-unwrap-in-tests = true
disallowed-types = [
  { path = "libsignal_core::curve::PublicKey", reason = "key type (PS-785)" },
  { path = "argon2::Argon2", reason = "only kdf" },
  "std::string::String",
]
disallowed-methods = [
  { path = "std::time::SystemTime::now", reason = "inject a Clock" },
  { path = "libsignal_protocol::sealed_sender_decrypt", reason = "takes a key type (PS-785)" },
  { path = "no::reason::here" },
]
"#;

    fn rows_of(text: &str) -> Vec<String> {
        let table: Table = text.parse().expect("toml");
        rows(&table)
            .expect("rows")
            .iter()
            .filter_map(|(_, row)| row_path(row).map(str::to_owned))
            .collect()
    }

    #[test]
    fn tagged_rows_are_removed_and_every_other_row_and_key_is_kept() {
        let generated = generate(SOURCE).expect("generate");
        assert_eq!((generated.kept, generated.removed), (4, 2));
        let mut kept = rows_of(&generated.text);
        kept.sort();
        assert_eq!(
            kept,
            [
                "argon2::Argon2",
                "no::reason::here",
                "std::string::String",
                "std::time::SystemTime::now"
            ]
        );
        assert!(generated.text.contains("allow-unwrap-in-tests = true"));
    }

    #[test]
    fn a_source_without_a_tagged_row_is_refused_because_the_pass_would_check_nothing_new() {
        let source = "disallowed-methods = [{ path = \"a::b\", reason = \"x\" }]\n";
        assert_eq!(generate(source), Err(AuditError::NothingTagged));
    }

    #[test]
    fn malformed_input_is_refused() {
        assert!(matches!(generate("not toml ["), Err(AuditError::Source(_))));
        assert!(matches!(
            generate("disallowed-types = [{ reason = \"(PS-785)\" }]\n"),
            Err(AuditError::BadRow { index: 0, .. })
        ));
        assert!(matches!(
            generate("disallowed-types = [1]\n"),
            Err(AuditError::BadRow { .. })
        ));
    }

    #[test]
    fn the_tag_in_a_path_or_elsewhere_than_the_reason_does_not_remove_a_row() {
        let source = "disallowed-methods = [\n  { path = \"a::b(PS-785)\", reason = \"x\" },\n  { path = \"libsignal_core::c::d\", reason = \"(PS-785)\" },\n]\n";
        let generated = generate(source).expect("generate");
        assert_eq!(rows_of(&generated.text), ["a::b(PS-785)"]);
    }

    #[test]
    fn a_row_tagged_for_the_adapter_that_is_not_a_libsignal_path_is_refused() {
        // A free-text edit of the reason of a non-key ban would remove it from the audit pass.
        for path in [
            "std::time::SystemTime::now",
            "argon2::Argon2",
            "libsignal::x",
            "my_libsignal_core::curve::PublicKey",
            "",
        ] {
            let source = format!(
                "disallowed-methods = [\n  {{ path = \"libsignal_core::k::Real\", reason = \"key (PS-785)\" }},\n  {{ path = \"{path}\", reason = \"a ban (PS-785)\" }},\n]\n"
            );
            assert_eq!(
                generate(&source),
                Err(AuditError::TaggedRowOutsideLibsignal {
                    path: path.to_owned()
                }),
                "{path}"
            );
        }
        // The same path without the tag is an ordinary row.
        let untagged = "disallowed-methods = [\n  { path = \"libsignal_core::k::Real\", reason = \"key (PS-785)\" },\n  { path = \"std::time::SystemTime::now\", reason = \"a ban\" },\n]\n";
        assert!(generate(untagged).is_ok());
    }

    #[test]
    fn the_check_catches_a_filter_that_drops_an_untagged_row_or_keeps_a_tagged_one() {
        let table: Table = SOURCE.parse().expect("toml");
        let source_rows = rows(&table).expect("rows");
        // A filter that dropped `SystemTime::now` as well.
        let mut dropped: Table = SOURCE.parse().expect("toml");
        for (key, value) in &mut dropped {
            if is_row_array(key, value)
                && let Some(array) = value.as_array_mut()
            {
                array.retain(|row| {
                    !tagged(row) && row_path(row) != Some("std::time::SystemTime::now")
                });
            }
        }
        let dropped_text = toml::to_string(&dropped).expect("text");
        assert!(matches!(
            check(&table, &source_rows, &dropped_text, 2),
            Err(AuditError::Generated(_))
        ));
        // A filter that kept every row.
        assert!(matches!(
            check(&table, &source_rows, SOURCE, 2),
            Err(AuditError::Generated(_))
        ));
        // A filter that lost the plain keys.
        let mut bare: Table = SOURCE.parse().expect("toml");
        bare.remove("allow-unwrap-in-tests");
        for (key, value) in &mut bare {
            if is_row_array(key, value)
                && let Some(array) = value.as_array_mut()
            {
                array.retain(|row| !tagged(row));
            }
        }
        let bare_text = toml::to_string(&bare).expect("text");
        assert!(matches!(
            check(&table, &source_rows, &bare_text, 2),
            Err(AuditError::Generated(_))
        ));
    }

    #[test]
    fn the_real_clippy_toml_of_the_adapter_crate_filters_cleanly() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../crates/crypto/clippy.toml");
        let Ok(source) = std::fs::read_to_string(&path) else {
            // The support crate is also built in a copy of the tools folder alone.
            return;
        };
        let generated = generate(&source).expect("the real file filters");
        assert!(generated.removed > 100, "{}", generated.removed);
        assert!(
            rows_of(&generated.text)
                .iter()
                .any(|path| path == "std::time::SystemTime::now")
        );
    }

    #[test]
    fn every_feature_of_the_adapter_crate_is_either_audited_or_excluded_on_purpose() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../crates/crypto/Cargo.toml");
        let Ok(source) = std::fs::read_to_string(&path) else {
            return;
        };
        let manifest: Table = source.parse().expect("the manifest is TOML");
        let features: std::collections::BTreeSet<String> = manifest["features"]
            .as_table()
            .expect("a features table")
            .keys()
            .cloned()
            .collect();
        let classified: std::collections::BTreeSet<String> = AUDIT_FEATURES
            .split(',')
            .chain(EXCLUDED_FEATURES)
            .map(str::to_owned)
            .collect();
        assert_eq!(
            features, classified,
            "a new feature of pigeon-crypto must be audited (AUDIT_FEATURES) or excluded on purpose"
        );
    }

    fn arguments_of(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn the_audit_pass_cleans_pigeon_crypto_in_each_profile_first() {
        for pass in PASSES {
            let commands = pass_commands(Path::new("/root"), Path::new("/target/audit"), pass);
            let arguments = arguments_of(&commands.clean);
            assert_eq!(arguments.first().map(String::as_str), Some("clean"));
            assert!(arguments.windows(2).any(|pair| pair == ["-p", PACKAGE]));
            assert_eq!(arguments.contains(&"--release".to_owned()), pass.release);
            assert_eq!(commands.clean.get_program(), "cargo");
            assert_eq!(commands.clean.get_current_dir(), Some(Path::new("/root")));
            assert_eq!(
                commands.clean.get_envs().count(),
                0,
                "the clean carries no configuration directory"
            );
            assert_eq!(
                format!("{:?}", commands.lint),
                format!(
                    "{:?}",
                    clippy_command(Path::new("/root"), Path::new("/target/audit"), pass)
                ),
                "the lint run is the unchanged command"
            );
        }
    }

    #[test]
    fn the_clean_of_a_profile_removes_that_profile_only() {
        let dev = Pass {
            features: None,
            release: false,
        };
        let release = Pass {
            features: None,
            release: true,
        };
        let release_flag = "--release".to_owned();
        assert!(!arguments_of(&clean_command(Path::new("/root"), dev)).contains(&release_flag));
        assert!(arguments_of(&clean_command(Path::new("/root"), release)).contains(&release_flag));
    }

    #[test]
    fn the_command_sets_the_cfg_and_the_configuration_for_this_pass_only() {
        let pass = Pass {
            features: Some(AUDIT_FEATURES),
            release: false,
        };
        let command = clippy_command(Path::new("/root"), Path::new("/target/audit"), pass);
        let arguments = arguments_of(&command);
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair == ["--cfg", AUDIT_ATOM])
        );
        assert!(arguments.contains(&format!("--features={AUDIT_FEATURES}")));
        assert!(!arguments.contains(&"--all-features".to_owned()));
        assert!(!arguments.contains(&"--release".to_owned()));
        assert!(arguments.contains(&"--all-targets".to_owned()));
        let envs: Vec<_> = command.get_envs().collect();
        assert_eq!(envs.len(), 1, "{envs:?}");
        // The name of the variable is pinned by tools/dev/clippy-conf-dir-selftest.sh (one mention in
        // this folder); the value must be the directory that was written.
        assert_eq!(envs[0].1, Some(Path::new("/target/audit").as_os_str()));
        assert_eq!(command.get_current_dir(), Some(Path::new("/root")));
    }

    #[test]
    fn the_passes_cover_both_feature_sets_in_both_profiles() {
        let mut shapes: Vec<(Option<&str>, bool)> = PASSES
            .iter()
            .map(|pass| (pass.features, pass.release))
            .collect();
        shapes.sort_unstable();
        assert_eq!(
            shapes,
            [
                (None, false),
                (None, true),
                (Some(AUDIT_FEATURES), false),
                (Some(AUDIT_FEATURES), true),
            ]
        );
        for pass in PASSES {
            let arguments = arguments_of(&clippy_command(
                Path::new("/root"),
                Path::new("/configuration"),
                pass,
            ));
            assert_eq!(
                arguments.contains(&"--release".to_owned()),
                pass.release,
                "{}",
                pass.label()
            );
            assert_eq!(
                arguments.contains(&format!("--features={AUDIT_FEATURES}")),
                pass.features.is_some(),
                "{}",
                pass.label()
            );
        }
    }

    #[test]
    fn default_runs_compile_the_library_alone_and_test_support_runs_every_target() {
        // The self dev-dependency of the crate turns `test-support` on for every run that builds a dev unit,
        // so only a run of the library alone compiles the shipped branch (PS-964).
        let selections = ["--lib", "--bins", "--tests", "--all-targets"];
        for pass in PASSES {
            let arguments = arguments_of(&clippy_command(
                Path::new("/root"),
                Path::new("/configuration"),
                pass,
            ));
            let selected: Vec<&str> = arguments
                .iter()
                .map(String::as_str)
                .filter(|argument| selections.contains(argument))
                .collect();
            let expected = if pass.features.is_some() {
                "--all-targets"
            } else {
                "--lib"
            };
            assert_eq!(selected, [expected], "{}", pass.label());
        }
    }

    #[test]
    fn every_run_of_the_pass_lints_only_the_package_it_names() {
        for pass in PASSES {
            let arguments = arguments_of(&clippy_command(
                Path::new("/root"),
                Path::new("/configuration"),
                pass,
            ));
            let separator = arguments
                .iter()
                .position(|argument| argument == "--")
                .expect("the lint arguments follow a separator");
            assert!(
                arguments[..separator].contains(&"--no-deps".to_owned()),
                "{}: {arguments:?}",
                pass.label()
            );
        }
    }

    #[test]
    fn the_configuration_clippy_will_read_must_be_the_generated_one() {
        let directory =
            std::env::temp_dir().join(format!("keylint-audit-readback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let generated = generate(SOURCE).expect("filters");
        // No file at all.
        assert!(matches!(
            verify_written(&directory, &generated),
            Err(AuditError::Io(_))
        ));
        std::fs::create_dir_all(&directory).expect("create");
        assert!(matches!(
            verify_written(&directory, &generated),
            Err(AuditError::Io(_))
        ));
        // Another file: the committed one with the key rows still in it.
        std::fs::write(directory.join("clippy.toml"), SOURCE).expect("write");
        assert!(matches!(
            verify_written(&directory, &generated),
            Err(AuditError::Generated(_))
        ));
        std::fs::write(directory.join("clippy.toml"), &generated.text).expect("write");
        assert_eq!(verify_written(&directory, &generated), Ok(()));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_missing_source_file_is_refused() {
        let root =
            std::env::temp_dir().join(format!("keylint-audit-missing-{}", std::process::id()));
        let outcome = write_configuration(&root, &root.join("out"));
        assert!(matches!(outcome, Err(AuditError::Io(_))), "{outcome:?}");
    }

    #[test]
    fn the_default_folder_is_below_the_target_directory() {
        assert_eq!(
            default_directory(Some(std::ffi::OsStr::new("/target"))),
            Path::new("/target/keylint-audit")
        );
        assert_eq!(default_directory(None), Path::new("target/keylint-audit"));
    }
}
