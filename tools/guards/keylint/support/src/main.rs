// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-keylint`: the stable-side checks around the driver, called by `tools/guards/keylint/run.sh`.
//!
//! ```text
//! pigeon-keylint coverage --metadata <cargo-metadata.json> --mode all|default --reports <dir>
//! pigeon-keylint members --metadata <cargo-metadata.json>
//! pigeon-keylint audit-pass --root <repository> [--directory <folder for the generated configuration>]
//! pigeon-keylint adapter-sites --reports <dir> [--reports <dir>...]
//! pigeon-keylint suppression-sites --rows <suppression-sites.txt> --pin <rustc commit> --reports <dir> (x4) --wasm-reports <dir>
//! pigeon-keylint macro-origin --root <repository> --reports <dir> [--reports <dir>...] [--list]
//! pigeon-keylint doctests --log <cargo test --doc log> --reports <dir>
//! pigeon-keylint currency --lock <Cargo.lock> --clippy-toml <file> --exclusions <file> --rustdoc <json>...
//! ```
//!
//! Exit 0 when the check holds, 1 when it found a problem (each printed on its own line), 2 on bad usage
//! or unreadable input. A check that cannot run never passes.

use pigeon_keylint_support::audit;
use pigeon_keylint_support::coverage::{self, FeatureMode};
use pigeon_keylint_support::currency::{self, Exclusions};
use pigeon_keylint_support::macro_origin::rows::{ROWS_TEXT, Rows};
use pigeon_keylint_support::macro_origin::{Lock, MacroSection, union_problems};
use pigeon_keylint_support::pinned_sites::Table;
use pigeon_keylint_support::{doctest, report, rows, suppressions};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

/// Result of a subcommand: the problems found (empty means the check holds) or a usage/input error.
type Outcome = Result<Vec<String>, String>;

fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))
}

/// The value after `--name`, and the other arguments with both removed.
fn take_flag(arguments: &mut Vec<String>, name: &str) -> Result<String, String> {
    let position = arguments
        .iter()
        .position(|argument| argument == name)
        .ok_or_else(|| format!("missing {name}"))?;
    if position + 1 >= arguments.len() {
        return Err(format!("{name} needs a value"));
    }
    let value = arguments.remove(position + 1);
    arguments.remove(position);
    Ok(value)
}

fn run_coverage(mut arguments: Vec<String>) -> Outcome {
    let metadata = read(&take_flag(&mut arguments, "--metadata")?)?;
    let mode = match take_flag(&mut arguments, "--mode")?.as_str() {
        "all" => FeatureMode::All,
        "default" => FeatureMode::Default,
        other => return Err(format!("--mode must be all or default, got {other}")),
    };
    let directory = take_flag(&mut arguments, "--reports")?;
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let expected = coverage::expected_units(&metadata, mode).map_err(|error| error.to_string())?;
    let reports = report::read_all(Path::new(&directory)).map_err(|error| error.to_string())?;
    if expected.is_empty() {
        return Err("the workspace has no unit to cover".to_owned());
    }
    Ok(coverage::problems(&expected, &reports))
}

/// The audit clippy pass over `pigeon-crypto` (see `audit`): generates the configuration without the key
/// rows and runs clippy against it with the audit cfg. Exit 1 when clippy reports anything.
fn run_audit_pass(mut arguments: Vec<String>) -> Outcome {
    let root = take_flag(&mut arguments, "--root")?;
    let directory = match take_flag(&mut arguments, "--directory") {
        Ok(directory) => std::path::PathBuf::from(directory),
        Err(_) => audit::default_directory(std::env::var_os("CARGO_TARGET_DIR").as_deref()),
    };
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    match audit::run(Path::new(&root), &directory) {
        Ok(generated) => {
            println!(
                "keylint audit-pass: {}",
                audit::summary(&generated, &directory)
            );
            Ok(Vec::new())
        }
        Err(audit::AuditError::Io(message)) => Ok(vec![message]),
        Err(error) => Err(error.to_string()),
    }
}

/// The macro coverage of the key adapter over the report folders of every feature set run.
fn run_adapter_sites(mut arguments: Vec<String>) -> Outcome {
    let mut reports = Vec::new();
    while arguments.iter().any(|argument| argument == "--reports") {
        let directory = take_flag(&mut arguments, "--reports")?;
        reports.extend(report::read_all(Path::new(&directory)).map_err(|error| error.to_string())?);
    }
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    Ok(coverage::adapter_site_problems(&reports))
}

/// The package whose code only the `wasm32-unknown-unknown` run compiles (A10 of PS-833).
const WASM_PACKAGE: &str = "pigeon-platform";

/// The suppression-site judgement over the report folders of every run of the workspace stage: the
/// four feature-set and profile runs (`--reports`) and the wasm32 run of `pigeon-platform`
/// (`--wasm-reports`), which must hold a report of that package.
fn run_suppression_sites(mut arguments: Vec<String>) -> Outcome {
    let rows_text = read(&take_flag(&mut arguments, "--rows")?)?;
    let pin = take_flag(&mut arguments, "--pin")?;
    let table = Table::parse(&rows_text).map_err(|error| error.to_string())?;
    let mut reports = Vec::new();
    let mut problems = Vec::new();
    let (mut plain_runs, mut wasm_runs) = (0, 0);
    let mut folders = Vec::new();
    while arguments.iter().any(|argument| argument == "--reports") {
        folders.push((take_flag(&mut arguments, "--reports")?, false));
    }
    while arguments
        .iter()
        .any(|argument| argument == "--wasm-reports")
    {
        folders.push((take_flag(&mut arguments, "--wasm-reports")?, true));
    }
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    for (directory, wasm) in folders {
        let found = report::read_all(Path::new(&directory)).map_err(|error| error.to_string())?;
        if found.is_empty() {
            problems.push(format!(
                "R7: the report folder {directory} holds no unit report"
            ));
        }
        if wasm && !found.iter().any(|unit| unit.package == WASM_PACKAGE) {
            problems.push(format!(
                "R7: the wasm32 run filed no report of {WASM_PACKAGE}: the driver did not analyse the code only that run compiles"
            ));
        }
        reports.extend(found);
        if wasm {
            wasm_runs += 1;
        } else {
            plain_runs += 1;
        }
    }
    problems.extend(suppressions::run_count_problems(plain_runs, wasm_runs));
    problems.extend(suppressions::union_problems(
        &table, &rows_text, &pin, &reports,
    ));
    Ok(problems)
}

/// The macro-origin judgement over the report folders of every run (PS-855, H-MO): the crates whose
/// macros expanded in any unit of any run against the reviewed rows and the lock (stale rows, closure
/// rows, the agreement of driver and table). `--list` also prints the expanded crates, one per line.
fn run_macro_origin(mut arguments: Vec<String>) -> Outcome {
    let list = if let Some(position) = arguments.iter().position(|argument| argument == "--list") {
        arguments.remove(position);
        true
    } else {
        false
    };
    let lock = Lock::read(Path::new(&take_flag(&mut arguments, "--root")?))
        .map_err(|error| error.to_string())?;
    let mut reports = Vec::new();
    while arguments.iter().any(|argument| argument == "--reports") {
        let directory = take_flag(&mut arguments, "--reports")?;
        reports.extend(report::read_all(Path::new(&directory)).map_err(|error| error.to_string())?);
    }
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    if reports.is_empty() {
        return Err("no unit report was given".to_owned());
    }
    let rows = Rows::shipped().map_err(|error| error.to_string())?;
    let sections: Vec<&MacroSection> = reports.iter().map(|unit| &unit.macros).collect();
    if list {
        let expanded: BTreeSet<String> = sections
            .iter()
            .flat_map(|section| section.expanded.iter())
            .map(|found| {
                format!(
                    "{} {} {}",
                    found.package,
                    found.version,
                    if found.proc_macro {
                        "proc-macro"
                    } else {
                        "declarative"
                    }
                )
            })
            .collect();
        for line in &expanded {
            println!("expanded: {line}");
        }
        println!(
            "expanded: {} crates in {} unit reports",
            expanded.len(),
            reports.len()
        );
    }
    let problems = union_problems(&rows, ROWS_TEXT, &lock, &sections);
    if problems.is_empty() {
        let crates: BTreeSet<(&str, &str)> = sections
            .iter()
            .flat_map(|section| section.expanded.iter())
            .map(|found| (found.package.as_str(), found.version.as_str()))
            .collect();
        println!(
            "keylint: macro origin: {} macro crates expanded in {} unit reports, every one a reviewed row ({} rows, none stale, closures complete)",
            crates.len(),
            reports.len(),
            rows.0.len()
        );
    }
    Ok(problems)
}

/// Prints the workspace member names, one per line, for `cargo clean -p`.
fn run_members(mut arguments: Vec<String>) -> Outcome {
    let metadata = read(&take_flag(&mut arguments, "--metadata")?)?;
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let names = coverage::member_names(&metadata).map_err(|error| error.to_string())?;
    if names.is_empty() {
        return Err("the workspace has no member".to_owned());
    }
    for name in names {
        println!("{name}");
    }
    Ok(Vec::new())
}

fn run_doctests(mut arguments: Vec<String>) -> Outcome {
    let log = read(&take_flag(&mut arguments, "--log")?)?;
    let directory = take_flag(&mut arguments, "--reports")?;
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let reports = report::read_all(Path::new(&directory)).map_err(|error| error.to_string())?;
    if !log.contains("Doc-tests ") {
        return Err(
            "the log has no `Doc-tests` section: cargo did not run the doctests".to_owned(),
        );
    }
    Ok(doctest::problems(&log, &reports))
}

fn run_currency(mut arguments: Vec<String>) -> Outcome {
    let lock = read(&take_flag(&mut arguments, "--lock")?)?;
    let clippy_toml = read(&take_flag(&mut arguments, "--clippy-toml")?)?;
    let exclusions = Exclusions::parse(&read(&take_flag(&mut arguments, "--exclusions")?)?)
        .map_err(|error| error.to_string())?;
    let mut documented = BTreeSet::new();
    while arguments.iter().any(|argument| argument == "--rustdoc") {
        let json = read(&take_flag(&mut arguments, "--rustdoc")?)?;
        documented.extend(
            currency::public_types(&json, &exclusions.modules)
                .map_err(|error| error.to_string())?,
        );
    }
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let key_paths = rows::key_paths(&clippy_toml).map_err(|error| error.to_string())?;
    let locked = currency::locked_revision(&lock).map_err(|error| error.to_string())?;
    match currency::check(&key_paths, &exclusions, &documented, &locked) {
        Ok(()) => Ok(Vec::new()),
        Err(currency::CurrencyError::Mismatch(lines)) => Ok(lines),
        Err(error) => Ok(vec![error.to_string()]),
    }
}

fn main() -> ExitCode {
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.is_empty() {
        eprintln!(
            "usage: pigeon-keylint coverage|members|adapter-sites|suppression-sites|macro-origin|audit-pass|doctests|currency ..."
        );
        return ExitCode::from(2);
    }
    let command = arguments.remove(0);
    let outcome = match command.as_str() {
        "coverage" => run_coverage(arguments),
        "members" => run_members(arguments),
        "adapter-sites" => run_adapter_sites(arguments),
        "suppression-sites" => run_suppression_sites(arguments),
        "audit-pass" => run_audit_pass(arguments),
        "macro-origin" => run_macro_origin(arguments),
        "doctests" => run_doctests(arguments),
        "currency" => run_currency(arguments),
        other => Err(format!("unknown command {other}")),
    };
    match outcome {
        Ok(problems) if problems.is_empty() => ExitCode::SUCCESS,
        Ok(problems) => {
            for problem in problems {
                eprintln!("keylint {command}: {problem}");
            }
            ExitCode::from(1)
        }
        Err(message) => {
            eprintln!("keylint {command}: {message}");
            ExitCode::from(2)
        }
    }
}
