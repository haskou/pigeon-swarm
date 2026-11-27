// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-keylint`: the stable-side checks around the driver, called by the stages of `tools/guards/keylint`.
//!
//! ```text
//! pigeon-keylint coverage --metadata <cargo-metadata.json> (--mode all|default | --graph <unit-graph.json>) --reports <dir>
//! pigeon-keylint members --metadata <cargo-metadata.json> [--graph <unit-graph.json>]
//! pigeon-keylint unit-parity --full <unit-graph.json> --subset <unit-graph.json>
//! pigeon-keylint audit-pass --root <repository> [--directory <folder for the generated configuration>]
//! pigeon-keylint adapter-sites --reports <dir> [--reports <dir>...]
//! pigeon-keylint suppression-sites --rows <suppression-sites.txt> --pin <rustc commit> --reports <dir> (x4) [--wasm-reports <dir>] [--package <name>...]
//! pigeon-keylint macro-origin --root <repository> --reports <dir> [--reports <dir>...] [--list] [--package <name>...]
//! pigeon-keylint doctests --log <cargo test --doc log> --reports <dir>
//! pigeon-keylint currency --lock <Cargo.lock> --clippy-toml <file> --exclusions <file> --rustdoc <json>...
//! ```
//!
//! `--package` (repeated) names the packages a card run selected: only their rows are judged for staleness and
//! only their wasm32 run is required (`unit_graph::RunScope`); no `--package` is the whole workspace, the gate.
//! `--graph` and `unit-parity` read `cargo check --unit-graph` output (`unit_graph`).
//!
//! Exit 0 when the check holds, 1 when it found a problem (each printed on its own line), 2 on bad usage
//! or unreadable input. A check that cannot run never passes.

use pigeon_keylint_support::audit;
use pigeon_keylint_support::coverage::{self, FeatureMode};
use pigeon_keylint_support::currency::{self, Exclusions};
use pigeon_keylint_support::macro_origin::judge::union_problems_for;
use pigeon_keylint_support::macro_origin::rows::{ROWS_TEXT, Rows};
use pigeon_keylint_support::macro_origin::{Lock, MacroSection};
use pigeon_keylint_support::pinned_sites::Table;
use pigeon_keylint_support::random_report;
use pigeon_keylint_support::suppressions::WASM_PACKAGE;
use pigeon_keylint_support::unit_graph::{RunScope, UnitGraph, parity_problems};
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

/// The value after `--name` when the flag is there, and the other arguments with both removed.
fn take_optional_flag(arguments: &mut Vec<String>, name: &str) -> Result<Option<String>, String> {
    if arguments.iter().any(|argument| argument == name) {
        take_flag(arguments, name).map(Some)
    } else {
        Ok(None)
    }
}

/// The packages of every `--package <name>` (repeated): the part of the workspace a card run judges. No
/// flag is the whole workspace, which is the gate.
fn take_scope(arguments: &mut Vec<String>) -> Result<RunScope, String> {
    let mut names = Vec::new();
    while let Some(name) = take_optional_flag(arguments, "--package")? {
        names.push(name);
    }
    Ok(RunScope::of(names))
}

/// The units a run of the whole workspace (`--mode`, from the metadata) or of a package subset (`--graph`,
/// from its unit graph) must have analysed; exactly one of the two flags.
fn expected_for_coverage(
    arguments: &mut Vec<String>,
    metadata: &str,
) -> Result<std::collections::BTreeSet<coverage::ExpectedUnit>, String> {
    let graph = take_optional_flag(arguments, "--graph")?;
    let mode = take_optional_flag(arguments, "--mode")?;
    let expected = match (graph, mode.as_deref()) {
        (Some(graph), None) => UnitGraph::parse(&read(&graph)?)
            .and_then(|graph| graph.expected_units(metadata)),
        (None, Some("all")) => coverage::expected_units(metadata, FeatureMode::All),
        (None, Some("default")) => coverage::expected_units(metadata, FeatureMode::Default),
        (None, Some(other)) => return Err(format!("--mode must be all or default, got {other}")),
        _ => return Err("coverage takes --mode (the whole workspace) or --graph (a package subset), one of them".to_owned()),
    };
    expected.map_err(|error| error.to_string())
}

fn run_coverage(mut arguments: Vec<String>) -> Outcome {
    let metadata = read(&take_flag(&mut arguments, "--metadata")?)?;
    let directory = take_flag(&mut arguments, "--reports")?;
    let expected = expected_for_coverage(&mut arguments, &metadata)?;
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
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

/// The macro coverage of the key adapter over the report folders of every feature set run, and the
/// stale rows of the randomness tables over the same reports.
fn run_adapter_sites(mut arguments: Vec<String>) -> Outcome {
    let mut reports = Vec::new();
    while arguments.iter().any(|argument| argument == "--reports") {
        let directory = take_flag(&mut arguments, "--reports")?;
        reports.extend(report::read_all(Path::new(&directory)).map_err(|error| error.to_string())?);
    }
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let mut problems = coverage::adapter_site_problems(&reports);
    let sections: Vec<_> = reports.iter().map(|unit| &unit.random).collect();
    problems.extend(random_report::union_problems(&sections));
    Ok(problems)
}

/// The suppression-site judgement over the report folders of every run of the workspace stage: the
/// four feature-set and profile runs (`--reports`) and the wasm32 run of `pigeon-platform`
/// (`--wasm-reports`), which must hold a report of that package. `--package` limits the judgement to the
/// rows of the selected packages (`suppressions::union_problems_for`); the rows left out are named.
fn run_suppression_sites(mut arguments: Vec<String>) -> Outcome {
    let rows_text = read(&take_flag(&mut arguments, "--rows")?)?;
    let pin = take_flag(&mut arguments, "--pin")?;
    let scope = take_scope(&mut arguments)?;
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
    problems.extend(suppressions::run_count_problems_for(
        plain_runs, wasm_runs, &scope,
    ));
    problems.extend(suppressions::union_problems_for(
        &table, &rows_text, &pin, &reports, &scope,
    ));
    let deferred = suppressions::deferred_packages(&table, &scope);
    if !deferred.is_empty() {
        println!(
            "keylint: suppression sites: the rows of {} are deferred to the gate (not in the selected packages)",
            deferred.join(", ")
        );
    }
    Ok(problems)
}

/// The macro-origin judgement over the report folders of every run (PS-855, H-MO): the crates whose
/// macros expanded in any unit of any run against the reviewed rows and the lock (stale rows, closure
/// rows, the agreement of driver and table). `--list` also prints the expanded crates, one per line.
/// `--package` marks a card run of a package subset, which leaves the stale rows to the gate
/// (`macro_origin::judge::union_problems_for`).
fn run_macro_origin(mut arguments: Vec<String>) -> Outcome {
    let scope = take_scope(&mut arguments)?;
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
    let problems = union_problems_for(&rows, ROWS_TEXT, &lock, &sections, &scope);
    if problems.is_empty() {
        let crates: BTreeSet<(&str, &str)> = sections
            .iter()
            .flat_map(|section| section.expanded.iter())
            .map(|found| (found.package.as_str(), found.version.as_str()))
            .collect();
        // Stale rows are judged on a whole-workspace run only: a subset run must not say "none stale".
        let stale = if scope.is_whole() { ", none stale" } else { "" };
        println!(
            "keylint: macro origin: {} macro crates expanded in {} unit reports, every one a reviewed row ({} rows{stale}, closures complete)",
            crates.len(),
            reports.len(),
            rows.0.len()
        );
        if !scope.is_whole() {
            println!(
                "keylint: macro origin: a package subset run: the stale rows are deferred to the gate"
            );
        }
    }
    Ok(problems)
}

/// Prints the workspace member names, one per line, for `cargo clean -p`: every member, or with `--graph`
/// the members that have a unit in that unit graph (a package subset run cleans only those).
fn run_members(mut arguments: Vec<String>) -> Outcome {
    let metadata = read(&take_flag(&mut arguments, "--metadata")?)?;
    let graph = take_optional_flag(&mut arguments, "--graph")?;
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let names = match graph {
        Some(graph) => {
            UnitGraph::parse(&read(&graph)?).and_then(|graph| graph.member_names(&metadata))
        }
        None => coverage::member_names(&metadata),
    }
    .map_err(|error| error.to_string())?;
    if names.is_empty() {
        return Err("the workspace has no member".to_owned());
    }
    for name in names {
        println!("{name}");
    }
    Ok(Vec::new())
}

/// Whether a package subset builds exactly as the whole workspace does (`unit_graph::parity_problems`). Exit
/// 1 with the first differences, 2 when a graph cannot be read: the card run then checks the whole workspace
/// for that pass, it never judges a subset that cargo builds differently.
fn run_unit_parity(mut arguments: Vec<String>) -> Outcome {
    let full = read(&take_flag(&mut arguments, "--full")?)?;
    let subset = read(&take_flag(&mut arguments, "--subset")?)?;
    if let Some(extra) = arguments.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let full = UnitGraph::parse(&full).map_err(|error| error.to_string())?;
    let subset = UnitGraph::parse(&subset).map_err(|error| error.to_string())?;
    Ok(parity_problems(&full, &subset))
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
            "usage: pigeon-keylint coverage|members|unit-parity|adapter-sites|suppression-sites|macro-origin|audit-pass|doctests|currency ..."
        );
        return ExitCode::from(2);
    }
    let command = arguments.remove(0);
    let outcome = match command.as_str() {
        "coverage" => run_coverage(arguments),
        "members" => run_members(arguments),
        "unit-parity" => run_unit_parity(arguments),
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
