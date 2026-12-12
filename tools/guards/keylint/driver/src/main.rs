// SPDX-License-Identifier: AGPL-3.0-only
//! `keylint-driver`: the rustc driver of the suppression-site rule. (Which macros a member may invoke is
//! judged by the census, `tools/guards/key-bans/census.sh`.)
//!
//! Cargo starts it as `RUSTC_WORKSPACE_WRAPPER`, so it sees every unit of every workspace member
//! (`--workspace --all-targets`, every feature set). After rustc has type-checked a unit it applies the
//! rules of this crate (one module per rule) and files a report for the unit. Findings are errors
//! of the driver diagnostic context, not lints: `#[allow]`, `#[expect]` and the suppression of lints
//! in external macros cannot hide them.
//!
//! Fails closed: no `KEYLINT_REPORT_DIR` or `KEYLINT_SUPPRESSION_ROWS`, an unreadable or malformed
//! suppression table, or a unit whose report cannot be filed is an error, never a silent pass.

#![feature(rustc_private)]

extern crate rustc_ast;
extern crate rustc_ast_pretty;
extern crate rustc_attr_ir;
extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_feature;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_parse;
extern crate rustc_span;

mod config;
mod expansions;
mod rules;
mod suppressions;
mod unit;

use config::Settings;
use rustc_driver::Compilation;
use rustc_interface::interface::Compiler;
use rustc_middle::ty::TyCtxt;
use std::path::Path;
use std::process::ExitCode;

/// The commit hash of the rustc this driver was built against (recorded by `build.rs`).
const BUILT_WITH: &str = env!("KEYLINT_BUILT_WITH");

/// The sysroot this driver was built against: cargo's wrapper call carries none.
const SYSROOT: &str = env!("KEYLINT_SYSROOT");

/// Rules run after analysis; findings are errors of the diagnostic context.
struct Lint {
    settings: Settings,
    unit: unit::Unit,
}

impl rustc_driver::Callbacks for Lint {
    fn after_analysis(&mut self, _compiler: &Compiler, tcx: TyCtxt<'_>) -> Compilation {
        let outcome = rules::run(tcx, &self.settings, &self.unit);
        self.unit.file_report(tcx, &self.settings, outcome);
        Compilation::Continue
    }
}

/// The rustc command line, from either way the driver is started: as cargo's workspace wrapper
/// (`driver <path of rustc> <arguments...>`) or directly (`driver <arguments...>`). The result starts with a program name, as `run_compiler` expects, and
/// carries the sysroot the driver was built against. Like `clippy-driver`, the driver is a lint
/// driver: every analysed unit (not a probe) gets `--cfg clippy`, so it lints the code that clippy
/// lints and the release product guard (`not(clippy)`) does not stop the release passes.
fn rustc_arguments(arguments: &[String]) -> Vec<String> {
    let rest = arguments.get(1..).unwrap_or_default();
    let named_rustc = rest.first().is_some_and(|first| {
        Path::new(first)
            .file_stem()
            .is_some_and(|stem| stem == "rustc")
    });
    let mut rustc: Vec<String> = vec!["rustc".to_owned()];
    rustc.extend(rest.iter().skip(usize::from(named_rustc)).cloned());
    if !rustc
        .iter()
        .any(|argument| argument.starts_with("--sysroot"))
    {
        rustc.push(format!("--sysroot={SYSROOT}"));
    }
    if !is_probe(&rustc) {
        rustc.extend(["--cfg".to_owned(), "clippy".to_owned()]);
    }
    rustc
}

/// True for the calls cargo makes to learn the compiler (`-vV`, `--print ...`): no unit is analysed.
fn is_probe(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        argument == "-vV" || argument == "--version" || argument.starts_with("--print")
    })
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some("--keylint-pin") {
        println!("{BUILT_WITH}");
        return ExitCode::SUCCESS;
    }
    let rustc = rustc_arguments(&arguments);
    if is_probe(&rustc) {
        return rustc_driver::catch_with_exit_code(|| {
            rustc_driver::run_compiler(&rustc, &mut rustc_driver::TimePassesCallbacks::default());
        });
    }
    let settings = match Settings::from_environment() {
        Ok(settings) => settings,
        Err(message) => {
            eprintln!("keylint: {message}");
            return ExitCode::from(2);
        }
    };
    let unit = match unit::Unit::from_arguments(&rustc) {
        Ok(unit) => unit,
        Err(message) => {
            eprintln!("keylint: {message}");
            return ExitCode::from(2);
        }
    };
    let mut callbacks = Lint { settings, unit };
    rustc_driver::catch_with_exit_code(|| {
        rustc_driver::run_compiler(&rustc, &mut callbacks);
    })
}
