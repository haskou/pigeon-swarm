// SPDX-License-Identifier: AGPL-3.0-only
//! File-size rule (PS-111): no non-test Rust file over [`MAX_NON_TEST_LINES`]
//! lines (handbook, "Readability and maintainability").
//!
//! The guard does not count lines itself. It runs `tools/refactor/loc.py`
//! (PS-138), which owns the definition of "non-test line" (blank lines and
//! `#[cfg(test)]` items, `tests/` and `benches/` directories are excluded), so
//! the refactor tool and CI cannot disagree. The script fails loudly (exit 2)
//! on source it cannot scan, and so does this module: a counter that did not
//! run is an [`Error`], never a pass.

use crate::error::Error;
use crate::report::{Report, Rule};
use std::path::Path;
use std::process::Command;

/// The handbook limit: a file with more non-test lines is split by
/// responsibility.
pub const MAX_NON_TEST_LINES: usize = 400;

/// Directories (relative to the workspace root) whose Rust files are counted.
/// They are the defaults of `loc.py`, named here so a change shows in review.
pub const ROOTS: [&str; 2] = ["crates", "apps"];

/// Counts the Rust files under [`ROOTS`] of `workspace_root` with `script`
/// (`loc.py`), records a [`Rule::FileSize`] violation per file over the limit
/// and returns how many files were counted.
///
/// # Errors
/// If the script cannot be started, exits with a code other than 0 and 1, or
/// prints a line the guard cannot read, or reports no file at all.
pub fn check(script: &Path, workspace_root: &Path, report: &mut Report) -> Result<usize, Error> {
    let output = Command::new("python3")
        .args(["-B"])
        .arg(script)
        .arg("--strict")
        .arg("--limit")
        .arg(MAX_NON_TEST_LINES.to_string())
        .arg("--base")
        .arg(workspace_root)
        .args(ROOTS)
        .output()
        .map_err(|source| Error::LineCounterNotStarted {
            script: script.to_path_buf(),
            source,
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !matches!(output.status.code(), Some(0 | 1)) {
        return Err(Error::LineCounterFailed {
            script: script.to_path_buf(),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    parse(&stdout, report)
}

/// Reads the output of `loc.py`: one `"<count>  <path>"` line per file (with
/// `"  OVER <limit>"` appended when over) and a final `"<n> files, ..."` line.
fn parse(stdout: &str, report: &mut Report) -> Result<usize, Error> {
    let mut files = 0;
    let mut summary_seen = false;
    for line in stdout.lines() {
        if line.contains(" files, ") && line.ends_with(" non-test lines") {
            summary_seen = true;
            continue;
        }
        let (count, rest) = line
            .trim_start()
            .split_once("  ")
            .ok_or_else(|| Error::LineCounterOutput(line.to_owned()))?;
        let count: usize = count
            .parse()
            .map_err(|_| Error::LineCounterOutput(line.to_owned()))?;
        files += 1;
        if let Some((path, _)) = rest.split_once("  OVER ") {
            report.push(
                Rule::FileSize,
                path,
                format!(
                    "{count} non-test lines, limit {MAX_NON_TEST_LINES}: split the file by responsibility (handbook)"
                ),
            );
        }
    }
    if !summary_seen || files == 0 {
        return Err(Error::LineCounterOutput(stdout.to_owned()));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(stdout: &str) -> (Result<usize, Error>, Report) {
        let mut report = Report::default();
        let result = parse(stdout, &mut report);
        (result, report)
    }

    #[test]
    fn a_file_over_the_limit_is_a_violation_named_by_its_path() {
        let (result, report) = parsed(
            "   401  crates/x/src/big.rs  OVER 400\n    10  crates/x/src/lib.rs\n2 files, 1 over 400 non-test lines\n",
        );
        assert_eq!(result.expect("parses"), 2);
        assert_eq!(report.violations.len(), 1);
        assert_eq!(report.violations[0].rule, Rule::FileSize);
        assert_eq!(report.violations[0].crate_name, "crates/x/src/big.rs");
    }

    #[test]
    fn a_file_at_the_limit_is_not_a_violation() {
        let (result, report) =
            parsed("   400  crates/x/src/a.rs\n1 files, 0 over 400 non-test lines\n");
        assert_eq!(result.expect("parses"), 1);
        assert_eq!(report.violations, []);
    }

    #[test]
    fn output_without_a_summary_line_is_an_error() {
        let (result, _) = parsed("   10  crates/x/src/a.rs\n");
        assert!(matches!(result, Err(Error::LineCounterOutput(_))));
    }

    #[test]
    fn empty_output_is_an_error_not_a_pass() {
        let (result, _) = parsed("");
        assert!(matches!(result, Err(Error::LineCounterOutput(_))));
    }

    #[test]
    fn a_garbled_line_is_an_error() {
        let (result, _) = parsed("not a count\n1 files, 0 over 400 non-test lines\n");
        assert!(matches!(result, Err(Error::LineCounterOutput(_))));
    }
}
