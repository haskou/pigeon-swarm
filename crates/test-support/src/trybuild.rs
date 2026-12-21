// SPDX-License-Identifier: AGPL-3.0-only
//! The error-code rule of the compile-fail (trybuild) harnesses of the members.
//!
//! Each harness pins, per case, the error codes its `.stderr` may carry, and
//! reads the recorded compiler output through [`refused_error_lines`], so a
//! case cannot drift to an unrelated error and still match its file. The
//! helper works on text only: it reads no file and starts no process.

/// The lines of `stderr` that break the rule of a case: an error line with a
/// code outside `allowed` or with no code at all. A text with no error line is
/// refused too, so a case cannot pass on a warning alone.
#[must_use]
pub fn refused_error_lines(stderr: &str, allowed: &[&str]) -> Vec<String> {
    let mut refused = Vec::new();
    let mut errors = 0_usize;
    for line in stderr.lines() {
        let Some(rest) = line.strip_prefix("error") else {
            continue;
        };
        errors += 1;
        let code = rest
            .strip_prefix('[')
            .and_then(|tail| tail.split_once(']'))
            .map(|(code, _)| code);
        if !code.is_some_and(|code| allowed.contains(&code)) {
            refused.push(line.to_owned());
        }
    }
    if errors == 0 {
        refused.push("no error line".to_owned());
    }
    refused
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOWED: &[&str] = &["E0432", "E0433"];

    #[test]
    fn an_error_with_a_listed_code_is_not_refused() {
        let stderr = "error[E0433]: failed to resolve: use of unresolved module\n --> x.rs:3:5\n";
        assert_eq!(refused_error_lines(stderr, ALLOWED), Vec::<String>::new());
    }

    #[test]
    fn an_error_with_an_other_code_is_refused_beside_a_listed_one() {
        let stderr = "error[E0433]: failed\nerror[E0599]: no method named `into`\n";
        assert_eq!(
            refused_error_lines(stderr, ALLOWED),
            ["error[E0599]: no method named `into`"]
        );
    }

    #[test]
    fn an_error_without_a_code_is_refused() {
        let stderr = "error: cannot find macro `m` in this scope";
        assert_eq!(refused_error_lines(stderr, ALLOWED), [stderr]);
    }

    #[test]
    fn a_warning_alone_is_refused_as_no_error_line() {
        let stderr = "warning: unused variable: `x`\n";
        assert_eq!(refused_error_lines(stderr, ALLOWED), ["no error line"]);
    }

    #[test]
    fn a_code_that_only_starts_with_a_listed_code_is_refused() {
        let stderr = "error[E04321]: not a listed code";
        assert_eq!(refused_error_lines(stderr, &["E0432"]), [stderr]);
    }
}
