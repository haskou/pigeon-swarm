#! [allow(dead_code)] /*
// SPDX-License-Identifier: AGPL-3.0-only
//! Must-report (a): rustc strips line 1 as a shebang (a no-break space is not
//! whitespace for rustc, so the next token is not `[`), while a lexer that uses
//! Unicode white space reads an attribute and then a comment that hides the rest.
pub fn hidden() {
    let _ = OsRng;
}
