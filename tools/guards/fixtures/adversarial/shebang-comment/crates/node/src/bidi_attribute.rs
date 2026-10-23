#!‎[allow(dead_code)] pub fn f() { let _ = rand::rngs::SysRng; }
// SPDX-License-Identifier: AGPL-3.0-only
// Must-report (b): a left-to-right mark is whitespace for rustc, so line 1 is an
// inner attribute followed by real code, while a lexer that uses Unicode white
// space reads a shebang and blanks the whole line.
