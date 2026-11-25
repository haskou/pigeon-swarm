# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for loc.py. Run: python3 -B -m unittest discover -s tools/refactor -v"""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import loc


def run(base, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = loc.main(["--base", str(base)] + list(args))
    return code, out.getvalue(), err.getvalue()


def lines(n):
    return "".join(f"let x{i} = {i};\n" for i in range(n))


class ScanSourceCase(unittest.TestCase):
    def test_blank_lines_are_not_counted(self):
        self.assertEqual(loc.scan_source("fn a() {}\n\n\n  \nfn b() {}\n")[0], 2)

    def test_empty_file_counts_zero(self):
        self.assertEqual(loc.scan_source(""), (0, []))

    def test_a_file_of_doc_and_comment_lines_counts_zero(self):
        src = "//! crate doc\n/// item doc\n// note\n/* block */\n/*\n a line inside\n fn x() {}\n*/\n   // indented\n"
        self.assertEqual(loc.scan_source(src)[0], 0)

    def test_code_with_a_trailing_comment_counts(self):
        self.assertEqual(loc.scan_source("fn a() {} // note\nlet x = 1; /* c */\n")[0], 2)

    def test_comment_markers_inside_a_string_do_not_hide_the_line(self):
        src = 'const A: &str = "// not a comment";\nconst B: &str = "/* nor this";\nconst C: &str = "*/";\n'
        self.assertEqual(loc.scan_source(src)[0], 3)

    def test_lines_of_a_multi_line_string_count(self):
        src = 'const S: &str = "a\n// inside the string\nb";\n'
        self.assertEqual(loc.scan_source(src)[0], 3)

    def test_cfg_test_module_is_excluded(self):
        src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n"
        self.assertEqual(loc.scan_source(src)[0], 1)

    def test_code_after_the_test_module_is_counted(self):
        src = "#[cfg(test)]\nmod tests {\n  fn t() {}\n}\nfn after() {}\n"
        self.assertEqual(loc.scan_source(src)[0], 1)

    def test_cfg_all_test_is_excluded(self):
        src = '#[cfg(all(test, feature = "x"))]\nfn only_in_tests() {\n}\nfn a() {}\n'
        self.assertEqual(loc.scan_source(src)[0], 1)

    def test_cfg_not_test_is_counted(self):
        src = "#[cfg(not(test))]\nfn real() {\n}\n"
        self.assertEqual(loc.scan_source(src)[0], 3)

    def test_cfg_attr_test_is_counted(self):
        src = "#[cfg_attr(test, derive(Debug))]\nstruct S;\n"
        self.assertEqual(loc.scan_source(src)[0], 2)

    def test_braces_in_strings_and_comments_do_not_end_the_test_module(self):
        src = (
            '#[cfg(test)]\nmod tests {\n  const S: &str = "}}}";\n  // }\n'
            "  const R: &str = r#\"}\"#;\n  const C: char = '}';\n  fn f<'a>(x: &'a str) {}\n}\nfn after() {}\n"
        )
        self.assertEqual(loc.scan_source(src)[0], 1)

    def test_nested_block_comment_is_skipped(self):
        src = "#[cfg(test)]\nmod t {\n /* { /* } */ { */\n}\nfn a() {}\n"
        self.assertEqual(loc.scan_source(src)[0], 1)

    def test_out_of_line_test_module_is_reported(self):
        count, external = loc.scan_source("fn a() {}\n#[cfg(test)]\nmod tests;\n")
        self.assertEqual((count, external), (1, ["tests"]))

    def test_further_attributes_between_cfg_and_item_belong_to_it(self):
        src = "#[cfg(test)]\n#[allow(dead_code)]\nmod t {\n}\nfn a() {}\n"
        self.assertEqual(loc.scan_source(src)[0], 1)

    def test_unterminated_test_module_is_an_error_not_zero(self):
        with self.assertRaises(loc.ParseError):
            loc.scan_source("#[cfg(test)]\nmod tests {\n fn t() {}\n")

    def test_unbalanced_braces_are_an_error(self):
        with self.assertRaises(loc.ParseError):
            loc.scan_source("fn a() {\n")

    def test_unterminated_string_is_an_error(self):
        with self.assertRaises(loc.ParseError):
            loc.scan_source('const S: &str = "abc;\n')

    def test_unterminated_block_comment_is_an_error(self):
        with self.assertRaises(loc.ParseError):
            loc.scan_source("/* never closed\nfn a() {}\n")


class TreeCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_file_over_the_limit_prints_a_warning_and_exits_zero(self):
        self.write("crates/a/src/big.rs", lines(401))
        self.write("crates/a/src/ok.rs", lines(400))
        code, out, _ = run(self.base, "crates")
        self.assertEqual(code, 0)
        self.assertIn("   401  crates/a/src/big.rs\n", out)
        self.assertIn("   400  crates/a/src/ok.rs\n", out)
        self.assertIn("WARNING: crates/a/src/big.rs has 401 code lines (over 400)", out)
        self.assertNotIn("WARNING: crates/a/src/ok.rs", out)
        self.assertIn("2 files, 1 over 400 non-test code lines (warning only)", out)

    def test_strict_still_exits_zero_with_a_file_over_the_limit(self):
        self.write("crates/a/src/big.rs", lines(401))
        code, out, _ = run(self.base, "--strict", "crates")
        self.assertEqual(code, 0)
        self.assertIn("WARNING: crates/a/src/big.rs", out)

    def test_comment_lines_do_not_push_a_file_over_the_limit(self):
        self.write("crates/a/src/lib.rs", lines(300) + "/// doc\n" * 500)
        code, out, _ = run(self.base, "crates")
        self.assertEqual(code, 0, out)
        self.assertIn("   300  crates/a/src/lib.rs\n", out)
        self.assertNotIn("WARNING", out)

    def test_test_lines_do_not_push_a_file_over_the_limit(self):
        self.write("crates/a/src/lib.rs", lines(300) + "#[cfg(test)]\nmod tests {\n" + lines(500) + "}\n")
        code, out, _ = run(self.base, "--strict", "crates")
        self.assertEqual(code, 0, out)
        self.assertIn("   300  crates/a/src/lib.rs\n", out)

    def test_out_of_line_test_file_is_not_listed(self):
        self.write("crates/a/src/lib.rs", "fn a() {}\n#[cfg(test)]\nmod tests;\n")
        self.write("crates/a/src/tests.rs", lines(900))
        code, out, _ = run(self.base, "--strict", "crates")
        self.assertEqual(code, 0, out)
        self.assertNotIn("tests.rs", out)

    def test_out_of_line_test_file_of_a_non_mod_rs_file_is_found(self):
        self.write("crates/a/src/lib.rs", "mod parser;\n")
        self.write("crates/a/src/parser.rs", "fn p() {}\n#[cfg(test)]\nmod tests;\n")
        self.write("crates/a/src/parser/tests.rs", lines(900))
        code, out, _ = run(self.base, "--strict", "crates")
        self.assertEqual(code, 0, out)
        self.assertNotIn("parser/tests.rs", out)

    def test_files_under_tests_and_benches_directories_are_skipped(self):
        self.write("crates/a/src/lib.rs", "fn a() {}\n")
        self.write("crates/a/tests/it.rs", lines(900))
        self.write("crates/a/benches/b.rs", lines(900))
        code, out, _ = run(self.base, "--strict", "crates")
        self.assertEqual(code, 0, out)
        self.assertIn("1 files, 0 over 400 non-test code lines", out)

    def test_missing_root_is_an_error(self):
        code, _, err = run(self.base, "nope")
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_root_without_rust_files_is_an_error_not_a_pass(self):
        self.write("crates/a/readme.txt", "x")
        code, _, err = run(self.base, "--strict", "crates")
        self.assertEqual(code, 2)
        self.assertIn("no Rust file", err)

    def test_root_with_only_test_directories_is_an_error(self):
        self.write("crates/a/tests/it.rs", lines(900))
        self.assertEqual(run(self.base, "crates")[0], 2)

    def test_unparseable_file_is_an_error_naming_the_file(self):
        self.write("crates/a/src/bad.rs", "fn a() {\n")
        code, _, err = run(self.base, "crates")
        self.assertEqual(code, 2)
        self.assertIn("bad.rs", err)

    def test_invalid_utf8_is_an_error(self):
        path = self.base / "crates/a/src/bad.rs"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"\xff\xfe fn a() {}")
        self.assertEqual(run(self.base, "crates")[0], 2)

    def test_non_positive_limit_is_refused(self):
        self.write("crates/a/src/lib.rs", "fn a() {}\n")
        self.assertEqual(run(self.base, "--limit", "0", "crates")[0], 2)

    def test_unknown_option_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            loc.main(["--bogus"])
        self.assertEqual(ctx.exception.code, 2)

    def test_custom_limit_is_used(self):
        self.write("crates/a/src/lib.rs", lines(11))
        code, out, _ = run(self.base, "--limit", "10", "crates")
        self.assertEqual(code, 0)
        self.assertIn("WARNING: crates/a/src/lib.rs has 11 code lines (over 10)", out)


if __name__ == "__main__":
    unittest.main()
