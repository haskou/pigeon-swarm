# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_card_ids.py. Run: python3 -m unittest discover -s tools/flows -v

Every test builds a git work tree in a temporary directory (`git init`, then `git add -A` before the
check runs), so the scope rule "every file git tracks" is exercised for real. The checker reads its
exception list from the module attribute `EXCEPTIONS` (a tuple of `(exact path, kinds, reason)` triples)
when it runs; the tests replace it, empty by default, because the real entries do not exist in a temporary tree.
This file plants every pattern on purpose and is itself an entry of the real exception list.
"""

import contextlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_card_ids

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIXTURES = HERE / "fixtures" / "root_scope"
CORPUS = HERE / "fixtures" / "card_ids" / "corpus.md"

# The closed list of role names, kept here as an independent copy of the list in check_card_ids.py, so a
# name dropped from the checker fails a test.
ROLE_NAMES = (
    "client-engineer", "code-reviewer", "crypto-engineer", "devops-engineer", "network-engineer",
    "node-engineer", "performance-engineer", "qa-engineer", "sdk-engineer", "security-lead",
    "technical-director", "technical-writer", "ux-designer",
)
PRIVATE_FOLDERS = ("design", "plans", "spikes", "retros", "audits", "gates", "archive")

# The only files the real exception list may name, each with the kinds that a mechanism there needs. An
# entry outside this table, or with a wider set of kinds, fails `test_real_exception_list_is_closed`.
CARD, BOARD, CARD_AND_PRIVATE, TOOLING, WORD = ("card",), ("board",), ("card", "private"), ("tooling",), ("workflow",)
EXCEPTION_CANDIDATES = {
    "e2e/flows.yaml": CARD,
    "tools/dev/mutants.toml": CARD,
    "tools/dev/mutants-scope-selftest.sh": CARD,
    "tools/dev/ci-submit-selftest.sh": CARD,
    "tools/dev/dev-worktree-selftest.sh": CARD + TOOLING,
    "tools/dev/dev-worktree.sh": TOOLING + WORD,
    "tools/dev/shell-pipes.sh": TOOLING,
    "tools/dev/shell-pipes-selftest.sh": TOOLING + WORD,
    "tools/dev/shell_pipes.py": TOOLING,
    "tools/dev/shellcheck-selftest.sh": TOOLING,
    "tools/guards/reuse-lint.sh": TOOLING + WORD,
    "tools/flows/check_generated.py": TOOLING + WORD,
    ".gitignore": TOOLING + WORD,
    "tools/dev/guards-select-selftest.sh": CARD_AND_PRIVATE,
    "tools/flows/check_studio_paths.py": CARD + TOOLING,
    "tools/flows/test_check_studio_paths.py": CARD_AND_PRIVATE + TOOLING,
    "tools/flows/test_check_flows.py": CARD,
    "tools/flows/test_check_card_ids.py": check_card_ids.KINDS,
    "tools/flows/fixtures/flows_base.yaml": CARD,
    "tools/flows/fixtures/root_scope/negative/card_id_guide.md": CARD,
    "tools/flows/fixtures/root_scope/negative/card_id_nested_guide.md": CARD,
    "tools/flows/fixtures/root_scope/negative/card_id_security.md": CARD,
    "justfile": BOARD + TOOLING,
    ".forgejo/scripts/ci-submit.sh": BOARD + WORD,
    "tools/flows/check_flows.py": BOARD,
}


def git(root, *args):
    return subprocess.run(["git", "-C", str(root)] + list(args), check=True, capture_output=True)


def run(root, *args, exceptions=(), track=True):
    """Track every file under the root (unless told not to), then run the checker; returns (exit code, output)."""
    if track:
        git(root, "add", "-A")
    out = io.StringIO()
    with mock.patch.object(check_card_ids, "EXCEPTIONS", tuple(exceptions), create=True), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = check_card_ids.main(["--root", str(root)] + list(args))
        except SystemExit as exc:  # argparse refuses an argument by raising
            code = exc.code
    return code, out.getvalue()


class CardIdCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(FIXTURES / "clean", self.root, dirs_exist_ok=True)
        git(self.root, "init", "-q")

    def tearDown(self):
        for current, dirs, names in os.walk(self.root):
            for name in dirs + names:
                path = Path(current) / name
                if not path.is_symlink():
                    os.chmod(path, 0o755)
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def write_bytes(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def plant(self, fixture, target):
        shutil.copy(FIXTURES / "negative" / fixture, self.root / target)

    def assert_hits(self, *hits, **kwargs):
        """The check fails with exactly these hits, each given as its `path:line: text` prefix."""
        code, out = run(self.root, **kwargs)
        self.assertEqual(code, 1, out)
        for hit in hits:
            self.assertIn(hit, out)
        self.assertIn("(%d)" % len(hits), out)
        return out

    def assert_passes(self, **kwargs):
        code, out = run(self.root, **kwargs)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)
        return out

    def assert_usage_error(self, *needles, **kwargs):
        code, out = run(self.root, **kwargs)
        self.assertEqual(code, 2, out)
        for needle in needles:
            self.assertIn(needle, out)
        return out


class DetectionCase(CardIdCase):
    def test_clean_fixture_tree_passes(self):
        self.assert_passes()

    def test_card_id_in_a_title_fails(self):
        self.plant("card_id_guide.md", "docs/guide.md")
        self.assert_hits("docs/guide.md:3: PS-068")

    def test_card_id_in_security_prose_fails(self):
        self.plant("card_id_security.md", "SECURITY.md")
        self.assert_hits("SECURITY.md:5: PS-143")

    def test_every_scanned_place_is_checked(self):
        for place in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/guide.md", "docs/other.md"):
            with self.subTest(place=place):
                self.write(place, "Done in PS-010.\n")
                self.assert_hits("%s:1: PS-010" % place)
                self.write(place, "Clean.\n")

    def test_code_spans_and_code_blocks_are_scanned(self):
        self.write("docs/guide.md", "Run `PS-010`.\n\n```\nPS-011\n```\n")
        self.assert_hits("docs/guide.md:1: PS-010", "docs/guide.md:4: PS-011")

    def test_every_card_on_a_line_is_reported(self):
        self.write("docs/guide.md", "See PS-001, PS-002 and PS-1234.\n")
        self.assert_hits("docs/guide.md:1: PS-001", "docs/guide.md:1: PS-002", "docs/guide.md:1: PS-1234")

    def test_words_that_only_look_like_card_ids_pass(self):
        self.write("docs/guide.md", "UPS-1 and ps-1 and PS-x and PS- and OPS-12 and the PS5 console.\n"
                   "The ps-12 label, ps12, ps99, maps-1234, CAPS-12, UPS-1234 and PS1 are plain words.\n")
        self.assert_passes()

    def test_card_id_in_every_spelling_fails(self):
        spellings = (("PS-1", "PS-1"), ("PS-0010", "PS-0010"), ("PS408-ONE marker", "PS408"),
                     ("a PS994-PASSWORD-MARKER", "PS994"), ("# CR-PS011-r2 #5", "PS011"),
                     ("/tmp/pigeon-ps097-keys.log", "ps097"), ("ce-ps785-gen", "ps785"), ("ps260-gen", "ps260"),
                     ("pigeon-ps796-nightly", "ps796"), ("the ps-123 worktree", "ps-123"), ("x_PS12_y", "PS12"),
                     ("(ps1234)", "ps1234"), ("before_ps_343", "ps_343"), ("of_ps_371_have", "ps_371"),
                     ("pigeon-ps_407", "ps_407"), ("PS_1234", "PS_1234"))
        self.write("docs/x.md", "".join(text + "\n" for text, _ in spellings))
        self.assert_hits(*("docs/x.md:%d: %s" % (number, matched) for number, (_, matched) in enumerate(spellings, 1)))

    def test_card_id_in_the_nested_guide_fails(self):
        self.plant("card_id_nested_guide.md", "docs/guide/cli.md")
        self.assert_hits("docs/guide/cli.md:5: PS-321")


class FileKindCase(CardIdCase):
    """The card id fails in every kind of tracked text file, wherever it sits in the tree."""

    def test_card_id_in_a_rust_comment_fails(self):
        self.write("crates/x/src/lib.rs", "// Added in PS-12.\npub fn f() {}\n")
        self.assert_hits("crates/x/src/lib.rs:1: PS-12")

    def test_card_id_in_a_python_docstring_fails(self):
        self.write("tools/x/helper.py", '"""Helper.\n\nSee PS-34 for the context.\n"""\n')
        self.assert_hits("tools/x/helper.py:3: PS-34")

    def test_card_id_in_a_shell_comment_fails(self):
        self.write("tools/x/run.sh", "#!/bin/sh\n# taken from PS-56\necho ok\n")
        self.assert_hits("tools/x/run.sh:2: PS-56")

    def test_card_id_in_a_toml_comment_fails(self):
        self.write("crates/x/Cargo.toml", "[package]\n# PS-78 pins this version\nname = \"x\"\n")
        self.assert_hits("crates/x/Cargo.toml:2: PS-78")

    def test_card_id_in_a_yaml_value_fails(self):
        self.write("e2e/other.yaml", "flows:\n  - card: PS-90\n")
        self.assert_hits("e2e/other.yaml:2: PS-90")

    def test_card_id_in_the_decision_logs_fails(self):
        self.write("docs/adr/0001-x.md", "Decided in PS-1.\n")
        self.write("docs/adr/deeper/0002.md", "Decided in PS-3.\n")
        self.write("docs/architecture/how-it-works.md", "Amended by PS-2.\n")
        self.assert_hits("docs/adr/0001-x.md:1: PS-1", "docs/adr/deeper/0002.md:1: PS-3",
                         "docs/architecture/how-it-works.md:1: PS-2")

    def test_card_id_in_a_file_without_extension_or_a_dot_file_fails(self):
        self.write("Dockerfile", "FROM scratch\n# PS-4\n")
        self.write(".config/settings", "owner = PS-5\n")
        self.assert_hits("Dockerfile:2: PS-4", ".config/settings:1: PS-5")

    def test_card_id_in_a_folder_skipped_by_other_tools_fails(self):
        for folder in ("target", "node_modules", "tests", "fixtures", "vendor"):
            with self.subTest(folder=folder):
                self.write("%s/x.rs" % folder, "// PS-6\n")
                self.assert_hits("%s/x.rs:1: PS-6" % folder)
                git(self.root, "rm", "-q", "--cached", "%s/x.rs" % folder)
                (self.root / folder / "x.rs").unlink()

    def test_card_id_at_line_start_and_after_punctuation_fails(self):
        self.write("crates/x/src/a.rs", "PS-1 opened it\n(PS-2) [PS-3] `PS-4` ,PS-5 /PS-6 _PS-7 \"PS-8\"\n")
        self.assert_hits("crates/x/src/a.rs:1: PS-1", "crates/x/src/a.rs:2: PS-2", "crates/x/src/a.rs:2: PS-3",
                         "crates/x/src/a.rs:2: PS-4", "crates/x/src/a.rs:2: PS-5", "crates/x/src/a.rs:2: PS-6",
                         "crates/x/src/a.rs:2: PS-7", "crates/x/src/a.rs:2: PS-8")

    def test_non_markdown_file_in_docs_is_scanned(self):
        self.write("docs/flows.yaml", "card: PS-001\n")
        self.write("docs/guide/notes.txt", "PS-002\n")
        self.assert_hits("docs/flows.yaml:1: PS-001", "docs/guide/notes.txt:1: PS-002")

    def test_folder_that_only_starts_like_a_decision_log_is_scanned(self):
        self.write("docs/adr-notes/x.md", "Done in PS-010.\n")
        self.write("docs/architecture-notes/x.md", "Done in PS-011.\n")
        self.assert_hits("docs/adr-notes/x.md:1: PS-010", "docs/architecture-notes/x.md:1: PS-011")

    def test_file_name_with_a_space_and_non_ascii_letters_is_scanned(self):
        self.write("docs/my notes/café.md", "Done in PS-9.\n")
        self.assert_hits("docs/my notes/café.md:1: PS-9")

    def test_every_kind_is_numbered_by_the_same_line_breaks(self):
        # A form feed, U+2028 and a lone CR are not line breaks for the report, as they are not for git.
        self.write("docs/x.md", "a\x0cb\n\u2028c\rd\nPS-1 and a user decision\n")
        self.assert_hits("docs/x.md:3: PS-1", "docs/x.md:3: user decision")


class PhraseCase(CardIdCase):
    """The closed phrase list matches as words, in any case, in every tracked text file."""

    def test_each_phrase_fails_in_mixed_case(self):
        lines = ("Approved By The User on Monday.", "SIGNED by the user.", "A User Decision.",
                 "The user DELEGATED it.", "By the User's Delegation.", "By the user’s delegation.",
                 "The Project Owner said so.", "The PROJECT-OWNER said so.", "Two user decisions.")
        self.write("docs/guide/x.md", "\n".join(lines) + "\n")
        self.assert_hits("docs/guide/x.md:1: Approved By The User", "docs/guide/x.md:2: SIGNED by the user",
                         "docs/guide/x.md:3: User Decision", "docs/guide/x.md:4: user DELEGATED",
                         "docs/guide/x.md:5: User's Delegation", "docs/guide/x.md:6: user’s delegation",
                         "docs/guide/x.md:7: Project Owner", "docs/guide/x.md:8: PROJECT-OWNER",
                         "docs/guide/x.md:9: user decisions")

    def test_each_role_name_fails(self):
        self.write("crates/x/src/roles.rs", "".join("// %s\n" % name for name in ROLE_NAMES))
        self.assert_hits(*("crates/x/src/roles.rs:%d: %s" % (number, name) for number, name in enumerate(ROLE_NAMES, 1)))

    def test_role_name_in_mixed_case_fails(self):
        self.write("docs/x.md", "Reviewed by the Security-Lead, then the QA-Engineer.\n")
        self.assert_hits("docs/x.md:1: Security-Lead", "docs/x.md:1: QA-Engineer")

    def test_board_tool_path_fails(self):
        self.write("tools/x/run.sh", "./kw list\nrun `./kw show`\n../../kw note it\n(./kw)\n")
        self.assert_hits("tools/x/run.sh:1: ./kw", "tools/x/run.sh:2: ./kw", "tools/x/run.sh:3: ./kw",
                         "tools/x/run.sh:4: ./kw")

    def test_each_private_rule_file_and_tooling_folder_fails(self):
        lines = ("see the Handbook, toolchain notes", "AGENTS.md says so", "read `CLAUDE.md`", "(.studio/guides/x.md)",
                 "tools/studio/worktree.sh makes it", "the check of tools/kanban/ci.mjs", "../../.studio here")
        self.write("crates/x/src/names.rs", "".join("// %s\n" % line for line in lines))
        self.assert_hits(*("crates/x/src/names.rs:%d: " % number for number in range(1, len(lines) + 1)))

    def test_each_workflow_word_fails(self):
        text = ("// the Studio keeps it\n// a kanban board\n// KANBAN\n// in the group run\n// the Group Run ends\n"
                "// two group runs\n// the group\n// run wraps\n// say \"group run starts\"\n// (studio) and studio.cmd\n"
                "// say \"Group run starts\"\n// \"group run\" here\n// Group run: the stage\n// a visual kanban board\n"
                "## the group run\n## group run: x\n## Group run and more\n// a Visual kanban board\n"
                "// a Visual group run\n// visual studio code\n")
        self.write("crates/x/src/words.rs", text)
        self.assert_hits("crates/x/src/words.rs:1: Studio", "crates/x/src/words.rs:2: kanban", "crates/x/src/words.rs:3: KANBAN",
                         "crates/x/src/words.rs:4: group run", "crates/x/src/words.rs:5: Group Run",
                         "crates/x/src/words.rs:6: group runs", "crates/x/src/words.rs:7: group run",
                         "crates/x/src/words.rs:9: group run", "crates/x/src/words.rs:10: studio", "crates/x/src/words.rs:10: studio",
                         "crates/x/src/words.rs:11: Group run", "crates/x/src/words.rs:12: group run",
                         "crates/x/src/words.rs:13: Group run", "crates/x/src/words.rs:14: kanban", "crates/x/src/words.rs:15: group run",
                         "crates/x/src/words.rs:16: group run", "crates/x/src/words.rs:17: Group run", "crates/x/src/words.rs:18: kanban",
                         "crates/x/src/words.rs:19: group run", "crates/x/src/words.rs:20: studio")

    def test_workflow_word_names_that_stay_pass(self):
        lines = ("Visual Studio Build Tools", "just group-run and the group-runs folder", 'docs/dev.md "Group run"',
                 'docs/dev.md \\"Group run: `just group-run`\\"', "STUDIO_CI_TOKEN_FILE and studio_mount=x",
                 "app-studio, studio-ci", "the studios and the kanbans of others")
        self.write("crates/x/src/names.rs", "".join("// %s\n" % line for line in lines))
        self.write("docs/guide.md", "# Guide\n\n## Group run: `just group-run`\n\nText.\n")
        self.assert_passes()

    def test_each_private_folder_path_fails(self):
        forms = ("internal/%s/x.md", "see ../internal/%s/", "./internal/%s here", "`internal/%s`", "(internal/%s)",
                 "Internal/%s in mixed case")
        lines = [forms[number % len(forms)] % folder for number, folder in enumerate(PRIVATE_FOLDERS)]
        self.write("crates/x/src/paths.rs", "".join("// %s\n" % line for line in lines))
        out = self.assert_hits(*("crates/x/src/paths.rs:%d: " % number for number in range(1, len(lines) + 1)))
        for folder in PRIVATE_FOLDERS:
            self.assertRegex(out, r"(?i)internal/%s" % folder)

    def test_phrase_wrapped_over_a_line_break_fails_at_its_first_line(self):
        self.write("docs/x.md", "The change was approved by the\nuser on Monday.\n")
        self.write("crates/x/src/a.rs", "/// Signed by the\n/// user.\npub fn f() {}\n")
        self.write("tools/x/run.sh", "#!/bin/sh\n# a user\n# decision\n")
        self.write("docs/y.md", "The project   owner and the\tuser\tdelegated it.\n")
        self.assert_hits("docs/x.md:1: ", "crates/x/src/a.rs:1: ", "tools/x/run.sh:2: ", "docs/y.md:1: ",
                         "docs/y.md:1: ")

    def test_phrase_wrapped_after_every_comment_leader_fails(self):
        for leader in ("//", "///", "//!", "#", "##", "*", "--", ";", ";;", ">"):
            with self.subTest(leader=leader):
                self.write("docs/x.md", "the approved by the\n  %s user wording\n" % leader)
                self.assert_hits("docs/x.md:1: approved by the user")

    def test_phrase_wrapped_with_crlf_fails(self):
        self.write_bytes("docs/x.md", b"approved by the\r\nuser\r\n")
        self.assert_hits("docs/x.md:1: approved by the user")

    def test_phrase_split_by_a_blank_line_passes(self):
        self.write("docs/x.md", "approved by the\n\nuser\n")
        self.assert_passes()

    def test_user_decision_with_a_hyphen_fails_and_end_user_decision_passes(self):
        self.write("docs/x.md", "A user-decision here.\n")
        self.assert_hits("docs/x.md:1: user-decision")
        self.write("docs/x.md", "The end-user decision is shown.\n")
        self.assert_passes()

    def test_role_name_in_plural_compound_and_prefixed_forms_fails(self):
        cases = (("Both security-leads agree.", "security-leads"), ("The code-reviewers agree.", "code-reviewers"),
                 ("A security-lead-signed residual.", "security-lead"), ("The pigeon-security-lead role.", "security-lead"),
                 ("(technical-writers)", "technical-writers"), ("a QA-Engineer-owned test", "QA-Engineer"))
        for text, matched in cases:
            with self.subTest(text=text):
                self.write("docs/x.md", text + "\n")
                self.assert_hits("docs/x.md:1: " + matched)

    def test_role_name_wrapped_at_its_hyphen_fails(self):
        for text, name in (("see security-\nlead here\n", "security-lead"), ("// security-\n// lead\n", "security-lead"),
                           ("/// the technical-\n/// director\n", "technical-director"),
                           ("# node-\n#  engineer\n", "node-engineer")):
            with self.subTest(text=text):
                self.write("docs/x.md", text)
                self.assert_hits("docs/x.md:1: " + name)

    def test_role_name_inside_a_longer_word_passes(self):
        self.write("docs/x.md", "The security-leaderboard, mysecurity-lead, security_lead and security-lead2.\n")
        self.assert_passes()

    def test_the_role_list_is_closed_and_not_read_from_the_studio_folder(self):
        self.write(".studio/roles/mail-carrier.md", "Role.\n")
        self.write("docs/x.md", "Delivered by the mail-carrier.\n")
        self.assert_passes()


class CorpusCase(CardIdCase):
    """Ordinary words pass: the corpus is scanned here and, as a tracked file, in the real run."""

    def test_corpus_passes(self):
        shutil.copy(CORPUS, self.root / "corpus.md")
        self.assert_passes()

    def test_corpus_lines_pass_in_a_rust_comment_too(self):
        lines = CORPUS.read_text(encoding="utf-8").splitlines()
        self.write("crates/x/src/corpus.rs", "".join("// %s\n" % line for line in lines))
        self.assert_passes()

    def test_corpus_is_never_an_exception(self):
        rel = CORPUS.relative_to(REPO).as_posix()
        self.assertNotIn(rel, [entry[0] for entry in getattr(check_card_ids, "EXCEPTIONS", ())])
        self.assertNotIn(rel, EXCEPTION_CANDIDATES)

    def test_checker_source_needs_no_exception(self):
        self.write("tools/flows/check_card_ids.py", (HERE / "check_card_ids.py").read_text(encoding="utf-8"))
        out = self.assert_passes()
        self.assertIn("7 files", out)  # the six files of the clean tree and the checker source


class LinkDestinationCase(CardIdCase):
    """Card ids in link targets and heading anchors are skipped; the visible text still is scanned."""

    def test_card_id_in_an_inline_link_fragment_passes(self):
        self.write("docs/security/x.md", "See [ADR 0008](../adr/0008.md#212-ps-189-note) and [up](../adr/PS-189.md#PS-189).\n")
        self.assert_passes()

    def test_card_id_in_a_reference_definition_passes(self):
        self.write("docs/security/x.md", "See [ADR][adr].\n\n[adr]: ../adr/0008.md#212-PS-189-note\n")
        self.assert_passes()

    def test_card_id_in_angle_bracket_destination_passes(self):
        self.write("docs/security/x.md", "See [ADR](<../adr/PS-189.md>).\n")
        self.assert_passes()

    def test_card_id_in_the_link_text_still_fails(self):
        self.write("docs/security/x.md", "See [PS-189](../adr/0008.md#212-ps-189-note).\n")
        self.assert_hits("docs/security/x.md:1: PS-189")

    def test_card_id_after_a_link_on_the_same_line_still_fails(self):
        self.write("docs/security/x.md", "See [ADR](../adr/0008.md#a-PS-1) done in PS-2.\n")
        out = self.assert_hits("docs/security/x.md:1: PS-2")
        self.assertNotIn("PS-1\n", out)

    def test_card_id_in_a_footnote_definition_still_fails(self):
        self.write("docs/security/x.md", "Claim.[^1]\n\n[^1]: PS-189 introduced this.\n")
        self.assert_hits("docs/security/x.md:3: PS-189")

    def test_card_id_in_a_link_title_still_fails(self):
        self.write("docs/security/x.md", 'See [ADR](../adr/0008.md "added in PS-189").\n')
        self.assert_hits("docs/security/x.md:1: PS-189")

    def test_private_folder_in_a_link_destination_fails(self):
        self.write("docs/x.md", "See [the seal](../internal/design/account-seal.md).\n")
        self.write("crates/x/src/a.rs", "/// See [the plan](../../internal/plans/m2.md).\npub fn f() {}\n")
        self.write("docs/y.md", "See [plan][p].\n\n[p]: ../internal/spikes/s3.md\n")
        self.assert_hits("docs/x.md:1: ", "crates/x/src/a.rs:1: ", "docs/y.md:3: ")


class TrackedScopeCase(CardIdCase):
    """The scope is exactly the files git tracks, and the root must be the top of a work tree."""

    def test_clean_tree_counts_every_tracked_text_file(self):
        out = self.assert_passes()
        self.assertIn("6 files", out)  # three root documents, design/notes.md, docs/guide.md, docs/guide/cli.md

    def test_untracked_file_is_not_scanned(self):
        git(self.root, "add", "-A")
        self.write("docs/scratch.md", "Done in PS-010.\n")
        self.write("crates/x/src/a.rs", "// security-lead\n")
        self.assert_passes(track=False)

    def test_file_removed_from_the_index_is_not_scanned(self):
        self.write("docs/old.md", "Done in PS-010.\n")
        git(self.root, "add", "-A")
        git(self.root, "rm", "-q", "--cached", "docs/old.md")
        self.assert_passes(track=False)

    def test_explicit_scope_argument_is_usage_error(self):
        self.write("docs/guide/deep/x.md", "Done in PS-010.\n")
        code, out = run(self.root, "docs/guide")
        self.assertEqual(code, 2, out)

    def test_root_outside_a_git_work_tree_is_usage_error(self):
        shutil.rmtree(self.root / ".git")
        self.assert_usage_error("not a git repository", track=False)

    def test_root_below_the_top_of_a_work_tree_is_usage_error(self):
        sub = self.root / "sub"
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/x.md"):
            path = sub / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("Clean.\n", encoding="utf-8")
        git(self.root, "add", "-A")
        code, out = run(sub, track=False)
        self.assertEqual(code, 2, out)

    def test_missing_git_is_usage_error(self):
        git(self.root, "add", "-A")
        with mock.patch.dict(os.environ, {"PATH": str(self.root / "no-such-bin")}):
            code, out = run(self.root, track=False)
        self.assertEqual(code, 2, out)

    def test_empty_scope_is_usage_error(self):
        git(self.root, "rm", "-q", "-r", "--cached", "--ignore-unmatch", ".")
        self.assert_usage_error("refusing to pass on nothing", track=False)

    def test_scope_of_only_binary_files_is_usage_error(self):
        shutil.rmtree(self.root / "docs")
        shutil.rmtree(self.root / "design")
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md"):
            (self.root / name).unlink()
        self.write_bytes("logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        self.assert_usage_error("refusing to pass on nothing")

    def test_tracked_file_missing_from_the_work_tree_is_usage_error(self):
        git(self.root, "add", "-A")
        (self.root / "docs" / "guide.md").unlink()
        self.assert_usage_error("docs/guide.md", track=False)

    def test_unreadable_tracked_file_is_usage_error(self):
        self.write("crates/x/src/a.rs", "pub fn f() {}\n")
        git(self.root, "add", "-A")
        os.chmod(self.root / "crates/x/src/a.rs", 0)
        if os.access(self.root / "crates/x/src/a.rs", os.R_OK):  # running as root: permissions do not apply
            self.skipTest("file permissions are not enforced")
        self.assert_usage_error("crates/x/src/a.rs", track=False)

    def test_file_name_that_is_not_utf8_is_usage_error(self):
        try:
            with open(os.fsencode(self.root) + b"/docs/caf\xe9.md", "wb") as handle:
                handle.write(b"Clean.\n")
        except OSError:
            self.skipTest("the file system refuses names that are not UTF-8")
        self.assert_usage_error("file name is not UTF-8")

    def test_tracked_symlink_is_not_followed(self):
        elsewhere = Path(tempfile.mkdtemp(dir=self.root.parent))
        self.addCleanup(shutil.rmtree, elsewhere)
        (elsewhere / "x.md").write_text("Done in PS-010.\n", encoding="utf-8")
        (self.root / "docs" / "linked-dir").symlink_to(elsewhere, target_is_directory=True)
        (self.root / "docs" / "linked-file.md").symlink_to(elsewhere / "x.md")
        self.assert_passes()

    def test_tracked_symlink_is_scanned_as_its_link_text(self):
        (self.root / "docs" / "link.md").symlink_to("PS-77.md")
        self.assert_hits("docs/link.md:1: PS-77")


class BinaryCase(CardIdCase):
    """Binary by content (a NUL in the first 8 KiB, as git decides), or a binary extension whose bytes
    are not UTF-8, is skipped; every other tracked file must be UTF-8 text."""

    def test_file_with_a_nul_in_its_first_8_kib_is_skipped(self):
        self.write_bytes("docs/blob.md", b"Done in PS-010.\n\x00\n")
        self.assert_passes()

    def test_nul_after_8_kib_is_text_and_scanned(self):
        self.write_bytes("docs/long.txt", b"a" * 8192 + b"\n\x00\nDone in PS-7.\n")
        self.assert_hits("docs/long.txt:3: PS-7")

    def test_binary_extension_with_non_utf8_bytes_and_no_nul_is_skipped(self):
        self.write_bytes("crates/x/tests/key.wrap", b"\x01\xa2\x9c@\xac\x17\x87L;\xb7\xf0xA PS-1")
        self.write_bytes("assets/logo.PNG", b"\x89PNG\r\n\x1a\n\xff\xfe PS-2")
        self.assert_passes()

    def test_binary_extension_that_is_utf8_text_is_scanned(self):
        self.write("assets/notes.png", "Done in PS-5.\n")
        self.assert_hits("assets/notes.png:1: PS-5")

    def test_non_utf8_text_file_is_usage_error(self):
        self.write_bytes("crates/x/src/a.rs", b"// caf\xe9 PS-1\n")
        self.assert_usage_error("crates/x/src/a.rs")

    def test_non_utf8_markdown_file_is_usage_error(self):
        (self.root / "docs" / "bad.md").write_bytes(b"\x89PNG\xff\xfe")
        self.assert_usage_error("docs/bad.md")


class ExceptionCase(CardIdCase):
    """Exceptions are a closed list of exact tracked files, each with the kinds it needs and a reason."""

    REGISTRY = (("docs/registry.md", ("card",), "the registry grammar names a card"),)
    OTHER_KINDS = (("phrase", "approved by the user"), ("role", "the security-lead"), ("board", "run ./kw show"),
                   ("private", "see internal/plans/m2.md"), ("tooling", "see AGENTS.md"),
                   ("workflow", "the kanban board"))

    def test_excepted_exact_file_passes(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_passes(exceptions=self.REGISTRY)

    def test_excepted_file_with_a_hit_of_another_kind_fails(self):
        for kind, text in self.OTHER_KINDS:
            with self.subTest(kind=kind):
                self.write("docs/registry.md", "closed: PS-1\n%s\n" % text)
                self.assert_hits("docs/registry.md:2: ", exceptions=self.REGISTRY)

    def test_excepted_file_passes_every_kind_its_entry_names(self):
        self.write("docs/registry.md", "closed: PS-1\nthe security-lead\n")
        self.assert_passes(exceptions=(("docs/registry.md", ("card", "role"), "a grammar and a fixture"),))

    def test_excepted_kind_with_no_hit_left_is_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_usage_error("no role hit left", "docs/registry.md",
                                exceptions=(("docs/registry.md", ("card", "role"), "a grammar and a fixture"),))

    def test_unknown_or_empty_kinds_are_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        for kinds in ((), ("cards",), ("card", "other"), ("card", "card"), "card", ["card"], None):
            with self.subTest(kinds=kinds):
                self.assert_usage_error("kinds", "docs/registry.md", exceptions=(("docs/registry.md", kinds, "why"),))

    def test_entry_that_is_not_a_triple_is_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_usage_error("(path, kinds, reason)", exceptions=(("docs/registry.md", "the old pair shape"),))

    def test_nested_file_that_ends_like_an_excepted_path_is_scanned(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.write("tools/docs/registry.md", "closed: PS-2\n")
        self.assert_hits("tools/docs/registry.md:1: PS-2", exceptions=self.REGISTRY)

    def test_case_variant_of_an_excepted_path_is_scanned(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.write("DOCS/registry.md", "closed: PS-2\n")
        self.assert_hits("DOCS/registry.md:1: PS-2", exceptions=self.REGISTRY)

    def test_excepted_path_that_does_not_exist_is_usage_error(self):
        self.assert_usage_error("docs/registry.md", exceptions=self.REGISTRY)

    def test_excepted_path_that_is_not_tracked_is_usage_error(self):
        git(self.root, "add", "-A")
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_usage_error("docs/registry.md", exceptions=self.REGISTRY, track=False)

    def test_excepted_folder_is_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_usage_error("docs", exceptions=(("docs", ("card",), "a folder"),))

    def test_excepted_path_spelled_with_a_dot_prefix_is_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_usage_error("./docs/registry.md", exceptions=(("./docs/registry.md", ("card",), "spelled path"),))

    def test_exception_without_a_reason_is_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        for reason in ("", "   "):
            with self.subTest(reason=reason):
                self.assert_usage_error("docs/registry.md", exceptions=(("docs/registry.md", ("card",), reason),))

    def test_duplicate_exception_is_usage_error(self):
        self.write("docs/registry.md", "closed: PS-1\n")
        self.assert_usage_error("docs/registry.md", exceptions=self.REGISTRY + self.REGISTRY)

    def test_exception_with_no_hit_left_is_usage_error(self):
        self.write("docs/registry.md", "closed: none\n")
        self.assert_usage_error("docs/registry.md", exceptions=self.REGISTRY)

    def test_excepted_binary_file_is_usage_error(self):
        for name, data in (("docs/registry.md", b"closed: PS-1\n\x00"), ("docs/logo.png", b"\x89PNG\xff\xfe PS-1")):
            with self.subTest(name=name):
                self.write_bytes(name, data)
                self.assert_usage_error("not a text file", name, exceptions=(("%s" % name, ("card",), "why"),))

    def test_real_exception_list_is_closed(self):
        exceptions = getattr(check_card_ids, "EXCEPTIONS", None)
        self.assertIsInstance(exceptions, tuple)
        paths = [entry[0] for entry in exceptions]
        self.assertEqual(len(paths), len(set(paths)), "duplicate entry")
        for entry in exceptions:
            with self.subTest(entry=entry):
                self.assertEqual(len(entry), 3)
                path, kinds, reason = entry
                self.assertIn(path, EXCEPTION_CANDIDATES, "only a mechanism that needs a match may be excepted")
                self.assertTrue(set(kinds) <= set(EXCEPTION_CANDIDATES[path]), "only the kinds that mechanism needs")
                self.assertTrue(isinstance(reason, str) and reason.strip(), "every entry carries its reason")
                self.assertTrue((REPO / path).is_file(), "an entry names an existing file")


class FixtureCoverageCase(unittest.TestCase):
    """Every negative fixture is planted by some test, and every planted name exists (checked in both directions)."""

    def test_negative_fixtures_and_planting_tests_match(self):
        planted = set()
        for test_file in sorted(Path(__file__).resolve().parent.glob("test_check_*.py")):
            planted.update(re.findall(r'self\.plant\("([^"/]+\.md)"', test_file.read_text(encoding="utf-8")))
        on_disk = {path.name for path in (FIXTURES / "negative").iterdir()}
        self.assertTrue(planted, "no planting test found: the pattern is stale")
        self.assertEqual(planted - on_disk, set(), "planted but missing from fixtures/root_scope/negative/")
        self.assertEqual(on_disk - planted, set(), "in fixtures/root_scope/negative/ but planted by no test")


if __name__ == "__main__":
    unittest.main()
