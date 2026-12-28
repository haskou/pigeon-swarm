# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_flows.py. Run: python3 -m unittest discover -s tools/flows -v"""

import atexit
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import check_flows

HERE = Path(__file__).resolve().parent
FIX = HERE / "fixtures"
BASE = FIX / "flows_base.yaml"
REAL = HERE.parent.parent / "e2e" / "flows.yaml"
SPEC = HERE.parent.parent / "e2e" / "README.md"
REAL_E2E = HERE.parent.parent / "e2e" / "flows"


_TMP = tempfile.TemporaryDirectory()
atexit.register(_TMP.cleanup)
_COUNT = [0]


F32_ENTRY = ('  - id: F32\n    title: "Fixture flow F32"\n'
             '    milestone: M4\n    card: PS-548\n    test: pending\n')
F34_ENTRY = F32_ENTRY.replace("F32", "F34").replace("PS-548", "PS-2055")
F35_ENTRY = F32_ENTRY.replace("F32", "F35").replace("PS-548", "PS-2146")
F36_ENTRY = F32_ENTRY.replace("F32", "F36")


def tmpfile(suffix, text):
    _COUNT[0] += 1
    path = Path(_TMP.name) / ("case%d%s" % (_COUNT[0], suffix))
    path.write_text(text, encoding="utf-8")
    return path


def run(flows, e2e, *extra):
    argv = ["--flows", str(flows), "--e2e-dir", str(e2e), "--no-spec"] + list(extra)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_flows.main(argv)
    return code, out.getvalue()


def variant(replacements):
    """Write a copy of the base fixture with text replacements; return its path."""
    text = BASE.read_text(encoding="utf-8")
    for old, new in replacements:
        assert old in text, old
        text = text.replace(old, new, 1)
    return tmpfile(".yaml", text)


class PassingCase(unittest.TestCase):
    def test_base_passes_with_m0_closed(self):
        code, out = run(BASE, FIX / "e2e_ok", "--closed", "M0")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_helpers_prefixed_with_underscore_are_ignored(self):
        self.assertNotIn("_common", check_flows.discover_tests(FIX / "e2e_ok"))

    def test_missing_e2e_dir_means_no_tests(self):
        self.assertEqual(check_flows.discover_tests(FIX / "does-not-exist"), {})

    def test_real_flows_yaml_passes_with_nothing_closed(self):
        code, out = run(REAL, REAL_E2E)
        self.assertEqual(code, 0, out)

    def test_real_flows_yaml_matches_spec_titles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check_flows.main(["--flows", str(REAL), "--e2e-dir", str(REAL_E2E), "--spec", str(SPEC)])
        self.assertEqual(code, 0, out.getvalue())

    def test_default_spec_path_is_the_e2e_readme(self):
        self.assertEqual(check_flows.DEFAULT_SPEC, SPEC)
        self.assertTrue(SPEC.is_file(), SPEC)

    def test_real_flows_yaml_passes_with_default_spec(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = check_flows.main(["--flows", str(REAL), "--e2e-dir", str(REAL_E2E)])
        self.assertEqual(code, 0, out.getvalue())

    def test_real_spec_lists_f01_to_f35_with_the_f08_and_f22_splits(self):
        expected = [fid for n in range(1, 36)
                    for fid in (["F08a", "F08b"] if n == 8 else ["F22a", "F22b"] if n == 22 else ["F%02d" % n])]
        self.assertEqual([fid for fid, _ in check_flows.spec_rows(SPEC)], expected)

    def test_a_planted_missing_row_in_the_real_readme_fails(self):
        text = SPEC.read_text(encoding="utf-8")
        row = [line for line in text.splitlines() if line.startswith("| F12 | ")]
        self.assertEqual(len(row), 1, row)
        planted = tmpfile(".md", text.replace(row[0] + "\n", "", 1))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = check_flows.main(["--flows", str(REAL), "--e2e-dir", str(REAL_E2E), "--spec", str(planted)])
        self.assertEqual(code, 1, out.getvalue())
        self.assertIn("F12 is not a known flow id", out.getvalue())

    def test_a_planted_missing_f30_row_in_the_real_readme_fails(self):
        text = SPEC.read_text(encoding="utf-8")
        row = [line for line in text.splitlines() if line.startswith("| F30 | Rename the handle")]
        self.assertEqual(len(row), 1, row)
        planted = tmpfile(".md", text.replace(row[0] + "\n", "", 1))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = check_flows.main(["--flows", str(REAL), "--e2e-dir", str(REAL_E2E), "--spec", str(planted)])
        self.assertEqual(code, 1, out.getvalue())
        self.assertIn("F30 is not a known flow id", out.getvalue())

    def test_a_planted_changed_title_in_the_real_readme_fails(self):
        text = SPEC.read_text(encoding="utf-8")
        planted = tmpfile(".md", text.replace("| F05 | Change the local password |", "| F05 | Change the password |", 1))
        self.assertNotEqual(planted.read_text(encoding="utf-8"), text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = check_flows.main(["--flows", str(REAL), "--e2e-dir", str(REAL_E2E), "--spec", str(planted)])
        self.assertEqual(code, 1, out.getvalue())
        self.assertIn("title: F05 differs from the flow table", out.getvalue())

    def test_real_spec_has_the_two_f08_titles(self):
        rows = dict(check_flows.spec_rows(SPEC))
        self.assertEqual(rows["F08a"], "Recover the identity with the seed on a new device")
        self.assertEqual(rows["F08b"], "Recover the account state and history on a new device")

    def test_real_spec_has_the_two_f22_titles(self):
        rows = dict(check_flows.spec_rows(SPEC))
        self.assertEqual(rows["F22a"], "A swarm node goes down and the swarm repairs itself")
        self.assertEqual(rows["F22b"], "Every holder of an object is lost: clients detect it and recover what they hold")


class OrphanTestCase(unittest.TestCase):
    def test_e2e_test_without_flow_fails(self):
        code, out = run(BASE, FIX / "e2e_orphan", "--closed", "M0")
        self.assertEqual(code, 1)
        self.assertIn("FAIL orphan-test: f09_unregistered.sh", out)

    def test_e2e_test_name_outside_convention_fails(self):
        code, out = run(BASE, FIX / "e2e_badname", "--closed", "M0")
        self.assertEqual(code, 1)
        self.assertIn("FAIL bad-test-name: misc_test.sh", out)

    def test_assigning_the_orphan_to_its_flow_fixes_it(self):
        flows = variant([("id: F09\n    title: \"Verify the fingerprint; a change of a verified identity blocks sending\"\n"
                          "    milestone: M1\n    card: PS-027\n    test: pending",
                          "id: F09\n    title: \"Verify the fingerprint; a change of a verified identity blocks sending\"\n"
                          "    milestone: M1\n    card: PS-027\n    test: f09_unregistered")])
        code, out = run(flows, FIX / "e2e_orphan", "--closed", "M0")
        self.assertEqual(code, 0, out)


class PendingInClosedMilestoneCase(unittest.TestCase):
    def test_pending_flow_in_closed_milestone_fails(self):
        code, out = run(BASE, FIX / "e2e_ok", "--closed", "M0,M1")
        self.assertEqual(code, 1)
        self.assertIn("FAIL pending-in-closed: F04 ", out)
        self.assertNotIn("pending-in-closed: F01", out)  # F01 has its test
        self.assertNotIn("pending-in-closed: F02", out)  # M2 is still open

    def test_pending_f08b_in_closed_m2_fails(self):
        code, out = run(BASE, FIX / "e2e_ok", "--closed", "M2")
        self.assertEqual(code, 1, out)
        self.assertIn("pending-in-closed: F08b", out)

    def test_pending_f22b_in_closed_m2_fails(self):
        code, out = run(BASE, FIX / "e2e_ok", "--closed", "M2")
        self.assertEqual(code, 1, out)
        self.assertIn("pending-in-closed: F22b", out)

    def test_pending_f32_in_closed_m4_fails(self):
        code, out = run(BASE, FIX / "e2e_ok", "--closed", "M4")
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL pending-in-closed: F32 (card PS-548)", out)
        self.assertNotIn("not a known flow id", out)

    def test_pending_is_fine_while_milestone_is_open(self):
        code, _ = run(BASE, FIX / "e2e_ok")
        self.assertEqual(code, 0)

    def test_closed_list_in_yaml_is_honoured(self):
        flows = variant([("closed: []", "closed: [M0, M1]")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1)
        self.assertIn("pending-in-closed: F04", out)

    def test_gate_card_of_a_slice_counts_for_its_milestone(self):
        cards = [{"id": "PS-929", "epic": "Gate", "milestone": "M1.2", "status": "done"}]
        self.assertEqual(check_flows.closed_from_kw(cards), {"M1"})

    def test_gate_card_of_an_earlier_slice_does_not_close_the_milestone(self):
        cards = [{"id": "PS-929", "epic": "Gate", "milestone": "M1.2", "status": "done"},
                 {"id": "PS-029", "epic": "Gate", "milestone": "M1.6", "status": "review"}]
        self.assertEqual(check_flows.closed_from_kw(cards), set())

    def test_gate_card_of_an_earlier_milestone_slice_does_not_close_a_later_milestone(self):
        cards = [{"id": "PS-019", "epic": "Gate", "milestone": "M0.4", "status": "done"},
                 {"id": "PS-029", "epic": "Gate", "milestone": "M1.6", "status": "review"}]
        self.assertEqual(check_flows.closed_from_kw(cards), {"M0"})

    def test_open_gate_card_in_the_last_slice_keeps_the_milestone_open_in_either_order(self):
        done = {"id": "PS-1343", "epic": "Gate", "milestone": "M1.5", "status": "done"}
        open_card = {"id": "PS-029", "epic": "Gate", "milestone": "M1.5", "status": "review"}
        self.assertEqual(check_flows.closed_from_kw([done, open_card]), set())
        self.assertEqual(check_flows.closed_from_kw([open_card, done]), set())

    def test_every_gate_card_of_the_last_slice_done_closes_the_milestone(self):
        cards = [{"id": "PS-1343", "epic": "Gate", "milestone": "M1.5", "status": "done"},
                 {"id": "PS-029", "epic": "Gate", "milestone": "M1.5", "status": "done"},
                 {"id": "PS-929", "epic": "Gate", "milestone": "M1.2", "status": "review"}]
        self.assertEqual(check_flows.closed_from_kw(cards), {"M1"})

    def test_closed_from_kw_json_uses_done_gate_cards(self):
        cards = [{"id": "PS-019", "epic": "Gate", "milestone": "M0", "status": "done"},
                 {"id": "PS-029", "epic": "Gate", "milestone": "M1", "status": "review"},
                 {"id": "PS-022", "epic": "Identity", "milestone": "M1", "status": "done"}]
        self.assertEqual(check_flows.closed_from_kw(cards), {"M0"})
        closed_m1 = [dict(card, status="done") if card["id"] == "PS-029" else card for card in cards]
        kw = tmpfile(".json", json.dumps(closed_m1))
        code, out = run(BASE, FIX / "e2e_ok", "--kw-json", str(kw))
        self.assertEqual(code, 1)
        self.assertIn("pending-in-closed: F04", out)


class SchemaCase(unittest.TestCase):
    def test_duplicate_id(self):
        flows = variant([("id: F02\n", "id: F01\n")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1)
        self.assertIn("duplicate flow id F01", out)
        self.assertIn("flow F02 is missing", out)

    def test_unknown_milestone(self):
        flows = variant([("milestone: M1\n    card: PS-023", "milestone: M9\n    card: PS-023")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1)
        self.assertIn("unknown milestone M9", out)

    def test_missing_field(self):
        flows = variant([("    card: PS-025\n", "")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1)
        self.assertIn("F07 is missing fields: card", out)

    def test_test_referenced_but_absent(self):
        flows = variant([("test: f01_create_identity", "test: f01_other")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1)
        self.assertIn("missing-test: F01 references 'f01_other'", out)

    def test_test_with_another_flows_prefix(self):
        flows = variant([("test: f01_create_identity", "test: f02_create_identity")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1)
        self.assertIn("prefix of another flow", out)

    def test_old_f08_id_is_refused(self):
        flows = variant([("id: F08a\n", "id: F08\n")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("F08 is not a known flow id", out)
        self.assertIn("flow F08a is missing", out)

    def test_f08b_with_an_f08a_test_is_refused(self):
        flows = variant([("id: F08b\n    title: \"Recover the account state and history on a new device\"\n"
                          "    milestone: M2\n    card: PS-684\n    test: pending",
                          "id: F08b\n    title: \"Recover the account state and history on a new device\"\n"
                          "    milestone: M2\n    card: PS-684\n    test: f08a_create_identity")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("F08b test 'f08a_create_identity' has the prefix of another flow", out)

    def test_old_f22_id_is_refused(self):
        flows = variant([("id: F22a\n", "id: F22\n")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("F22 is not a known flow id", out)
        self.assertIn("flow F22a is missing", out)

    def test_f22b_with_an_f22a_test_is_refused(self):
        flows = variant([("    card: PS-1935\n    test: pending", "    card: PS-1935\n    test: f22a_swarm_repair")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("F22b test 'f22a_swarm_repair' has the prefix of another flow", out)

    def test_no_spec_lists_f22a_and_f22b(self):
        self.assertIn("F22a", check_flows.BUILTIN_IDS)
        self.assertIn("F22b", check_flows.BUILTIN_IDS)
        self.assertNotIn("F22", check_flows.BUILTIN_IDS)
        flows = variant([("  - id: F22b\n", "  - id: F22c\n")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("F22c is not a known flow id", out)
        self.assertIn("flow F22b is missing", out)

    def test_title_must_match_spec(self):
        rows = base_rows()
        rows[0] = ("F01", "Another title")
        code, out = run_spec(BASE, spec_text(rows))
        self.assertEqual(code, 1)
        self.assertIn("title: F01 differs from the flow table", out)

    def test_unsupported_syntax_is_usage_error(self):
        code, _ = run(tmpfile(".yaml", "flows:\n  - {id: F01}\n"), FIX / "e2e_ok")
        self.assertEqual(code, 2)


def spec_text(rows, heading="## v1 flows (each with its e2e test in `e2e/flows.yaml`)", sep="| %s | %s |",
              header="| ID | Flow |"):
    lines = [heading, "", header, "|---|---|"] + [sep % row for row in rows] + ["", "CI fails if ...", "", "## Other"]
    return "\n".join(lines) + "\n"


def base_rows():
    doc = check_flows.parse_flows(BASE.read_text(encoding="utf-8"))
    return [(f["id"], f["title"]) for f in doc["flows"] if f["id"] != "skeleton"]


def run_spec(flows, spec_text_, e2e=None, *extra):
    spec = tmpfile(".md", spec_text_)
    argv = ["--flows", str(flows), "--e2e-dir", str(e2e or FIX / "e2e_ok"), "--spec", str(spec)] + list(extra)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_flows.main(argv)
    return code, out.getvalue()


class SpecDerivedIdsCase(unittest.TestCase):
    """The expected ids come from the flow table of e2e/README.md, not from a hardcoded list."""

    def test_spec_matching_the_flows_passes(self):
        code, out = run_spec(BASE, spec_text(base_rows()))
        self.assertEqual(code, 0, out)

    def test_new_flow_in_spec_fails(self):
        code, out = run_spec(BASE, spec_text(base_rows() + [("F36", "A new flow")]))
        self.assertEqual(code, 1, out)
        self.assertIn("flow F36 is missing", out)

    def test_flow_removed_from_spec_fails(self):
        code, out = run_spec(BASE, spec_text(base_rows()[:-1]))
        self.assertEqual(code, 1, out)
        self.assertIn("F35 is not a known flow id", out)

    def test_table_format_change_fails(self):
        code, out = run_spec(BASE, spec_text(base_rows(), sep="|%s|%s"))  # no spaces, no closing pipe
        self.assertEqual(code, 1, out)
        self.assertIn("no flow rows", out)

    def test_uppercase_suffix_in_a_spec_row_fails(self):
        rows = base_rows()
        rows[7] = ("F08A", rows[7][1])  # F08a is the eighth flow after skeleton
        code, out = run_spec(BASE, spec_text(rows))
        self.assertEqual(code, 1, out)
        self.assertIn("looks like a flow id but does not parse", out)
        self.assertIn("'F08A'", out)

    def test_malformed_flow_row_fails(self):
        code, out = run_spec(BASE, spec_text(base_rows(), sep="| %s | %s"))  # no closing pipe
        self.assertEqual(code, 1, out)
        self.assertIn("looks like a flow id but does not parse", out)

    def test_empty_table_fails(self):
        code, out = run_spec(BASE, spec_text([]))
        self.assertEqual(code, 1, out)
        self.assertIn("no flow rows", out)

    def test_missing_section_fails(self):
        code, out = run_spec(BASE, spec_text(base_rows(), heading="## Something else"))
        self.assertEqual(code, 1, out)
        self.assertIn("section 'v1 flows' not found", out)

    def test_rows_outside_section_are_not_taken(self):
        text = spec_text(base_rows()) + "\n| F36 | Outside the section |\n"
        code, out = run_spec(BASE, text)
        self.assertEqual(code, 0, out)

    def test_duplicate_row_in_spec_fails(self):
        code, out = run_spec(BASE, spec_text(base_rows() + [base_rows()[0]]))
        self.assertEqual(code, 1, out)
        self.assertIn("lists F01 twice", out)

    def test_no_spec_flag_uses_builtin_ids(self):
        code, out = run(BASE, FIX / "e2e_ok")  # run() passes --no-spec
        self.assertEqual(code, 0, out)
        self.assertIn("--no-spec", out)

    def test_f32_missing_without_spec_fails(self):
        flows = variant([(F32_ENTRY, "")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("flow F32 is missing", out)

    def test_f34_missing_without_spec_fails(self):
        flows = variant([(F34_ENTRY, "")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("flow F34 is missing", out)

    def test_f35_missing_without_spec_fails(self):
        flows = variant([(F35_ENTRY, "")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("flow F35 is missing", out)

    def test_f36_is_not_a_builtin_id(self):
        flows = variant([(F32_ENTRY, F32_ENTRY + F36_ENTRY)])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertEqual(code, 1, out)
        self.assertIn("F36 is not a known flow id", out)

    def test_missing_spec_file_is_a_usage_error(self):
        out = io.StringIO()
        argv = ["--flows", str(BASE), "--e2e-dir", str(FIX / "e2e_ok"), "--spec", str(HERE / "no-such-spec.md")]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = check_flows.main(argv)
        self.assertEqual(code, 2, out.getvalue())
        self.assertIn("flow table file not found", out.getvalue())

    def test_no_spec_flag_overrides_a_missing_spec_path(self):
        code, out = run(BASE, FIX / "e2e_ok", "--spec", str(HERE / "no-such-spec.md"))
        self.assertEqual(code, 0, out)

    def test_spanish_table_header_is_not_taken(self):
        code, out = run_spec(BASE, spec_text(base_rows(), header="| ID | Flujo |"))
        self.assertEqual(code, 1, out)
        self.assertIn("no flow rows", out)

    def test_rows_before_the_header_are_not_taken(self):
        text = spec_text(base_rows()).replace("| ID | Flow |\n|---|---|\n", "", 1)
        text = text.replace("\nCI fails if", "\n| ID | Flow |\n|---|---|\n\nCI fails if", 1)
        code, out = run_spec(BASE, text)
        self.assertEqual(code, 1, out)
        self.assertIn("no flow rows", out)


class TopLevelKeysCase(unittest.TestCase):
    """The only top-level keys are milestones, closed and flows; the first two are lists."""

    def test_typo_in_top_level_key_fails(self):
        flows = variant([("closed: []", "closd: [M0, M1]")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("unknown top-level key 'closd'", out)

    def test_closed_scalar_fails(self):
        flows = variant([("closed: []", "closed: M0")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("'closed' must be a list", out)

    def test_closed_empty_value_fails(self):
        flows = variant([("closed: []", "closed:")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("'closed' must be a list", out)

    def test_milestones_scalar_fails(self):
        flows = variant([("milestones: [M0, M1, M2, M3, M4, M5]", "milestones: M0")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("'milestones' must be a list", out)

    def test_duplicate_top_level_key_fails(self):
        flows = variant([("closed: []", "closed: []\nclosed: [M0]")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("duplicate top-level key 'closed'", out)


class DuplicateKeyInFlowCase(unittest.TestCase):
    """A key repeated inside one flow must not keep the last value silently."""

    def test_duplicate_key_in_flow_fails(self):
        flows = variant([("    card: PS-025\n", "    card: PS-025\n    card: PS-999\n")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("duplicate key 'card'", out)

    def test_duplicate_key_on_item_line_fails(self):
        flows = variant([("  - id: F07\n", "  - id: F07\n    id: F08\n")])
        code, out = run(flows, FIX / "e2e_ok")
        self.assertNotEqual(code, 0, out)
        self.assertIn("duplicate key 'id'", out)


class DuplicateTestIdCase(unittest.TestCase):
    """Files f01_a.rs, f01_a.sh and f01_a/ share one id and must not merge silently."""

    def make_dir(self, files=(), dirs=()):
        d = Path(tempfile.mkdtemp(dir=_TMP.name))
        for name in ("skeleton_two_cli_roundtrip.sh", "f01_create_identity.sh"):
            (d / name).write_text("#\n", encoding="utf-8")
        for name in files:
            (d / name).write_text("#\n", encoding="utf-8")
        for name in dirs:
            (d / name).mkdir()
            (d / name / "run.sh").write_text("#\n", encoding="utf-8")
        return d

    def test_two_extensions_same_id_fail(self):
        d = self.make_dir(files=["f01_create_identity.rs"])
        code, out = run(BASE, d, "--closed", "M0")
        self.assertEqual(code, 1, out)
        self.assertIn("duplicate-test: id f01_create_identity", out)
        self.assertIn("f01_create_identity.rs", out)
        self.assertIn("f01_create_identity.sh", out)

    def test_file_and_directory_same_id_fail(self):
        d = self.make_dir(dirs=["f01_create_identity"])
        code, out = run(BASE, d, "--closed", "M0")
        self.assertEqual(code, 1, out)
        self.assertIn("duplicate-test: id f01_create_identity", out)

    def test_distinct_ids_pass(self):
        d = self.make_dir(files=["_helper.rs"])
        code, out = run(BASE, d, "--closed", "M0")
        self.assertEqual(code, 0, out)

    def test_discover_tests_still_returns_first_path_per_id(self):
        d = self.make_dir(files=["f01_create_identity.rs"])
        self.assertEqual(check_flows.discover_tests(d)["f01_create_identity"].name, "f01_create_identity.rs")


if __name__ == "__main__":
    unittest.main()
