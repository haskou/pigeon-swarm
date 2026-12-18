#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: no standard tool checks that every flow of e2e/flows.yaml has its e2e script and every script has a flow (a JSON schema cannot read the file tree).
"""Verifier for e2e/flows.yaml: every flow has its e2e test and every e2e test has a flow.

Python 3.9+, standard library only. Rules and conventions are documented in the header
of e2e/flows.yaml. The flow table (the "spec" of the --spec option) is the "v1 flows" section of
e2e/README.md; a missing file is a usage error unless --no-spec is given. Exit codes: 0 = pass,
1 = rule violations, 2 = usage or parse error (including a missing flow table file).
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLOW_FIELDS = ("id", "title", "milestone", "card", "test")
TOP_KEYS = ("milestones", "closed", "flows")
LIST_KEYS = ("milestones", "closed")
# Used only with --no-spec; otherwise the ids come from the flow table of e2e/README.md.
# F08 is split into F08a (identity, M1) and F08b (account state and history, M2); F22 is split
# into F22a (a swarm node goes down and the swarm repairs itself) and F22b (every holder of an
# object is lost).
BUILTIN_IDS = ["skeleton"] + [
    flow_id
    for n in (*range(1, 33), 34)
    for flow_id in (["F08a", "F08b"] if n == 8 else ["F22a", "F22b"] if n == 22 else ["F%02d" % n])
]
# A flow id may carry one lower-case suffix letter: f08a_* -> F08a, f22b_* -> F22b.
TEST_NAME = re.compile(r"^(f[0-9]{2}[a-z]?|skeleton)_[a-z0-9_]+$")
CARD = re.compile(r"^PS-[0-9]+$")
MILESTONE = re.compile(r"^M[0-9]+$")
PENDING = "pending"


class ParseError(Exception):
    pass


def _scalar(raw, where):
    raw = raw.strip()
    if raw.startswith('"'):
        if len(raw) < 2 or not raw.endswith('"'):
            raise ParseError("%s: unterminated string" % where)
        body = raw[1:-1]
        if re.search(r'(?<!\\)"', body):
            raise ParseError("%s: stray quote in string" % where)
        return re.sub(r'\\(["\\])', r"\1", body)
    if raw.startswith("["):
        if not raw.endswith("]"):
            raise ParseError("%s: unterminated list" % where)
        inner = raw[1:-1].strip()
        return [x.strip() for x in inner.split(",")] if inner else []
    return raw


def _put(flow, key, value, where):
    if key in flow:
        raise ParseError("%s: duplicate key %r in one flow" % (where, key))
    flow[key] = value


def parse_flows(text):
    """Parse the documented YAML subset into {'milestones': [...], 'closed': [...], 'flows': [...]}."""
    doc = {"flows": []}
    seen_top = set()
    in_flows = False
    current = None
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        where = "line %d" % no
        item = re.match(r"^\s+-\s+([A-Za-z_]+):\s*(.*)$", line)
        cont = re.match(r"^\s+([A-Za-z_]+):\s*(.*)$", line)
        top = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if top:
            key, val = top.groups()
            in_flows = key == "flows"
            current = None
            if key not in TOP_KEYS:
                raise ParseError("%s: unknown top-level key %r (allowed: %s)" % (where, key, ", ".join(TOP_KEYS)))
            if key in seen_top:
                raise ParseError("%s: duplicate top-level key %r" % (where, key))
            seen_top.add(key)
            if in_flows:
                if val.strip():
                    raise ParseError("%s: 'flows:' must be a block list" % where)
            else:
                doc[key] = _scalar(val, where)
                if not isinstance(doc[key], list):
                    raise ParseError("%s: %r must be a list like [M0, M1] (use [] for none)" % (where, key))
        elif in_flows and item:
            current = {}
            doc["flows"].append(current)
            _put(current, item.group(1), _scalar(item.group(2), where), where)
        elif in_flows and cont and current is not None:
            _put(current, cont.group(1), _scalar(cont.group(2), where), where)
        else:
            raise ParseError("%s: unsupported syntax: %r" % (where, line))
    return doc


def scan_tests(e2e_dir):
    """Return ({test id: first path}, {test id: [every path]} for ids found more than once)."""
    found = {}
    clashes = {}
    if not e2e_dir.is_dir():
        return found, clashes
    for entry in sorted(e2e_dir.iterdir()):
        name = entry.name
        if name.startswith((".", "_")) or name == "README.md":
            continue
        test_id = name if entry.is_dir() else name.split(".", 1)[0]
        if test_id in found:
            clashes.setdefault(test_id, [found[test_id]]).append(entry)
        else:
            found[test_id] = entry
    return found, clashes


def discover_tests(e2e_dir):
    """Return {test id: path} for every entry directly under e2e_dir (see header of e2e/flows.yaml)."""
    return scan_tests(e2e_dir)[0]


SPEC_SECTION = re.compile(r"^#{1,6}[ \t]+v1 flows\b.*$", re.M)
# One lower-case suffix letter: F01, F08a, F22b. F08A does not parse and is reported, never skipped.
SPEC_ROW = re.compile(r"^\| (F[0-9]{2}[a-z]?) \| (.*?) \|[ \t]*$")
# The English table header: a table in another language or layout is not taken.
SPEC_HEADER = re.compile(r"^\| ID \| Flow \|[ \t]*$", re.M)
DEFAULT_SPEC = ROOT / "e2e" / "README.md"


def spec_rows(spec_path):
    """Rows (id, title) of the flow table in the "v1 flows" section of e2e/README.md, or None if the file is not there.

    Returns None only for a missing file; a section or table that cannot be parsed (no "v1 flows" heading, no
    English "| ID | Flow |" header in the section, no rows) gives [] so check() fails. A row whose first
    cell looks like a flow id but does not parse is returned as (cell, None), so check() fails loudly
    instead of skipping the row.
    """
    if not spec_path.is_file():
        return None
    text = spec_path.read_text(encoding="utf-8")
    start = SPEC_SECTION.search(text)
    if not start:
        return []
    body = text[start.end():]
    end = re.search(r"^#{1,6}[ \t]", body, re.M)
    section = body[:end.start()] if end else body
    header = SPEC_HEADER.search(section)
    if not header:
        return []
    rows = []
    for line in section[header.end():].splitlines():
        if not line.lstrip().startswith("|"):
            continue
        match = SPEC_ROW.match(line)
        if match:
            rows.append((match.group(1), match.group(2)))
            continue
        cells = line.split("|")
        first = cells[1].strip() if len(cells) > 2 else ""
        if re.match(r"^F[0-9]", first):
            rows.append((first, None))
    return rows


def _slice_key(milestone):
    """Order of a board milestone: M1.9 before M1.10; a bare M1 counts as slice 0."""
    base, _, rest = milestone.partition(".")
    slices = tuple(int(part) if part.isdigit() else 0 for part in rest.split(".")) if rest else (0,)
    return (base, slices)


def closed_from_kw(kw_json):
    """Milestones whose Gate cards (epic Gate) of the last slice are all done, from the JSON card list of the task board.

    A milestone in slices (M1.1 .. M1.6) is closed only by the Gate cards of its last
    slice: a Gate card of an earlier slice belongs to its base milestone (M1.3 -> M1)
    but does not close it. Several Gate cards in the last slice must all be done.
    """
    gates = {}
    for card in kw_json:
        if card.get("epic") == "Gate":
            gates.setdefault(card["milestone"].split(".")[0], []).append(card)
    closed = set()
    for base, cards in gates.items():
        last_slice = max(_slice_key(card["milestone"]) for card in cards)
        last = [card for card in cards if _slice_key(card["milestone"]) == last_slice]
        if all(card.get("status") == "done" for card in last):
            closed.add(base)
    return closed


def check(doc, tests, closed, rows=None, clashes=None):
    """Return the list of violations (strings); empty means pass.

    rows: result of spec_rows() (None = --no-spec; ids fall back to BUILTIN_IDS and titles are not compared).
    """
    errors = []
    titles = None
    expected_ids = BUILTIN_IDS
    if rows is not None:
        if not rows:
            errors.append("spec: section 'v1 flows' not found or no flow rows in its table "
                          "(format changed? want '| ID | Flow |' then '| F01 | title |' rows under a 'v1 flows' heading)")
        else:
            titles = {}
            for fid, title in rows:
                if title is None:
                    errors.append("spec: 'v1 flows' row %r looks like a flow id but does not parse "
                                  "(want '| F01 | title |' or '| F08a | title |'); no flow rows are taken "
                                  "from it" % fid)
                    continue
                if fid in titles:
                    errors.append("spec: 'v1 flows' lists %s twice" % fid)
                titles.setdefault(fid, title)
            expected_ids = ["skeleton"] + list(titles)
    milestones = doc.get("milestones")
    if not isinstance(milestones, list) or not milestones or not all(MILESTONE.match(m) for m in milestones):
        errors.append("schema: 'milestones' must be a non-empty list like [M0, M1]")
        milestones = []
    unknown_closed = [m for m in closed if m not in milestones]
    if unknown_closed:
        errors.append("schema: closed milestones not in 'milestones': %s" % ", ".join(sorted(unknown_closed)))

    seen = {}
    referenced = {}
    for i, flow in enumerate(doc.get("flows", [])):
        fid = flow.get("id", "<entry %d>" % (i + 1))
        extra = sorted(set(flow) - set(FLOW_FIELDS))
        missing = [f for f in FLOW_FIELDS if not flow.get(f)]
        if extra:
            errors.append("schema: %s has unknown fields: %s" % (fid, ", ".join(extra)))
        if missing:
            errors.append("schema: %s is missing fields: %s" % (fid, ", ".join(missing)))
            continue
        if fid in seen:
            errors.append("schema: duplicate flow id %s" % fid)
        seen[fid] = flow
        if fid not in expected_ids:
            errors.append("schema: %s is not a known flow id (%s or skeleton)"
                          % (fid, "flow table" if titles is not None else "F01-F32 and F34 with F08 and F22 split into a and b"))
        if flow["milestone"] not in milestones:
            errors.append("schema: %s has unknown milestone %s" % (fid, flow["milestone"]))
        if not CARD.match(flow["card"]):
            errors.append("schema: %s has malformed card %r (want PS-NNN)" % (fid, flow["card"]))
        if titles is not None and fid in titles and flow["title"] != titles[fid]:
            errors.append("title: %s differs from the flow table: %r != %r" % (fid, flow["title"], titles[fid]))

        test = flow["test"]
        if test == PENDING:
            if flow["milestone"] in closed:
                errors.append("pending-in-closed: %s (card %s) has test: pending but milestone %s is closed"
                              % (fid, flow["card"], flow["milestone"]))
            continue
        if not TEST_NAME.match(test):
            errors.append("schema: %s test %r does not follow <f01|skeleton>_<name>" % (fid, test))
        elif test.split("_", 1)[0] != fid.lower():
            errors.append("schema: %s test %r has the prefix of another flow" % (fid, test))
        if test in referenced:
            errors.append("schema: test %s is referenced by both %s and %s" % (test, referenced[test], fid))
        referenced[test] = fid
        if test not in tests:
            errors.append("missing-test: %s references %r but e2e/flows has no such test" % (fid, test))

    for expected in expected_ids:
        if expected not in seen:
            errors.append("schema: flow %s is missing" % expected)

    for test_id, paths in sorted((clashes or {}).items()):
        errors.append("duplicate-test: id %s is used by %s (one file or directory per test id)"
                      % (test_id, ", ".join(p.name for p in paths)))

    for test_id, path in sorted(tests.items()):
        if not TEST_NAME.match(test_id):
            errors.append("bad-test-name: %s does not follow <f01|skeleton>_<name> (prefix helpers with '_')" % path.name)
        elif test_id not in referenced:
            errors.append("orphan-test: %s is not referenced by any flow in e2e/flows.yaml" % path.name)
    return errors


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--flows", type=Path, default=ROOT / "e2e" / "flows.yaml")
    ap.add_argument("--e2e-dir", type=Path, default=ROOT / "e2e" / "flows")
    ap.add_argument("--spec", type=Path, default=DEFAULT_SPEC,
                    help="document whose 'v1 flows' table gives the expected flow ids and titles (default: %(default)s); "
                         "a missing file is a usage error (exit 2)")
    ap.add_argument("--no-spec", action="store_true",
                    help="do not read the flow table: ids from the built-in F01-F32 and F34 list (F08a/F08b, F22a/F22b), titles not compared")
    ap.add_argument("--closed", help="comma-separated closed milestones (overrides 'closed:' in flows.yaml)")
    ap.add_argument("--kw-json", metavar="FILE", help="output of `./kw list --json` ('-' = stdin); "
                    "closed = milestones whose last-slice Gate card is done (overrides 'closed:')")
    args = ap.parse_args(argv)

    try:
        doc = parse_flows(args.flows.read_text(encoding="utf-8"))
        if args.closed is not None:
            closed = {m.strip() for m in args.closed.split(",") if m.strip()}
        elif args.kw_json:
            raw = sys.stdin.read() if args.kw_json == "-" else Path(args.kw_json).read_text(encoding="utf-8")
            closed = closed_from_kw(json.loads(raw))
        else:
            closed = set(doc.get("closed") or [])
    except (OSError, ParseError, ValueError, KeyError, TypeError) as exc:
        print("flows: cannot read input: %s" % exc, file=sys.stderr)
        return 2

    if args.no_spec:
        rows = None
        print("flows: --no-spec: titles not compared, ids taken from the built-in F01-F32 and F34 list "
              "(F08 split into F08a and F08b, F22 into F22a and F22b)", file=sys.stderr)
    else:
        rows = spec_rows(args.spec)
        if rows is None:
            print("flows: flow table file not found: %s (pass --spec <path>, or --no-spec to use the built-in ids)" % args.spec,
                  file=sys.stderr)
            return 2
    tests, clashes = scan_tests(args.e2e_dir)
    errors = check(doc, tests, closed, rows, clashes)
    for err in errors:
        print("FAIL " + err)
    flows = doc.get("flows", [])
    done = sum(1 for f in flows if f.get("test") not in (None, PENDING))
    print("flows: %d flows, %d with test, %d pending, %d e2e tests found, closed=[%s]: %s"
          % (len(flows), done, len(flows) - done, len(tests), ",".join(sorted(closed)),
             "FAIL (%d)" % len(errors) if errors else "PASS"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
