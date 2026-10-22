#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verifier for docs/flows.yaml (spec 7.2): every flow has its e2e test and every e2e test has a flow.

Python 3.9+, standard library only. Rules and conventions are documented in the header
of docs/flows.yaml. The spec is docs/architecture/v1-design.md; a missing spec is a usage error
unless --no-spec is given. Exit codes: 0 = pass, 1 = rule violations, 2 = usage or parse error
(including a missing spec).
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
# Used only with --no-spec; otherwise the ids come from the 7.2 table of the spec.
BUILTIN_IDS = ["skeleton"] + ["F%02d" % n for n in range(1, 29)]
TEST_NAME = re.compile(r"^(f[0-9]{2}|skeleton)_[a-z0-9_]+$")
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
    """Return {test id: path} for every entry directly under e2e_dir (see header of flows.yaml)."""
    return scan_tests(e2e_dir)[0]


SPEC_SECTION = re.compile(r"^#{1,6}[ \t]+7\.2\b.*$", re.M)
SPEC_ROW = re.compile(r"^\| (F[0-9]{2}) \| (.*?) \|[ \t]*$", re.M)
# The English table header (PS-089): a table in another language or layout is not taken.
SPEC_HEADER = re.compile(r"^\| ID \| Flow \|[ \t]*$", re.M)
DEFAULT_SPEC = ROOT / "docs" / "architecture" / "v1-design.md"


def spec_rows(spec_path):
    """Rows (id, title) of the flow table in section 7.2 of the spec, or None if the spec file is not there.

    Returns None only for a missing file; a section or table that cannot be parsed (no 7.2 heading, no
    English "| ID | Flow |" header in the section, no rows) gives [] so check() fails.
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
    return SPEC_ROW.findall(section[header.end():])


def closed_from_kw(kw_json):
    """Milestones whose Gate card (epic Gate) is done, from `./kw list --json`."""
    return {c["milestone"] for c in kw_json if c.get("epic") == "Gate" and c.get("status") == "done"}


def check(doc, tests, closed, rows=None, clashes=None):
    """Return the list of violations (strings); empty means pass.

    rows: result of spec_rows() (None = --no-spec; ids fall back to BUILTIN_IDS and titles are not compared).
    """
    errors = []
    titles = None
    expected_ids = BUILTIN_IDS
    if rows is not None:
        if not rows:
            errors.append("spec: section 7.2 not found or no flow rows in its table "
                          "(format changed? want '| ID | Flow |' then '| F01 | title |' rows under a '7.2' heading)")
        else:
            titles = {}
            for fid, title in rows:
                if fid in titles:
                    errors.append("spec: section 7.2 lists %s twice" % fid)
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
                          % (fid, "spec 7.2 table" if titles is not None else "F01-F28"))
        if flow["milestone"] not in milestones:
            errors.append("schema: %s has unknown milestone %s" % (fid, flow["milestone"]))
        if not CARD.match(flow["card"]):
            errors.append("schema: %s has malformed card %r (want PS-NNN)" % (fid, flow["card"]))
        if titles is not None and fid in titles and flow["title"] != titles[fid]:
            errors.append("title: %s differs from spec 7.2: %r != %r" % (fid, flow["title"], titles[fid]))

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
            errors.append("orphan-test: %s is not referenced by any flow in docs/flows.yaml" % path.name)
    return errors


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--flows", type=Path, default=ROOT / "docs" / "flows.yaml")
    ap.add_argument("--e2e-dir", type=Path, default=ROOT / "e2e" / "flows")
    ap.add_argument("--spec", type=Path, default=DEFAULT_SPEC,
                    help="spec whose 7.2 table gives the expected flow ids and titles (default: %(default)s); "
                         "a missing file is a usage error (exit 2)")
    ap.add_argument("--no-spec", action="store_true",
                    help="do not read the spec: ids from the built-in F01-F28 list, titles not compared")
    ap.add_argument("--closed", help="comma-separated closed milestones (overrides 'closed:' in flows.yaml)")
    ap.add_argument("--kw-json", metavar="FILE", help="output of `./kw list --json` ('-' = stdin); "
                    "closed = milestones whose Gate card is done (overrides 'closed:')")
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
        print("flows: --no-spec: titles not compared, ids taken from the built-in F01-F28 list", file=sys.stderr)
    else:
        rows = spec_rows(args.spec)
        if rows is None:
            print("flows: spec not found: %s (pass --spec <path>, or --no-spec to use the built-in ids)" % args.spec,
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
