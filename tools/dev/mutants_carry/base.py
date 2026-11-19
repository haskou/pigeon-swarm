# SPDX-License-Identifier: AGPL-3.0-only
"""The base run (I2): its record, manifest, tar, summary and ledger must agree; the fields of the final scope must equal the record."""

import os
import re

from mutants_carry.common import (
    FIELD_KEYS, MANIFEST_NAME, RECORD_FORMAT, RECORD_KEYS, Full, read_json_file, read_text, sha256_file,
)

SUMMARY_START = re.compile(r"^tree hash at start: ([0-9a-f]{64})$", re.M)
SUMMARY_END = re.compile(r"^tree hash at end: +([0-9a-f]{64})$", re.M)
SUMMARY_MANIFEST = re.compile(r"^tree manifest sha256: ([0-9a-f]{64})$", re.M)
# The mutants stage of a finished scope may end 0 (all caught), 2 (missed) or 3 (timeout); the rest of the record is the judge.
FINISHED_MUTANT_CODES = ("0", "2", "3")


def ledger_problem(ledger, card, scope_id):
    """The first reason the ledger of the base is no base for the scope, or None (I2: every gate PASS, the scope finished, tar PASS)."""
    key = "%s-%s" % (card, scope_id)
    stages = {}
    for line in ledger.split("\n")[:-1]:
        parts = line.split("\t")
        if len(parts) != 4:
            return "the ledger has a malformed line"
        kind, name, code, _ = parts
        if code == "SKIPPED":
            return "the ledger holds a SKIPPED stage (%s)" % name
        if kind == "gate" and code != "0":
            return "the gate %s was not green" % name
        stage = name.split(":", 1)[0]
        if stage.endswith("-" + key) and code != "0" and not (stage.startswith("mutants-") and code in FINISHED_MUTANT_CODES):
            return "the stage %s of the scope was not clean (exit %s)" % (name, code)
        stages[name] = code
    if "tar-" + key not in stages:
        return "the scope has no tar stage"
    if ("mutants-" + key) not in stages and ("carry-" + key) not in stages:
        return "the scope has no finished mutants or carry stage"
    return None


def check_base(base_run, card, scope_id):
    """Read and verify the base run folder: its record, manifest, tar, summary and ledger agree (I2). Returns the record, or raises Full."""
    record = read_json_file(os.path.join(base_run, "carry-%s-%s.json" % (card, scope_id)), "the base record")
    if not isinstance(record, dict) or set(record) != set(RECORD_KEYS) or record["format"] != RECORD_FORMAT:
        raise Full("I2: the base record has other fields than this reader knows: no usable base, the full scope runs")
    if any(not isinstance(record[key], str) for key in RECORD_KEYS if key != "format"):
        raise Full("I2: a field of the base record is not text: no usable base, the full scope runs")
    if record["run"] != os.path.basename(base_run.rstrip("/")) or record["card"] != card or record["id"] != scope_id:
        raise Full("I2: the base record names another run, card or scope: no usable base, the full scope runs")
    try:
        summary = read_text(os.path.join(base_run, "summary.txt"))
        ledger = read_text(os.path.join(base_run, "ledger.tsv"))
        manifest_sha = sha256_file(os.path.join(base_run, MANIFEST_NAME))
        tar_sha = sha256_file(os.path.join(base_run, "%s-%s.tar" % (card, scope_id)))
    except OSError as error:
        raise Full("I2: the base run lacks a file (%s): no usable base, the full scope runs" % error) from error
    start, end, printed = SUMMARY_START.findall(summary), SUMMARY_END.findall(summary), SUMMARY_MANIFEST.findall(summary)
    if len(start) != 1 or start != end:
        raise Full("I2: the tree hash at the end of the base run differs from its start (or is missing): no usable base, the full scope runs")
    if printed != [manifest_sha] or record["manifest_sha256"] != manifest_sha:
        raise Full("I2: the manifest sha256 of the base differs from the summary or the record: stale base, the full scope runs")
    if record["tar_sha256"] != tar_sha:
        raise Full("I2: the tar of the base differs from the sha256 in its record: stale base, the full scope runs")
    problem = ledger_problem(ledger, card, scope_id)
    if problem:
        raise Full("I2: %s: no usable base, the full scope runs" % problem)
    return record


def load_fields(path):
    fields = read_json_file(path, "the fields of the final scope")
    if not isinstance(fields, dict) or set(fields) != set(FIELD_KEYS) or any(not isinstance(value, str) for value in fields.values()):
        raise Full("I2: the fields of the final scope are incomplete: the full scope runs")
    return fields


def compare_fields(record, fields):
    """I2 and I3: every field equal, the card.list row, the card base, the diff, the list bytes, the tools, the jobs, the threads and the fail-fast mode."""
    for key in FIELD_KEYS:
        if record[key] != fields[key]:
            raise Full("I2/I3: %s differs from the base run (%s, now %s): the full scope runs" % (key, record[key][:40], fields[key][:40]))
