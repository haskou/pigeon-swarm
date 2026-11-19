# SPDX-License-Identifier: AGPL-3.0-only
"""Shared names of the carry decision (card PS-1399): the refusal exception, the file hashes and the kill-rule module."""

import hashlib
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # tools/dev: the kill rule and the path table of guards-select.sh live there
RECORD_FORMAT = 1
# The fields that must be equal between the base and the final run (I2, I3): the record and the final fields file hold them.
FIELD_KEYS = (
    "card", "id", "row_sha256", "pigeon_base", "diff_sha256", "list_sha256",
    "cargo_mutants", "nextest", "rustc", "mutants_jobs", "nextest_test_threads", "fail_fast",
)
RECORD_KEYS = FIELD_KEYS + ("format", "run", "kind", "manifest_sha256", "tar_sha256")
MANIFEST_NAME = "tree-manifest.txt"


class Full(Exception):
    """A reason to run the full scope: the rule that applies and what happens, as one line of the summary."""


def load_evidence():
    """The kill rule module, `mutants-evidence.py`, imported by its file name (`python3 -I` has no script folder on the path)."""
    spec = importlib.util.spec_from_file_location("mutants_evidence", os.path.join(HERE, "mutants-evidence.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    with open(path, "rb") as handle:
        return sha256_bytes(handle.read())


def read_text(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def read_json_file(path, what):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise Full("I2: %s is missing or unreadable (%s): no usable base, the full scope runs" % (what, error)) from error


EVIDENCE = load_evidence()
