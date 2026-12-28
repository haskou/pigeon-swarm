# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: cargo-mutants reports caught or missed only; no standard tool applies the FAIL, TIMEOUT, Compiling and disk-full rule of this kill evidence.
"""The kill rule of a generated mutant scope, in one place.

`just group-run` calls this file after each scope (`kill_evidence` of the justfile) and prints what it finds; it decides nothing itself. A later card that needs
the same rule imports these functions and never copies them (one implementation per rule).

The rule is `not_a_kill`; a log with no `Compiling` line (a stale binary) and a disk-full mark are printed beside it. Every reason: docs/dev.md, "Group-run mutants".

It reports; it decides no verdict. Its exit status says what the caller must record: 0 everything was read and no log holds a disk-full mark; 28
(`DISK_FULL_STATUS`) every line was printed and a log holds a disk-full mark, so the scope is an ERROR to run again after a cleanup, never a kill; 1 something could
not be read (`outcomes.json`, a log folder or a log named by an outcome): no line is printed and no row can be trusted. Any uncaught error also ends non-zero.

Usage: python3 -I tools/dev/mutants-evidence.py <mutants.out folder>
"""

import json
import os
import re
import sys

# The `FAIL [` line of nextest: one per failing test. `SIGABRT [`, `SIGTERM [` and `TIMEOUT [` are other lines and no kill.
FAIL_LINE = re.compile(r"^ *FAIL ", re.M)
TIMEOUT_LINE = re.compile(r"^ *TIMEOUT ", re.M)
# A test past its slow period, one that nextest ends for it, one that the time limit ended.
HUNG_LINE = re.compile(r"^ *(SLOW|TERMINATING|TIMEOUT) ", re.M)
# The cargo line that proves the mutated crate was built for this run.
COMPILING_MARK = "Compiling"
# The unmutated run: it is no mutant row, so it needs no `Compiling` line.
BASELINE_LOG = "baseline.log"
DISK_FULL_MARK = re.compile(r"No space left on device|os error 28|ENOSPC")
CAUGHT = "CaughtMutant"
NO_FAIL = "caught with no FAIL line"
HUNG_FIRST = "caught with a TIMEOUT line"
# The exit status for a disk-full mark: the code that `just group-run` records for the stage (as `run_stage` does).
DISK_FULL_STATUS = 28


def read_text(path):
    """The text of one log file; undecodable bytes become replacement characters, never an error."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def log_files(out):
    """The sorted paths `<out>/log/<name>` of every log file; a missing log folder is an error, never an empty list."""
    folder = os.path.join(out, "log")
    return [os.path.join(folder, name) for name in sorted(os.listdir(folder))]


def logs_without_compiling(out):
    """The mutant logs with no `Compiling` line (the baseline log is left out)."""
    return [
        path
        for path in log_files(out)
        if os.path.basename(path) != BASELINE_LOG and COMPILING_MARK not in read_text(path)
    ]


def outcome_logs(out):
    """Read `outcomes.json`: the outcomes and the text of each log it names, by `log_path`."""
    with open(os.path.join(out, "outcomes.json"), encoding="utf-8") as handle:
        outcomes = json.load(handle)["outcomes"]
    texts = {item["log_path"]: read_text(os.path.join(out, item["log_path"])) for item in outcomes if item.get("log_path")}
    return outcomes, texts


def not_a_kill(summary, text):
    """None for a kill, else the reason. The kill is a `FAIL`, in a log with a `TIMEOUT` line only one that stands before the first line of a hung test."""
    if summary != CAUGHT:
        return summary
    fail = FAIL_LINE.search(text)
    if not fail:
        return NO_FAIL
    return HUNG_FIRST if TIMEOUT_LINE.search(text) and HUNG_LINE.search(text).start() < fail.start() else None


def logs_with_disk_full(out):
    """The logs (baseline included) that hold a disk-full mark."""
    return [path for path in log_files(out) if DISK_FULL_MARK.search(read_text(path))]


def evidence_lines(out):
    """What `just group-run` prints for one scope after the generated `mutants listed:` and `diff sha256:` lines.

    Returns the lines and the logs that hold a disk-full mark.
    """
    outcomes, texts = outcome_logs(out)
    disk_full = logs_with_disk_full(out)
    reasons = [(item.get("log_path"), not_a_kill(item.get("summary"), texts.get(item.get("log_path"), ""))) for item in outcomes]
    return [
        "logs without a Compiling line: " + "".join(path + " " for path in logs_without_compiling(out)),
        "caught logs with no FAIL line, then logs with a TIMEOUT line:",
        "  no FAIL: %s" % [path for path, reason in reasons if reason == NO_FAIL],
        "  TIMEOUT: %s" % [path for path, reason in reasons if reason == HUNG_FIRST],
        "disk-full marks: " + "".join(path + " " for path in disk_full),
    ], disk_full


def main(argv):
    """Print the evidence of the `mutants.out` folder named by the one argument; the exit status is in the module doc."""
    if len(argv) != 2:
        print("usage: mutants-evidence.py <mutants.out folder>", file=sys.stderr)
        return 2
    try:
        lines, disk_full = evidence_lines(argv[1])
    except (OSError, KeyError, ValueError) as error:
        print("mutants-evidence: cannot read %s: %r" % (argv[1], error), file=sys.stderr)
        return 1
    print("\n".join(lines))
    return DISK_FULL_STATUS if disk_full else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
