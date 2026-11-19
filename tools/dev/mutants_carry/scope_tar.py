# SPDX-License-Identifier: AGPL-3.0-only
"""The tar of a finished scope and its verified kills (I4): the kill rule is the evidence module, never a copy."""

import os
import re
import tarfile

from mutants_carry.common import EVIDENCE, Full, read_text, sha256_file

# One `FAIL` line of nextest: `FAIL [ 0.1s] (  4/210) <binary id> <test name>` (the counter is there with several tests).
FAIL_TEST = re.compile(r"^ *FAIL \[[^\]]*\] (?:\( *\d+/ *\d+\) )?(\S+) (\S+)$", re.M)


def extract_tar(tar_path, folder, card):
    """Unpack `<card>/`, `<card>.list` and `<card>.diff` into the folder; any other member, link or path trick is an error."""
    allowed = (card, card + ".list", card + ".diff")
    with tarfile.open(tar_path) as archive:
        members = archive.getmembers()
        for member in members:
            top = member.name.split("/", 1)[0]
            if top not in allowed or member.name.startswith("/") or ".." in member.name.split("/") or not (member.isreg() or member.isdir()):
                raise ValueError("%s: refused tar member %r" % (tar_path, member.name))
        archive.extractall(folder, members=members)  # noqa: S202 (every member is checked above)


def scan_scope(out):
    """Read a `mutants.out` folder with the evidence module: `(killer names, caught rows, unviable names, problems)`.

    A caught row counts only when the evidence module lists it neither as caught without FAIL, nor with a TIMEOUT, nor without
    a Compiling line (the kill rule, `mutants-evidence.py`); a missed row, a timeout row and a disk-full mark are problems.
    """
    outcomes, texts = EVIDENCE.outcome_logs(out)
    unverified = set(EVIDENCE.caught_without_fail(outcomes, texts)) | set(EVIDENCE.logs_with_timeout(texts))
    unverified |= {os.path.relpath(path, out) for path in EVIDENCE.logs_without_compiling(out)}
    killers, caught, unviable, problems = set(), 0, [], []
    for item in outcomes:
        if item.get("scenario") == "Baseline":
            continue
        name = item["scenario"]["Mutant"]["name"]
        if item["summary"] == EVIDENCE.CAUGHT and item["log_path"] not in unverified:
            caught += 1
            killers |= {match.group(2) for match in FAIL_TEST.finditer(texts[item["log_path"]])}
        elif item["summary"] == "Unviable":
            unviable.append(name)
        else:
            problems.append("%s is %s (a missed, timeout or unverified row)" % (name, item["summary"]))
    if EVIDENCE.logs_with_disk_full(out):
        problems.append("a log holds a disk-full mark")
    return sorted(killers), caught, sorted(unviable), problems


def list_lines(path):
    return [line for line in read_text(path).split("\n") if line]


def check_tar_content(folder, card, record):
    """Verify the unpacked base tar against its record: the list bytes, and every listed mutant is a verified kill or unviable (I3, I4)."""
    list_path = os.path.join(folder, card + ".list")
    if sha256_file(list_path) != record["list_sha256"]:
        raise Full("I3: the list in the base tar differs from the list sha256 of its record: stale base, the full scope runs")
    try:
        killers, caught, unviable, problems = scan_scope(os.path.join(folder, card, "mutants.out"))
    except (OSError, KeyError, ValueError) as error:
        raise Full("I4: the base logs cannot be read (%r): the full scope runs" % error) from error
    if problems:
        raise Full("I4: the base holds %d row(s) that are no verified kill, for example %s (a subset rerun needs --re or --file, forbidden): the full scope runs" % (len(problems), problems[0]))
    if caught + len(unviable) != len(list_lines(list_path)):
        raise Full("I3: the base outcomes do not cover the listed mutants one by one: the full scope runs")
    return killers, caught, unviable
