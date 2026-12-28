#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: language-detection tools guess one language per text and fail on short lines and code spans; this is a word-list scan of English-only files.
"""Fails when Spanish text, or a file of unknown type, is left in README.md, CONTRIBUTING.md, SECURITY.md, docs/, design/, internal/, e2e/flows.yaml or e2e/README.md (everything in the repository is English).

The spec and the maintainer material were Spanish until they were translated; quotes of the old Spanish spec kept
turning up in English documents. This check flags, in every file of the scope (code spans and code blocks
included, since quotes often sit in them):
- the characters ¿ ¡ ñ Ñ, which English text never needs;
- whole words of SPANISH_WORDS (case-insensitive), a list of common Spanish words that are not English
  words, so an English sentence does not trip it (words that are also English, such as "son", "hay",
  "lo", "clave", "para", "sus", are left out; test_check_language.py keeps an English corpus that must pass).
Code spans and code blocks are scanned on purpose (old Spanish quotes often sat in them); code tokens that
spell a listed word are not flagged when they touch code punctuation (see `_EDGE`).
URLs are removed before the scan (paths like `/docs/en/` are not prose).

Files that must quote Spanish are listed in ALLOWED_FILES with the reason. An allowed file that no longer
exists, or no longer contains Spanish, is itself a failure, so the allow-list cannot go stale.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = Spanish found, 2 = usage or read error.
Run: `./dev python3 -B tools/flows/check_language.py`.
"""

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs", "design", "internal", "e2e/flows.yaml", "e2e/README.md")
# Default-scope entries that may be absent: `internal/` exists only in the maintainer checkout (not in git).
# Skipped, with a printed note, only when the default scope is used and the folder is absent; a present folder
# is scanned in full and an explicit scope is never relaxed.
OPTIONAL_SCOPE = ("internal",)

SPANISH_WORDS = (
    "el", "la", "los", "las", "del", "una", "unos", "unas", "en", "que", "por", "como", "pero",
    "este", "esta", "estos", "cuando", "donde", "también", "según", "porque", "aquí", "qué", "cómo", "más",
    "está", "están", "muy", "nuestro", "desde", "hasta", "entre",
    "nodo", "nodos", "redes", "semilla", "claves", "buzón", "buzones", "enjambre", "enjambres",
    "cifrado", "cifrada", "cifrados", "contraseña", "dispositivo", "dispositivos", "tarjeta", "tarjetas",
    "tablero", "usuario", "puerto", "puertos",
)
# A word counts only when its neighbours are not word characters or code punctuation (`-./_"'=:`), so code
# tokens that happen to spell a listed word (`el.textContent`, `lang="en"`, `docs/en/`) are not flagged.
# Trade-off: a Spanish quote whose first word touches a quote mark ("la semilla") is caught by its other
# words, not by the first one. Spanish place names in English prose ("El Capitan") would be flagged; none
# occur in this repository, and an allow entry is the fix if one ever does. Likewise a bare code token
# with spaces around it (`const la = 1`) fails loudly: rename it or allow the file with a reason.
_EDGE = r"\w\-./\"'=:"
SPANISH = re.compile(r"(?<![%s])(%s)(?![%s])|[¿¡ñÑ]" % (_EDGE, "|".join(SPANISH_WORDS), _EDGE), re.IGNORECASE)
URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")

# Only files with these extensions are scanned; every other file (images, fonts, ...) is skipped and
# counted in the summary. A file with one of these extensions that is not valid UTF-8 is a read error.
TEXT_EXTENSIONS = (".md", ".markdown", ".rs", ".toml", ".yaml", ".yml", ".txt", ".html", ".css", ".svg", ".py", ".sh",
                   ".json", ".mjs", ".astro", ".lock", ".webmanifest", ".vectorcraft")
# Binary formats that carry no prose (`.svg` is XML text and is scanned). A file in scope whose extension is in
# neither list fails the check, so a new text format cannot slip through unscanned.
# `.figcraft` is a zip archive (design/); its readable source is the `.script.json` next to it, which is scanned.
BINARY_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".figcraft")
# File names (not extensions) that are skipped like binaries: macOS folder metadata, ignored by `.gitignore`.
BINARY_NAMES = (".DS_Store",)

# Relative path -> why it may contain Spanish.
ALLOWED_FILES = {
    "internal/translation-check-v1-design.md": "side-by-side check of the translation; quotes the Spanish original",
    "design/client/_nest/msgreq_copy.py": "the copy of the message request screens in both languages of the client, English and Spanish",
}


class ScanError(Exception):
    pass


def findings(text):
    """Return (line number, match) for every Spanish marker in the text."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in SPANISH.finditer(URL.sub("", line)):
            found.append((number, match.group(0)))
    return found


def scope_files(root, scope):
    """Return (text files, skipped binary count, files of unknown type) under the scope entries.

    Unreadable directories and missing entries raise ScanError."""
    def fail(error):
        raise ScanError("cannot read %s: %s" % (error.filename, error.strerror))

    files = []
    for entry in scope:
        path = root / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            for current, dirs, names in os.walk(path, onerror=fail):
                dirs.sort()
                for name in dirs:  # os.walk lists a symlinked folder but never enters it: it would go unscanned
                    if (Path(current) / name).is_symlink():
                        raise ScanError("symlinked folder is not scanned: %s" % (Path(current) / name).relative_to(root).as_posix())
                files.extend(Path(current) / name for name in sorted(names))
        else:
            raise ScanError("scope entry not found: %s" % entry)
    text_files = [path for path in files if path.suffix.lower() in TEXT_EXTENSIONS]
    unknown = [path for path in files if path.suffix.lower() not in TEXT_EXTENSIONS + BINARY_EXTENSIONS
               and path.name not in BINARY_NAMES]
    return text_files, len(files) - len(text_files) - len(unknown), unknown


def check(root, scope):
    """Return (problems, files scanned, binary files skipped). Raises ScanError on unreadable input."""
    problems = []
    seen_allowed = set()
    files, skipped, unknown = scope_files(root, scope)
    problems.extend("%s: unknown file type %r: add it to TEXT_EXTENSIONS (scanned) or BINARY_EXTENSIONS (skipped)"
                    % (path.relative_to(root).as_posix(), path.suffix) for path in unknown)
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ScanError("cannot read %s: %s" % (rel, exc))
        hits = findings(text)
        if rel in ALLOWED_FILES:
            seen_allowed.add(rel)
            if not hits:
                problems.append("%s: allowed to quote Spanish but has none; remove it from ALLOWED_FILES" % rel)
            continue
        problems.extend("%s:%d: %r" % (rel, number, word) for number, word in hits)
    for rel in sorted(set(ALLOWED_FILES) - seen_allowed):
        if any(rel == entry or rel.startswith(entry.rstrip("/") + "/") for entry in scope):
            problems.append("%s: listed in ALLOWED_FILES but does not exist" % rel)
    return problems, len(files), skipped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root (default: %(default)s)")
    ap.add_argument("scope", nargs="*", default=list(DEFAULT_SCOPE),
                    help="files or directories relative to the root (default: %s)" % " ".join(DEFAULT_SCOPE))
    args = ap.parse_args(argv)
    root = args.root.resolve()
    scope = list(args.scope)
    if scope == list(DEFAULT_SCOPE):
        for entry in OPTIONAL_SCOPE:
            if not (root / entry).exists():
                print("language: %s/ absent (studio-only folder, not in git): skipped" % entry)
                scope.remove(entry)
    try:
        problems, count, skipped = check(root, scope)
    except ScanError as exc:
        print("language: %s" % exc, file=sys.stderr)
        return 2
    if count == 0:
        print("language: no files in scope, refusing to pass on nothing", file=sys.stderr)
        return 2
    for problem in problems:
        print("FAIL language: " + problem)
    print("language: %d files (%d non-text skipped): %s"
          % (count, skipped, "FAIL (%d)" % len(problems) if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
