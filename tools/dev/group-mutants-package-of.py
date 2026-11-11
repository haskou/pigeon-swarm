# SPDX-License-Identifier: AGPL-3.0-only
"""The package of a patched file, for the Compiling evidence of the in-place group mutant runner
(tools/dev/group-mutants-patches.sh).

    python3 -I group-mutants-package-of.py <worktree> <path relative to the tree>

Prints the package name of the nearest Cargo.toml with a [package] table at or above <path>,
empty when there is none; exit 3 on a manifest that does not parse.
"""
import os, sys, tomllib
root, rel = sys.argv[1], sys.argv[2]
here = os.path.dirname(rel)
while True:
    manifest = os.path.join(root, here, "Cargo.toml")
    if os.path.isfile(manifest):
        with open(manifest, "rb") as handle:
            try:
                data = tomllib.load(handle)
            except tomllib.TOMLDecodeError as error:
                sys.stderr.write("%s: %s\n" % (manifest, error))
                sys.exit(3)
        package = data.get("package")
        if isinstance(package, dict):
            name = package.get("name")
            if not isinstance(name, str):
                sys.stderr.write("%s: [package].name is not a string\n" % manifest)
                sys.exit(3)
            print(name)
            sys.exit(0)
    if not here:
        break
    here = os.path.dirname(here)
# end of group-mutants-package-of.py
