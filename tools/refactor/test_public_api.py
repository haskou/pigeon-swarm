# SPDX-License-Identifier: AGPL-3.0-only
"""Docker-free tests for public-api.sh: it must refuse bad input before it starts anything.

Run: python3 -B -m unittest discover -s tools/refactor -v
The real run (derived image, cargo-public-api) needs Docker and is exercised by hand; see docs/dev.md.
"""

import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "public-api.sh"


def run(*args):
    proc = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr


class UsageCase(unittest.TestCase):
    def test_no_argument_is_refused(self):
        code, out, err = run()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("usage", err)

    def test_two_arguments_are_refused(self):
        self.assertEqual(run("pigeon-crypto", "extra")[0], 2)

    def test_empty_package_name_is_refused(self):
        self.assertEqual(run("")[0], 2)

    def test_shell_metacharacters_in_the_package_name_are_refused(self):
        for bad in ("pigeon-crypto; id", "$(id)", "../crypto", "-p", "a b"):
            code, _, err = run(bad)
            self.assertEqual(code, 2, bad)
            self.assertIn("invalid package name", err, bad)

    def test_unknown_crate_is_refused_before_docker(self):
        code, out, err = run("pigeon-does-not-exist")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no crate directory", err)


if __name__ == "__main__":
    unittest.main()
