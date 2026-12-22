# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""The CSS copies of the Nest tokens match `tokens.py`.

Run: `python3 -B design/client/_nest/test_tokens.py`. On a failure, paste the output of
`python3 design/client/_nest/tokens.py --css` over the `:root` block of the page.
"""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import tokens  # noqa: E402

LANDING = pathlib.Path(__file__).resolve().parents[2] / "landing" / "index.html"
CLIENT = pathlib.Path(__file__).resolve().parents[3] / "apps" / "client" / "assets" / "tokens.css"


def root_block(html):
    """The first `:root { ... }` block of a page, or None."""
    found = re.search(r"^:root \{\n.*?^\}", html, re.S | re.M)
    return found.group(0) if found else None


class RootBlock(unittest.TestCase):
    def test_landing_root_is_the_generated_block(self):
        block = root_block(LANDING.read_text(encoding="utf-8"))
        self.assertIsNotNone(block, f"no ':root {{' block at the start of a line in {LANDING}")
        self.assertEqual(block, tokens.css(), "run `tokens.py --css` and paste its output over the :root block")

    def test_client_tokens_are_the_generated_block(self):
        block = root_block(CLIENT.read_text(encoding="utf-8"))
        self.assertIsNotNone(block, f"no ':root {{' block at the start of a line in {CLIENT}")
        self.assertEqual(block, tokens.css(), "run `tokens.py --css` and paste its output over the :root block")

    def test_a_drifted_client_copy_is_seen(self):
        sheet = "/* a licence line first, as the client file has */\n" + tokens.css().replace("#4f5bff", "#4f5bfe") + "\n"
        self.assertNotEqual(root_block(sheet), tokens.css())

    def test_a_changed_value_is_seen(self):
        page = "<style>\n" + tokens.css().replace("#4f5bff", "#4f5bfe") + "\n</style>"
        self.assertNotEqual(root_block(page), tokens.css())

    def test_a_missing_block_is_seen(self):
        self.assertIsNone(root_block("<style>\nbody { color: red; }\n</style>"))

    def test_see_through_tokens_are_rgba(self):
        self.assertIn("--teal-bg: rgba(58, 214, 181, 0.14);", tokens.css())


if __name__ == "__main__":
    unittest.main()
