# SPDX-License-Identifier: AGPL-3.0-only
"""The full sha256 of a file, the same on macOS and Linux (tools/dev/group-mutants-lib.sh).

    python3 -I group-mutants-sha256.py <file>
"""
import hashlib, sys
sys.stdout.write(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest() + "\n")
# end of group-mutants-sha256.py
