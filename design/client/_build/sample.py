# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
"""Placeholder data for the screens. None of it is real: the seed is a fixed
pseudo-random string made only for the design, never used by any account."""

import random

_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def _groups(seed_number):
    rnd = random.Random(seed_number)
    text = "".join(rnd.choice(_ALPHABET) for _ in range(64))
    return [text[i:i + 4] for i in range(0, 64, 4)]


SEED_GROUPS = _groups(223)       # the first seed shown
NEW_SEED_GROUPS = _groups(2230)  # the seed shown after a mismatch
CONFIRM_GROUP = 7                # 1-based number the crypto crate picked (sample)

# Placeholder libsignal-style numeric fingerprint: 12 groups of 5 digits.
SAFETY_NUMBER = ["27519", "04816", "93350", "61287", "40972", "18634",
                 "75209", "33841", "90456", "12783", "58061", "24397"]
# Placeholder account number: first 10 bytes of the AccountId, 16 Crockford characters.
ACCOUNT_NUMBER = ["7K3M", "Q9XD", "4T0W", "BZ8H"]

# The presence method the platform reports (Touch ID, Windows Hello, a TPM policy prompt).
PRESENCE = "Touch ID"
# Sample text invitation: the same payload as the QR, shown as text (no secret, single use, 2 minutes).
_RAW = "psw17KQ9XD4T0WBZ8HMX3Y2N0A4F1E9C7D2B6A8E3F5C0D1A9B7E2F4C6D8A0B3E5F7C9D1A"
# Canonical form: groups of four characters separated by one space (the form that is displayed and parsed).
TEXT_CODE = " ".join(_RAW[i:i + 4] for i in range(0, len(_RAW), 4))
# Check code: the first 10 bytes of the new device's temporary AccountId, Crockford base32, 16 characters in 4 groups of 4
# (same function, format and readout as the account number). Placeholder value.
CHECK_CODE = "N4Q7 2WZ9 HC3R 6F0V"
