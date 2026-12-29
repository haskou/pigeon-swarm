// SPDX-License-Identifier: AGPL-3.0-only
//! The set-ups over the real security chip of a Mac, with throwaway keys
//! (`docs/dev.md`, "The security chip on a Mac"). Ignored: every other machine
//! has no such chip. Nothing is written.
//!
//! A set-up returns only when the chip gave, twice, the ML-KEM secret that this
//! crate encapsulated to the public key of the chip, so a success is that
//! comparison (ADR 0008 section 2.8 rule 2).

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::security_chip_source;

use super::opening_tests::KEY_REJECTED;
use super::tests::{PASSWORD, SET_UPS, open};
use super::*;
use crate::factor::test_chip::HYBRID;

#[test]
#[ignore = "needs the security chip of a Mac"]
fn real_chip_gives_the_encapsulated_secret_and_opens_both_set_ups_again() {
    let source = security_chip_source(&KeyProtectionCharter::mint());
    for (name, set_up) in SET_UPS {
        let stored = set_up(&source).expect(name);
        assert_eq!(stored.wrap.factor_kind_id(), HYBRID.id(), "{name}");
        assert_eq!(source.presence(&stored.locator), Presence::NotEnforced);
        println!("chip-row: encapsulated secret equal twice = {name}");

        let opened = open(&stored.wrap, PASSWORD, &source, &stored.locator).expect(name);
        assert!(opened.same_as(&stored.root_key), "{name}");
        println!("chip-row: opened again = {name}");

        // A damaged P-256 file could end this program inside CryptoKit: the check
        // answers before the chip is asked.
        let whole = stored.locator.bytes();
        for (part, at) in [
            ("ciphertext", 0),
            ("P-256 key file", 1568 + 2 + 40),
            ("ML-KEM key file", whole.len() - CHECK_LEN - 1),
            ("check", whole.len() - 1),
        ] {
            let mut bytes = whole.to_vec();
            bytes[at] ^= 1;
            let error = open(&stored.wrap, PASSWORD, &source, &KeyLocator::new(bytes)).err();
            assert_eq!(error, KEY_REJECTED, "{name}, {part}");
            println!("chip-row: changed {part}, {name} = the key is lost");
        }
        assert!(open(&stored.wrap, PASSWORD, &source, &stored.locator).is_ok());
    }
}
