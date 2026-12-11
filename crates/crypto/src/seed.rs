// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed (spec §3.1, ADR 0001 sections 2.1, 2.2 and 2.5).

mod block;
pub(crate) mod check_letters;
mod generation;
pub mod paper_check;
pub(crate) mod typed;

use crate::account::{AccountId, IdentityPqKeyHash};
use crate::creation::Token;
use crate::error::{CryptoError, LocalProtectionError, SeedError};
use crate::history::error::HistoryError;
use crate::history::keys::HistoryKey;
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::IdentityPqKey;
use crate::local_protection::seed_wrap::{SealedSeed, SeedSealing};
use crate::random::process_context::ProcessContext;
use crate::session::linking::error::ProvisioningError;
use crate::session::linking::plaintext::ProvisioningPlaintext;
use block::SeedBlock;
use rand09::CryptoRng;
use zeroize::ZeroizeOnDrop;

/// Length of the canonical seed: 64 ASCII bytes in `[0-9a-z]` (ADR 0001 section 2.1).
pub(crate) const SEED_LEN: usize = 64;

/// The recovery seed: the only root secret of an account.
///
/// Locked storage `Secret<[u8; 64]>` (ADR 0001 section 2.6.1); no `Debug`,
/// `Display`, `Clone`, `PartialEq` or `Serialize`. The seed is filled in place
/// from the validated input, so moving a `Seed` moves a pointer.
///
/// Read strictly ([`Seed::from_provisioning`]) or typed ([`Seed::parse_typed`]),
/// or opened from the store in place (`Seed::open_in_place`, called by
/// [`SealedSeed::open`], which decrypts into the new block), it derives the
/// identity ([`Seed::identity`], [`Seed::identity_pq`]) and the
/// history key (`Seed::history_key`); its exits are the provisioning
/// ([`Seed::provision_into`]) and the sealed record of the store
/// (`Seed::seal_for_store`, reached only through [`SealedSeed::seal`]). Both
/// encrypt. A new seed comes only from the creation flow
/// ([`crate::creation::begin`]; ADR 0001 section 2.5).
pub struct Seed(SeedBlock);

impl ZeroizeOnDrop for Seed {}

impl Seed {
    /// Reads a seed that arrived by device provisioning: exactly 64 canonical
    /// bytes, **no** normalization (ADR 0001 section 2.2, last paragraph).
    ///
    /// The seed is copied once, into the zeroizing block. The caller keeps the
    /// payload in its own `Zeroizing` buffer and drops it right after.
    ///
    /// # Errors
    ///
    /// [`SeedError::WrongLength`] unless the input is exactly 64 bytes;
    /// [`SeedError::InvalidCharacter`] for the first byte outside `[0-9a-z]`
    /// (upper case is **not** folded here). The error never contains the byte.
    pub fn from_provisioning(payload: &[u8]) -> Result<Self, SeedError> {
        if payload.len() != SEED_LEN {
            return Err(SeedError::WrongLength);
        }
        if let Some(index) = payload.iter().position(|byte| !is_seed_byte(*byte)) {
            return Err(SeedError::InvalidCharacter { index });
        }
        let block = SeedBlock::filled(|bytes| {
            bytes.copy_from_slice(payload);
            Ok::<(), SeedError>(())
        })?;
        Ok(Self(block))
    }

    /// Opens the sealed seed of the store in place (ADR 0001 section 2.5
    /// \[A27\]): `open` decrypts straight into the new locked block and checks
    /// the tag, then the block must hold 64 canonical bytes. Only the handle
    /// moves; no copy of the seed is returned by value. For `seed_wrap.rs`.
    ///
    /// # Errors
    ///
    /// The error of `open` (the block is wiped), or
    /// [`LocalProtectionError::Malformed`] for a plaintext that is not a
    /// canonical seed.
    pub(crate) fn open_in_place(
        open: impl FnOnce(&mut [u8; SEED_LEN]) -> Result<(), LocalProtectionError>,
    ) -> Result<Self, LocalProtectionError> {
        let block = SeedBlock::filled(open)?;
        if block.is_canonical() {
            Ok(Self(block))
        } else {
            Err(LocalProtectionError::Malformed)
        }
    }

    /// Reads a seed that a human typed or pasted (recovery, spec §3.13.1,
    /// ADR 0001 section 2.2).
    ///
    /// The input is read one Unicode scalar at a time: `0-9` and `a-z` are
    /// kept, `A-Z` is ASCII-lowercased and kept, the 12 separators of the
    /// section 2.2 table are skipped, anything else is refused. Exactly 64
    /// characters (the canonical seed) or exactly 80 (each group of 4
    /// followed by its check letter, spec §3.13.1) must be kept; the
    /// check letters are verified here, before a `Seed` exists, so before
    /// any derivation. No Unicode case mapping, no NFKC, no confusable
    /// folding, no truncation (the explicit non-rules of 2.2). Both forms of
    /// one seed give the same 64 canonical bytes.
    ///
    /// # Errors
    ///
    /// [`SeedError::InvalidCharacter`] for the first refused scalar, with its
    /// 0-based **character** index in `input` (not its byte offset);
    /// [`SeedError::TooLong`] as soon as an 81st character is kept;
    /// [`SeedError::TooShort`] for fewer than 64 kept characters,
    /// [`SeedError::BetweenForms`] for 65 to 79; [`SeedError::CheckMismatch`]
    /// with every group whose letter fails, for 80. Input is read left to
    /// right and reading stops at the first refused scalar or at the 81st
    /// kept character. No error contains a character of the input or a letter.
    pub fn parse_typed(input: &str) -> Result<Self, SeedError> {
        let block = SeedBlock::filled(|bytes| typed::read_typed_seed(input, bytes))?;
        Ok(Self(block))
    }

    /// Makes a new random seed (ADR 0001 section 2.6, "wrap for generation"):
    /// libsignal's `AccountEntropyPool::generate` with the caller's CSPRNG,
    /// written straight into the zeroizing block (see [`generation`]).
    ///
    /// `pub(crate)`, never `pub`, and it takes the creation flow's [`Token`]
    /// by value: only `creation.rs` makes one, so [`crate::creation::begin`] is
    /// the one caller (section 2.5 amendment A2; the compiler holds it, with
    /// the `seed_generate_is_not_public` compile-fail case).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal's output is not 64 characters of
    /// `[0-9a-z]` (an upstream format change, the fallback trigger of section 2.6).
    pub(crate) fn generate<R: CryptoRng>(
        rng: &mut R,
        _creation: Token,
    ) -> Result<Self, CryptoError> {
        let block = SeedBlock::filled(|bytes| generation::write_new_pool(rng, bytes))?;
        if !block.is_canonical() {
            return Err(CryptoError::Internal);
        }
        Ok(Self(block))
    }

    /// Derives the account identity private key (ADR 0001 section 2.3).
    ///
    /// Deterministic: the same seed always gives the same key. The key is
    /// re-derived on each call, never cached (rule 3).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if HKDF fails, which it does not for 32 bytes.
    pub fn identity(&self) -> Result<IdentityPrivateKey, CryptoError> {
        self.0.identity()
    }

    /// The ML-DSA-87 identity signing key of the account (ADR 0012 section
    /// 2.8): its 32-byte seed ξ = HKDF-SHA-256(seed, `pigeon.identity-pq.v2`),
    /// so every device and a recovery derive the same key. Re-derived on each
    /// call, never cached.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if HKDF fails, which it does not for 32 bytes.
    pub fn identity_pq(&self) -> Result<IdentityPqKey, CryptoError> {
        self.0.identity_pq()
    }

    /// The account id of the seed (spec section 3.13.7): [`AccountId::of`] the
    /// identity public key and the hash of the ML-DSA-87 public key that the
    /// seed derives. The one derivation of an account from a seed in this
    /// crate: the sealed seed (`local_protection::seed_wrap`) and the paper-copy
    /// check ([`paper_check`]) both call it. Re-derived on each call, never
    /// cached.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if a key derivation fails, which it does not for
    /// a canonical seed.
    pub(crate) fn account_id(&self) -> Result<AccountId, CryptoError> {
        let identity = self.identity()?.public_key()?;
        let identity_pq = self.identity_pq()?.public_key()?;
        Ok(AccountId::of(
            &identity,
            &IdentityPqKeyHash::of(&identity_pq),
        ))
    }

    /// The history root key of `key_version` (ADR 0019 section 2.3):
    /// `HKDF-SHA256(salt = none, IKM = the seed, info = the root label of the
    /// version)`, so every device and a recovery derive the same key. Crate-private:
    /// the key is only the PRK of the per-object key derivation and never leaves
    /// the history module. Derived inside `seed/block.rs`, the one module that
    /// reads the seed bytes.
    ///
    /// # Errors
    ///
    /// The key-version error of [`HistoryError`] for a version that has no root
    /// label.
    pub(crate) fn history_key(&self, key_version: u8) -> Result<HistoryKey, HistoryError> {
        self.0.history_key(key_version)
    }

    /// Crate-private raw access to the 64 canonical bytes, for the creation
    /// flow only: the one-time display and the confirmation (ADR 0001 section
    /// 2.5, "raw buffer access" is `pub(crate)`, never `pub`). It takes the
    /// creation flow's [`Token`], which only `creation.rs` makes, so no other
    /// module can call it. The derivations read the block inside
    /// `seed/block.rs` and need no token.
    pub(crate) fn canonical_bytes(&self, creation: Token) -> &[u8; SEED_LEN] {
        self.0.canonical_bytes(creation)
    }

    /// Writes the root key hedged with this seed into `root_key` (ADR 0013
    /// section 3.2, row 3: `S` = the 64 canonical bytes, no `X`, `context` =
    /// the process start time ‖ the root-key counter, as rows 26 and 27).
    /// `context` comes from `ProcessState::next_context` with the root-key
    /// domain: the same seed on two profiles of one account, or twice in one
    /// process, must not give the same root key when the generator repeats
    /// `R`.
    pub(crate) fn hedge_root_key_into(&self, context: ProcessContext, root_key: &mut [u8; 32]) {
        self.0.hedge_root_key_into(context, root_key);
    }

    /// The persist exit of the seed (ADR 0001 section 2.5 \[A1\], \[A27\]): the
    /// 64 bytes go straight from the block into the AEAD of
    /// `sealing`, which only `local_protection::seed_wrap` can build, and
    /// leave as a [`SealedSeed`] under the root key.
    pub(crate) fn seal_for_store(
        &self,
        sealing: SeedSealing<'_>,
    ) -> Result<SealedSeed, LocalProtectionError> {
        self.0.seal_for_store(sealing)
    }

    /// The provisioning exit of the seed (ADR 0001 section 2.5 \[A1\]; ADR
    /// 0025 §2.8.1 "Secret exit" and §2.8.2): writes the 64 canonical bytes
    /// into `plaintext`, at the payload's `seed` field, which the caller has
    /// reached by writing the frame before it. The bytes go straight from the
    /// seed's block into the provisioning `SecretPayload`, whose only exit is
    /// the sealed provisioning; no copy is made on the way.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::FrameLengthMismatch`] when the 64 bytes would pass
    /// the declared frame length; nothing is written then.
    pub fn provision_into(
        &self,
        plaintext: &mut ProvisioningPlaintext,
    ) -> Result<(), ProvisioningError> {
        self.0.provision_into(plaintext)
    }
}

/// `[0-9a-z]`, the seed alphabet (36 symbols).
pub(crate) fn is_seed_byte(byte: u8) -> bool {
    byte.is_ascii_digit() || byte.is_ascii_lowercase()
}

/// A set of the display groups of a seed (`0..16`, ADR 0001 section 2.14, row
/// "Seed confirmation"), by index only, never a character: the groups that a
/// [`SeedError::CheckMismatch`] names (spec §3.13.1). Bit `g` of the mask is
/// group `g`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedGroups(u16);

impl SeedGroups {
    /// The set with no group.
    pub(crate) const EMPTY: Self = Self(0);

    /// Adds group `group`; an index of 16 or more is not a group and is ignored.
    pub(crate) fn insert(&mut self, group: u8) {
        self.0 |= 1_u16.checked_shl(u32::from(group)).unwrap_or(0);
    }

    /// The 0-based indexes of the groups in the set, in ascending order.
    pub fn indexes(self) -> impl Iterator<Item = usize> {
        (0..16).filter(move |index: &usize| (self.0 >> *index) & 1 == 1)
    }
}

impl core::fmt::Display for SeedGroups {
    /// The groups counted from 1, as a person reads them: `1, 10`.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (position, index) in self.indexes().enumerate() {
            let separator = if position == 0 { "" } else { ", " };
            write!(formatter, "{separator}{}", index + 1)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::assert_zeroize_on_drop;

    const VECTOR_ONE: &[u8; SEED_LEN] =
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    /// Vector 1 with its check letters (`tests/vectors/seed_check_letters.txt`).
    const VECTOR_ONE_CHECKED: &[u8; 80] =
        b"abcdpefghwijkl1mnopqqrstmuvwxzyz01v2345n6789labcdhefgh5ijklsmnopgqrstcuvwxayz012";

    /// The `ZeroizeOnDrop` marker on `Seed` is hand-written, so this test binds
    /// the field type: if the field stops being the wiping `SeedBlock` this does
    /// not compile (the block's own test binds its `Secret`).
    #[test]
    fn seed_is_zeroize_on_drop_heap_storage() {
        const _: fn(Seed) -> SeedBlock = |Seed(block)| block;
        assert_zeroize_on_drop::<SeedBlock>();
        assert_zeroize_on_drop::<Seed>();
        assert_eq!(SEED_LEN, 64);
        // One pointer wide: the 64 bytes live in the locked block, not inline.
        assert_eq!(size_of::<Seed>(), size_of::<usize>());
    }

    #[test]
    fn provisioning_accepts_exactly_64_canonical_bytes() {
        let seed = Seed::from_provisioning(VECTOR_ONE).expect("canonical seed");
        assert_eq!(seed.0.bytes_for_tests(), VECTOR_ONE);
    }

    #[test]
    fn provisioning_rejects_every_length_but_64() {
        for length in [0, 1, 63, 65, 128] {
            let input = vec![b'a'; length];
            assert_eq!(
                Seed::from_provisioning(&input).err(),
                Some(SeedError::WrongLength),
                "length {length}"
            );
        }
    }

    #[test]
    fn provisioning_does_not_fold_case_or_skip_separators() {
        let mut upper = *VECTOR_ONE;
        upper[3] = b'D';
        assert_eq!(
            Seed::from_provisioning(&upper).err(),
            Some(SeedError::InvalidCharacter { index: 3 })
        );
        let mut spaced = *VECTOR_ONE;
        spaced[10] = b' ';
        assert_eq!(
            Seed::from_provisioning(&spaced).err(),
            Some(SeedError::InvalidCharacter { index: 10 })
        );
        let mut non_ascii = *VECTOR_ONE;
        non_ascii[63] = 0xC3;
        assert_eq!(
            Seed::from_provisioning(&non_ascii).err(),
            Some(SeedError::InvalidCharacter { index: 63 })
        );
    }

    /// The canonical check of the store open, alone: the account check of
    /// `SealedSeed::open` cannot mask it here. Kills a dropped or inverted
    /// `is_canonical` guard in `Seed::open_in_place`.
    #[test]
    fn the_store_open_refuses_a_plaintext_that_is_not_a_canonical_seed() {
        let mut upper = *VECTOR_ONE;
        upper[3] = b'D';
        for refused in [upper, [0_u8; SEED_LEN]] {
            let opened = Seed::open_in_place(|block| {
                block.copy_from_slice(&refused);
                Ok(())
            });
            assert_eq!(opened.err(), Some(LocalProtectionError::Malformed));
        }
        // Control: the same filler with canonical bytes opens.
        let seed = Seed::open_in_place(|block| {
            block.copy_from_slice(VECTOR_ONE);
            Ok(())
        })
        .expect("canonical plaintext");
        assert_eq!(seed.0.bytes_for_tests(), VECTOR_ONE);
        // The error of the opener comes back unchanged.
        assert_eq!(
            Seed::open_in_place(|_| Err(LocalProtectionError::WrongPasswordOrFactor)).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    #[test]
    fn typed_input_is_lowercased_and_separators_are_dropped() {
        let typed = "ABCD efgh-ijkl\u{00A0}mnop\tqrst\u{2014}uvwx\nyz01\r2345 6789 abcd efgh ijkl mnop qrst uvwx yz01";
        let seed = Seed::parse_typed(typed).expect("grouped seed");
        assert_eq!(seed.0.bytes_for_tests(), VECTOR_ONE);
    }

    #[test]
    fn typed_canonical_input_is_unchanged() {
        let canonical = std::str::from_utf8(VECTOR_ONE).expect("ascii");
        let seed = Seed::parse_typed(canonical).expect("canonical seed");
        assert_eq!(seed.0.bytes_for_tests(), VECTOR_ONE);
    }

    #[test]
    fn typed_error_index_counts_characters_not_bytes() {
        // U+00A0 and U+2014 are 2 and 3 bytes long; the `_` is the third scalar.
        assert_eq!(
            Seed::parse_typed("\u{00A0}\u{2014}_").err(),
            Some(SeedError::InvalidCharacter { index: 2 })
        );
    }

    #[test]
    fn typed_input_refuses_unicode_case_and_compatibility_forms() {
        // Kelvin sign, dotted capital I, fullwidth `a`, zero-width space, NUL,
        // an accented letter, and the punctuation the ADR names.
        for refused in [
            '\u{212A}', '\u{0130}', '\u{FF41}', '\u{200B}', '\u{0000}', 'é', '_', '.', ',', '/',
        ] {
            let typed = format!(
                "{refused}{}",
                std::str::from_utf8(VECTOR_ONE).expect("ascii")
            );
            assert_eq!(
                Seed::parse_typed(&typed).err(),
                Some(SeedError::InvalidCharacter { index: 0 }),
                "U+{:04X}",
                u32::from(refused)
            );
        }
    }

    #[test]
    fn typed_input_with_63_characters_is_too_short() {
        let canonical = std::str::from_utf8(VECTOR_ONE).expect("ascii");
        assert_eq!(
            Seed::parse_typed(&canonical[..63]).err(),
            Some(SeedError::TooShort)
        );
        assert_eq!(Seed::parse_typed("").err(), Some(SeedError::TooShort));
        assert_eq!(Seed::parse_typed(" - ").err(), Some(SeedError::TooShort));
    }

    #[test]
    fn typed_input_fails_at_the_65th_kept_character_without_truncating() {
        let canonical = std::str::from_utf8(VECTOR_ONE).expect("ascii");
        // 65 kept characters are between the two forms, never a truncated seed.
        assert_eq!(
            Seed::parse_typed(&format!("{canonical}a")).err(),
            Some(SeedError::BetweenForms)
        );
        // Reading goes on past 64, so a later refused scalar is found: input is
        // read left to right and stops at the first error (index 66 here).
        assert_eq!(
            Seed::parse_typed(&format!("{canonical} a_")).err(),
            Some(SeedError::InvalidCharacter { index: 66 })
        );
        // Trailing separators after exactly 64 characters are fine.
        assert!(Seed::parse_typed(&format!("{canonical} \n")).is_ok());
    }

    #[test]
    fn typed_input_fails_at_the_81st_kept_character_without_truncating() {
        let checked = std::str::from_utf8(VECTOR_ONE_CHECKED).expect("ascii");
        assert_eq!(
            Seed::parse_typed(&format!("{checked}a")).err(),
            Some(SeedError::TooLong)
        );
        // The 81st kept character wins over a later refused one.
        assert_eq!(
            Seed::parse_typed(&format!("{checked} a_")).err(),
            Some(SeedError::TooLong)
        );
        assert!(Seed::parse_typed(&format!("{checked} \n")).is_ok());
    }

    #[test]
    fn the_checked_form_parses_to_the_canonical_seed() {
        let checked = std::str::from_utf8(VECTOR_ONE_CHECKED).expect("ascii");
        let seed = Seed::parse_typed(checked).expect("checked seed");
        assert_eq!(seed.0.bytes_for_tests(), VECTOR_ONE);
    }

    #[test]
    fn a_checked_seed_with_a_wrong_letter_names_its_group() {
        let mut typed = *VECTOR_ONE_CHECKED;
        // The letter of group 3 (0-based) is at 5 * 3 + 4.
        typed[19] = if typed[19] == b'a' { b'b' } else { b'a' };
        let text = std::str::from_utf8(&typed).expect("ascii");
        let Err(SeedError::CheckMismatch { groups }) = Seed::parse_typed(text) else {
            panic!("a wrong letter is refused");
        };
        assert_eq!(groups.indexes().collect::<Vec<_>>(), [3]);
    }

    #[test]
    fn the_group_set_lists_its_indexes_in_order_and_ignores_non_groups() {
        let mut groups = SeedGroups::EMPTY;
        assert_eq!(groups.indexes().count(), 0);
        for group in [15, 0, 9, 16, 200, 9] {
            groups.insert(group);
        }
        assert_eq!(groups.indexes().collect::<Vec<_>>(), [0, 9, 15]);
        assert_ne!(groups, SeedGroups::EMPTY);
    }

    #[test]
    fn the_group_set_displays_its_groups_counted_from_one() {
        let mut groups = SeedGroups::EMPTY;
        assert_eq!(groups.to_string(), "");
        groups.insert(4);
        assert_eq!(groups.to_string(), "5");
        groups.insert(0);
        groups.insert(15);
        assert_eq!(groups.to_string(), "1, 5, 16");
    }

    #[test]
    fn the_same_seed_derives_the_same_identity_key() {
        let first = Seed::from_provisioning(VECTOR_ONE).expect("seed");
        let second = Seed::from_provisioning(VECTOR_ONE).expect("seed");
        let public_first = first.identity().expect("derive").public_key().expect("key");
        let public_second = second
            .identity()
            .expect("derive")
            .public_key()
            .expect("key");
        assert_eq!(public_first, public_second);
    }

    /// ADR 0013 row 3, wiring: with a planted `R`, the root key made from a
    /// seed is exactly the hedged derivation over the seed's canonical bytes
    /// and the process context (start time ‖ counter, each `u64` BE), and the
    /// derivation itself matches the OpenSSL row `root-key` of
    /// `tests/vectors/hedge_kat.txt`.
    #[test]
    fn the_root_key_is_hedged_with_the_seed_and_the_process_context() {
        use crate::random::tests::{counting, derive_with, kat, with_planted_r};
        let seed = Seed::from_provisioning(
            b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
        )
        .expect("canonical");
        let r = counting::<32>(0xa0);
        let context = ProcessContext::from_parts(1_792_800_000_123, 5);
        let mut root_key = [0_u8; 32];
        with_planted_r(r, || seed.hedge_root_key_into(context, &mut root_key));
        let expected: [u8; 32] = derive_with(
            &r,
            crate::random::ROOT_KEY_DOMAIN,
            seed.0.bytes_for_tests(),
            &[],
            &[&context.to_bytes()],
        );
        assert_eq!(root_key, expected);
        assert_eq!(root_key, kat::<32>("root-key"));
    }
}
