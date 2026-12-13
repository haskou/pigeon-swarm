// SPDX-License-Identifier: AGPL-3.0-only
//! The seed creation flow (spec section 3.5, ADR 0001 section 2.5). [`begin`]
//! makes a new seed as a [`PendingSeed`], shown once
//! ([`PendingSeed::expose_for_display`], the single non-encrypting exit of a
//! secret in this crate); the user retypes one random display group
//! ([`GROUP_COUNT`] groups of [`GROUP_LEN`]) and [`PendingSeed::confirm`] gives
//! the [`Seed`] and the [`CreationWitness`] of its account. A failed
//! confirmation consumes and wipes the `PendingSeed`, so it is never an oracle
//! for the characters of one seed.
//!
//! Nothing outside this module builds a `PendingSeed` (no public constructor,
//! field, `Default`, `From` or `Clone`). This file is the only place that makes
//! a `Token`, the capability `Seed::generate` and the raw seed access need (ADR
//! 0001 section 2.5, amendment A2): its field is private, there is no child
//! module outside `cfg(test)`, and nothing here hands one out. Notes: ADR 0001
//! section 2.7.4, `creation.rs`.

use rand09::Rng as _;
use subtle::ConstantTimeEq as _;

use crate::error::{AlreadyDisplayed, ConfirmError, CryptoError};
use crate::identity::IdentityPublicKey;
use crate::random::AbortingRng;
use crate::secret::Secret;
use crate::seed::check_letters::{CHECKED_GROUP_LEN, checked_group, checked_text};
use crate::seed::typed::normalize_typed;
use crate::seed::{SEED_LEN, Seed};
use zeroize::ZeroizeOnDrop;

/// Number of display groups the 64 seed characters are split into
/// (ADR 0001 section 2.14, row "Seed confirmation": 16 groups of 4).
pub const GROUP_COUNT: usize = 16;

/// Seed characters per display group (ADR 0001 section 2.14, row "Seed
/// confirmation"); the display adds the group's check letter after them (spec
/// §3.13.1).
pub const GROUP_LEN: usize = 4;

/// The capability to make a new seed and to read the raw seed bytes: the
/// creation flow's proof that a call is its own (ADR 0001 section 2.5,
/// amendment A2).
///
/// `Seed::generate` and the raw access of `Seed` take a `Token` by value, so a
/// call that does not hold one does not compile. The field is private to this
/// module and the type has no derive, no `Default` and no constructor: it is
/// not `Clone`, `Copy` or `Default`, and [`Token::mint`], private, is called
/// only by [`begin`] and by the methods of [`PendingSeed`] (the test
/// `the_creation_module_mints_the_token_only_where_pinned` parses this file and
/// pins every definition and every mention of the token, and
/// `the_capability_files_match_their_reviewed_digests` fails on any edit of this
/// file until the change is reviewed and the digest is updated).
pub(crate) struct Token {
    _creation_flow_only: (),
}

impl Token {
    /// The one place that makes a token. Private: it is not reachable from any
    /// other module and it is not wrapped.
    const fn mint() -> Self {
        Self {
            _creation_flow_only: (),
        }
    }
}

/// The proof that the account of one seed was just created: the only thing
/// that lets [`RecordSigner::first_device_list`] sign the first `DeviceList`
/// of an account (ADR 0028 section 2.5, ADR 0001 section 2.5).
///
/// [`PendingSeed::confirm`] makes one, bound to the classical identity key of
/// the confirmed seed; the signer takes it by value and refuses a witness of
/// another account before any signature. The field is private and the type
/// has no derive, `Default`, constructor or `Serialize`: it is not `Clone`,
/// `Copy` or `Default`, so one creation signs one first list. It holds a public
/// key only, and is never stored.
///
/// [`RecordSigner::first_device_list`]: crate::identity_records::RecordSigner::first_device_list
pub struct CreationWitness {
    identity: IdentityPublicKey,
}

impl CreationWitness {
    /// The one place that makes a witness. Private: only
    /// [`PendingSeed::confirm`] calls it.
    const fn of_confirmed(identity: IdentityPublicKey) -> Self {
        Self { identity }
    }

    /// Spends the witness and gives the account it belongs to, as its
    /// classical identity key.
    pub(crate) fn into_identity(self) -> IdentityPublicKey {
        self.identity
    }
}

#[cfg(any(test, feature = "test-support"))]
impl CreationWitness {
    /// A witness for `identity`, as the tests of other crates play the creation
    /// of a fixed account. Test-only.
    #[must_use]
    pub const fn for_tests(identity: &IdentityPublicKey) -> Self {
        Self {
            identity: *identity,
        }
    }
}

// The groups cover the seed exactly, and the group draw is over a power of
// two: a change of either constant fails the build.
const _: () = assert!(GROUP_COUNT * GROUP_LEN == SEED_LEN);
const _: () = assert!(GROUP_COUNT.is_power_of_two());

/// Starts the creation of an account seed: generates it from the OS CSPRNG
/// (libsignal's `AccountEntropyPool`, ADR 0001 section 2.6) and draws the
/// display group the user will retype, uniformly from `0..GROUP_COUNT`.
///
/// The randomness is not injectable on purpose (it is the crate's one
/// aborting draw path, ADR 0013 section 3.6): a caller cannot hand in a
/// weak or seeded generator. This is the only caller of `Seed::generate`:
/// the generator takes the `Token` that only this module makes (section 2.5
/// amendment A2).
///
/// # Errors
///
/// [`CryptoError::Internal`] if libsignal's output is not a canonical seed.
pub fn begin() -> Result<PendingSeed, CryptoError> {
    // ADR 0013 rows 1 and 2: the OS generator through the aborting draw path
    // (no secret exists yet to hedge with, section 3.4).
    let mut rng = AbortingRng;
    let seed = Seed::generate(&mut rng, Token::mint())?;
    let group = rng.random_range(0..GROUP_COUNT);
    Ok(PendingSeed::new(seed, group))
}

/// A freshly created seed that the user has not confirmed yet.
///
/// Invariants: built only inside this module; `group` is in `0..GROUP_COUNT`;
/// `displayed` turns `true` at the first call of
/// [`PendingSeed::expose_for_display`] and never back. The seed bytes live in
/// the locked block of [`Seed`] (a `Secret`) and are wiped when the value is
/// dropped. No `Debug`, `Display`, `Clone`, `PartialEq`, `Default` or
/// `Serialize` (secret-type policy, `lib.rs`).
pub struct PendingSeed {
    seed: Seed,
    group: usize,
    displayed: bool,
}

impl ZeroizeOnDrop for PendingSeed {}

impl PendingSeed {
    /// Wraps a new seed and the group the user will retype.
    ///
    /// `pub(in crate::creation)` by ADR 0001 section 2.5: only [`begin`]
    /// creates a `PendingSeed` (and this module's tests, with a known seed).
    pub(in crate::creation) fn new(seed: Seed, group: usize) -> Self {
        debug_assert!(
            group < GROUP_COUNT,
            "the group is drawn from 0..GROUP_COUNT"
        );
        Self {
            seed,
            group,
            displayed: false,
        }
    }

    /// Shows the seed once: calls `show` with its 80-character checked text
    /// and returns what it returns (ADR 0001 section 2.5, spec §3.13.3, ADR
    /// 0001 section 2.7.2 item 3 exception). The text is, per display group,
    /// its [`GROUP_LEN`] characters and then its check letter, without
    /// separators; laying it out is the client's job.
    ///
    /// The text is built from the seed's block into a zeroizing buffer that is
    /// wiped when this call returns; the `&str` borrows it (no `String`) and
    /// cannot outlive the call. The closure belongs to the client: it may
    /// draw the text and must not store, copy or log it (ADR 0001 section 3).
    ///
    /// # Errors
    ///
    /// [`AlreadyDisplayed`] on every call after the first; `show` is then not
    /// called. The display is one-time by construction, not by UI convention.
    pub fn expose_for_display<R>(
        &mut self,
        show: impl FnOnce(&str) -> R,
    ) -> Result<R, AlreadyDisplayed> {
        if self.displayed {
            return Err(AlreadyDisplayed);
        }
        self.displayed = true;
        // Every constructor of `Seed` admits only `[0-9a-z]` and the letters
        // are of the same alphabet, so the buffer is ASCII and this never
        // fails; if it ever did, the display is refused as used up (fail
        // closed) rather than shown in some other form.
        let checked = checked_text(self.seed.canonical_bytes(Token::mint()));
        let Ok(text) = core::str::from_utf8(checked.expose()) else {
            return Err(AlreadyDisplayed);
        };
        Ok(show(text))
    }

    /// The 0-based index (in `0..GROUP_COUNT`) of the display group the user
    /// must retype to confirm: characters `GROUP_LEN * index` to
    /// `GROUP_LEN * index + GROUP_LEN - 1` of the seed. Not secret: it says
    /// where to look, not what is there.
    #[must_use]
    pub fn confirmation_group(&self) -> usize {
        self.group
    }

    /// Confirms the seed with the user's retyped group (spec §3.5) and returns
    /// it as a [`Seed`], with the [`CreationWitness`] of its account; the locked
    /// block moves into the `Seed`, it is not copied.
    ///
    /// The answer is normalized with the typed-seed rules (ADR 0001 section
    /// 2.2: case, separators) into a zeroizing block. It is the asked group
    /// as [`GROUP_LEN`] characters, or as those characters and the group's
    /// check letter, as displayed (spec §3.13.3); it is compared with the
    /// asked group, or the group and its letter, by `subtle::ConstantTimeEq`
    /// (rule 4), never `==`. Any other count of characters is a mismatch.
    ///
    /// # Errors
    ///
    /// All consume `self` and wipe the seed; the caller restarts with
    /// [`begin`] and a new seed (section 2.5: no retry against the same seed).
    /// [`ConfirmError::NotDisplayed`] before a successful
    /// [`PendingSeed::expose_for_display`]; [`ConfirmError::Mismatch`] for any
    /// answer that is not the asked group; [`ConfirmError::Internal`] if the
    /// identity key of the confirmed seed cannot be derived.
    pub fn confirm(self, answer: &str) -> Result<(Seed, CreationWitness), ConfirmError> {
        if !self.displayed {
            return Err(ConfirmError::NotDisplayed);
        }
        let mut typed = Secret::<[u8; CHECKED_GROUP_LEN]>::zeroed();
        let Ok(kept) = normalize_typed(answer, typed.fill_in_place()) else {
            return Err(ConfirmError::Mismatch);
        };
        let bytes = self.seed.canonical_bytes(Token::mint());
        let Some(asked) = checked_group(bytes, self.group) else {
            return Err(ConfirmError::Mismatch);
        };
        let (asked, typed) = (asked.expose().as_slice(), typed.expose().as_slice());
        let matches = match kept {
            GROUP_LEN => asked[..GROUP_LEN].ct_eq(&typed[..GROUP_LEN]),
            CHECKED_GROUP_LEN => asked.ct_eq(typed),
            _ => return Err(ConfirmError::Mismatch),
        };
        if !bool::from(matches) {
            return Err(ConfirmError::Mismatch);
        }
        let Ok(identity) = self
            .seed
            .identity()
            .and_then(|private| private.public_key())
        else {
            return Err(ConfirmError::Internal);
        };
        Ok((self.seed, CreationWitness::of_confirmed(identity)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::assert_zeroize_on_drop;

    const VECTOR_ONE: &[u8; 64] =
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    /// Vector 1 with its check letters (`tests/vectors/seed_check_letters.txt`).
    const VECTOR_ONE_CHECKED: &[u8; 80] =
        b"abcdpefghwijkl1mnopqqrstmuvwxzyz01v2345n6789labcdhefgh5ijklsmnopgqrstcuvwxayz012";

    fn pending(group: usize) -> PendingSeed {
        PendingSeed::new(
            Seed::from_provisioning(VECTOR_ONE).expect("canonical seed"),
            group,
        )
    }

    fn displayed(group: usize) -> PendingSeed {
        let mut seed = pending(group);
        seed.expose_for_display(|_| ()).expect("first display");
        seed
    }

    /// The text of group `group` of vector 1.
    fn group_text(group: usize) -> &'static str {
        let start = group * GROUP_LEN;
        std::str::from_utf8(&VECTOR_ONE[start..start + GROUP_LEN]).expect("ascii")
    }

    /// The text of group `group` of vector 1 with its check letter, as displayed.
    fn checked_group_text(group: usize) -> &'static str {
        let start = group * CHECKED_GROUP_LEN;
        std::str::from_utf8(&VECTOR_ONE_CHECKED[start..start + CHECKED_GROUP_LEN]).expect("ascii")
    }

    fn public_of(seed: &Seed) -> crate::identity::IdentityPublicKey {
        seed.identity()
            .expect("derive")
            .public_key()
            .expect("public key")
    }

    /// The marker above is hand-written; this binds it to a field that
    /// really wipes (`Seed`, whose block is a `Secret`).
    #[test]
    fn pending_seed_wipes_through_its_seed_field() {
        const _: fn(PendingSeed) -> Seed = |PendingSeed {
                                                seed,
                                                group: _,
                                                displayed: _,
                                            }| seed;
        assert_zeroize_on_drop::<Seed>();
        assert_zeroize_on_drop::<PendingSeed>();
    }

    /// Fails to build when `$type` implements `$trait`: the blanket impl and
    /// the one for `$trait` both apply to such a type, so the call is
    /// ambiguous (the technique of `static_assertions::assert_not_impl_any`).
    macro_rules! assert_not_impl {
        ($type:ty, $trait:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<Marker> {
                    fn probe() {}
                }
                impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
                impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
                let _ = <$type as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }

    // The capability must not be copied or conjured: with any of these
    // traits a `Token` could be made or duplicated outside this file.
    assert_not_impl!(Token, Clone);
    assert_not_impl!(Token, Copy);
    assert_not_impl!(Token, Default);
    assert_not_impl!(CreationWitness, Clone);
    assert_not_impl!(CreationWitness, Copy);
    assert_not_impl!(CreationWitness, Default);

    #[test]
    fn the_first_display_shows_the_80_character_checked_text() {
        let mut seed = pending(0);
        let shown = seed
            .expose_for_display(|text| text.as_bytes() == VECTOR_ONE_CHECKED)
            .expect("first display");
        assert!(shown);
    }

    /// The display text is built in a zeroizing `Secret` by type (a plain
    /// array return would not compile), and the display reads it from there.
    #[test]
    fn the_checked_display_buffer_is_a_zeroizing_secret() {
        const _: fn(&[u8; SEED_LEN]) -> Secret<[u8; 80]> = checked_text;
    }

    /// A display of the 64 characters without their letters fails it.
    #[test]
    fn the_display_text_has_80_characters_and_parses_back_to_the_same_seed() {
        let expected = public_of(&Seed::from_provisioning(VECTOR_ONE).expect("seed"));
        let mut seed = pending(5);
        let parsed = seed
            .expose_for_display(|text| {
                assert_eq!(text.len(), 80);
                Seed::parse_typed(text).expect("the display text is a typed seed")
            })
            .expect("first display");
        assert_eq!(public_of(&parsed), expected);
    }

    #[test]
    fn a_second_display_is_refused_without_calling_the_closure() {
        let mut seed = pending(0);
        seed.expose_for_display(|_| ()).expect("first display");
        let mut called = false;
        assert_eq!(
            seed.expose_for_display(|_| called = true),
            Err(AlreadyDisplayed)
        );
        assert!(!called, "the closure must not run on a refused display");
    }

    #[test]
    fn the_confirmation_group_is_the_one_drawn_at_creation() {
        for group in 0..GROUP_COUNT {
            assert_eq!(pending(group).confirmation_group(), group);
        }
        assert_eq!(
            GROUP_COUNT * GROUP_LEN,
            64,
            "the groups cover the seed exactly"
        );
    }

    #[test]
    fn the_right_group_confirms_and_returns_the_same_seed() {
        let expected = public_of(&Seed::from_provisioning(VECTOR_ONE).expect("seed"));
        for group in 0..GROUP_COUNT {
            let (seed, _) = displayed(group)
                .confirm(group_text(group))
                .expect("right group");
            assert_eq!(public_of(&seed), expected, "group {group}");
        }
    }

    #[test]
    fn the_confirmed_seed_keeps_the_same_locked_block() {
        let pending = displayed(3);
        let block = core::ptr::from_ref(pending.seed.canonical_bytes(Token::mint()));
        let (seed, _) = pending.confirm(group_text(3)).expect("right group");
        assert_eq!(
            core::ptr::from_ref(seed.canonical_bytes(Token::mint())),
            block
        );
    }

    #[test]
    fn the_answer_is_normalized_like_a_typed_seed() {
        // Group 0 of vector 1 is "abcd", its letter "p": upper case and
        // separators are fine, with or without the letter.
        assert!(displayed(0).confirm(" A-b\u{2014}C d\n").is_ok());
        assert!(displayed(0).confirm("AbCd P").is_ok());
    }

    /// The group copied with its letter, as displayed, confirms (a refusal
    /// would restart creation with a new seed).
    #[test]
    fn a_confirmation_of_the_group_with_its_letter_is_accepted() {
        let expected = public_of(&Seed::from_provisioning(VECTOR_ONE).expect("seed"));
        for group in 0..GROUP_COUNT {
            let (seed, _) = displayed(group)
                .confirm(checked_group_text(group))
                .expect("group and its letter");
            assert_eq!(public_of(&seed), expected, "group {group}");
        }
    }

    /// The right 4 characters with any other letter are refused.
    #[test]
    fn a_confirmation_with_a_wrong_check_letter_is_refused() {
        for group in 0..GROUP_COUNT {
            let right = checked_group_text(group);
            for letter in "0123456789abcdefghijklmnopqrstuvwxyz".chars() {
                if right.ends_with(letter) {
                    continue;
                }
                let answer = format!("{}{letter}", &right[..GROUP_LEN]);
                assert_eq!(
                    displayed(group).confirm(&answer).err(),
                    Some(ConfirmError::Mismatch),
                    "group {group}, letter {letter}"
                );
            }
        }
    }

    #[test]
    fn confirming_before_the_display_is_refused() {
        assert_eq!(
            pending(0).confirm(group_text(0)).err(),
            Some(ConfirmError::NotDisplayed)
        );
    }

    #[test]
    fn a_wrong_group_or_a_wrong_answer_is_a_mismatch() {
        for answer in [
            group_text(1),         // another group of the same seed
            checked_group_text(1), // another group, with its letter
            "abce",                // one character off
            "abcep",               // one character off, with the letter of "abcd"
            "abc",                 // too short
            "abcdpp",              // too long
            "abc_",                // a refused character
            "",
        ] {
            assert_eq!(
                displayed(0).confirm(answer).err(),
                Some(ConfirmError::Mismatch),
                "{answer:?}"
            );
        }
    }

    /// The witness of a confirmation is bound to the classical identity key of
    /// the confirmed seed, not to any other account.
    #[test]
    fn confirm_mints_a_witness_bound_to_the_confirmed_seed() {
        let expected = public_of(&Seed::from_provisioning(VECTOR_ONE).expect("seed"));
        let (seed, witness) = displayed(2).confirm(group_text(2)).expect("right group");
        let bound = witness.into_identity();
        assert_eq!(bound, expected);
        assert_eq!(bound, public_of(&seed));
        let other = Seed::from_provisioning(
            b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
        )
        .expect("another canonical seed");
        assert_ne!(bound, public_of(&other));
    }

    #[test]
    fn the_test_witness_carries_the_identity_it_is_given() {
        let identity = public_of(&Seed::from_provisioning(VECTOR_ONE).expect("seed"));
        assert_eq!(
            CreationWitness::for_tests(&identity).into_identity(),
            identity
        );
    }

    #[test]
    fn begin_makes_a_canonical_seed_and_a_group_in_range() {
        let mut pending = begin().expect("begin");
        assert!(pending.confirmation_group() < GROUP_COUNT);
        let canonical = pending
            .expose_for_display(|text| {
                text.len() == 80
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
                    && Seed::parse_typed(text).is_ok()
            })
            .expect("first display");
        assert!(canonical);
    }

    /// The group is drawn over all of `0..GROUP_COUNT`,
    /// not stuck on one value. With 1000 uniform draws the chance that one of
    /// the 16 groups never appears is below 16 * (15/16)^1000, about 2^-89.
    #[test]
    fn begin_draws_every_confirmation_group() {
        let mut seen = [false; GROUP_COUNT];
        for _ in 0..1000 {
            seen[begin().expect("begin").confirmation_group()] = true;
        }
        assert!(
            seen.iter().all(|group_seen| *group_seen),
            "groups seen: {seen:?}"
        );
    }

    #[test]
    fn begin_confirms_with_its_own_group_and_restarts_with_a_new_seed() {
        let mut first = begin().expect("begin");
        let group = first.confirmation_group();
        let mut answer = [0_u8; GROUP_LEN];
        first
            .expose_for_display(|text| {
                answer.copy_from_slice(&text.as_bytes()[group * CHECKED_GROUP_LEN..][..GROUP_LEN]);
            })
            .expect("first display");
        let answer_text = std::str::from_utf8(&answer).expect("ascii");
        let (confirmed, _) = first.confirm(answer_text).expect("own group");
        // A second run is a new seed: 64 random characters never repeat.
        let mut second = begin().expect("begin");
        let first_text = checked_text(confirmed.canonical_bytes(Token::mint()));
        let second_text_differs = second
            .expose_for_display(|text| text.as_bytes() != first_text.expose())
            .expect("first display");
        assert!(second_text_differs);
    }
}
