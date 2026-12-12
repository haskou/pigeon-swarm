// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `hkdf_*`, `hedged_*` and `hedge_*` boundary cases: each
// function below is the accepted shape next to a refused one, with the same
// imports, so a case fails for the shape its name states and not for an
// unresolved name.
use pigeon_crypto_primitives::local_protection::{RootKey, RootKeyError};
use pigeon_crypto_primitives::random::hedge::{
    HedgeDomain, HedgeError, HedgeKey, ShapeError, hedged, hedged_pieces,
};
use pigeon_crypto_primitives::random::{self, AbortingRng};
use pigeon_keys::aead::WrapKey;

fn a_hedged_value_has_one_path(hedge_key: &HedgeKey) -> Result<[u8; 12], ShapeError> {
    let mut out = [0_u8; 12];
    hedged(HedgeDomain::WrapNonce, hedge_key, &[], &[&[0; 4]], &mut out)?;
    let mut nonce = [0_u8; 12];
    hedged_pieces(
        HedgeDomain::PrivatePrekeysNonce,
        hedge_key,
        &[&[1]],
        &[&[]],
        &mut nonce,
    )?;
    Ok(out)
}

fn a_hedge_key_comes_from_the_root_key(root_key: &RootKey) -> Result<HedgeKey, HedgeError> {
    HedgeKey::derive(root_key)
}

fn a_root_key_is_drawn_or_opened(
    wrap_key: &WrapKey,
    sealed: &[u8; 48],
    seed: &[u8; 64],
    context: &[u8; 16],
) -> Result<RootKey, RootKeyError> {
    let _drawn = RootKey::generate();
    let _hedged = RootKey::generate_hedged(seed, context);
    RootKey::open(wrap_key, &[0; 12], b"aad", sealed)
}

fn a_root_key_is_opened_sealed_and_hedged_in_place(
    root_key: &RootKey,
    other: &RootKey,
    wrap_key: &WrapKey,
    hedge_key: &HedgeKey,
) -> Result<[u8; 12], ShapeError> {
    let _same = root_key.same_as(other);
    let _aead = root_key.aead_key();
    let _sealed: Result<[u8; 48], RootKeyError> = root_key.seal(wrap_key, &[0; 12], b"aad");
    root_key.wrap_nonce(hedge_key, b"aad")
}

fn the_draw_is_the_aborting_one() {
    let mut bytes = [0_u8; 8];
    random::fill(&mut bytes);
    random::check_generator();
    let _ = AbortingRng;
}

/// The domain enum is closed: an exhaustive match names every row and no
/// wildcard, so a variant added without a row here fails to compile.
fn the_hedge_domain_is_closed(domain: HedgeDomain) -> u8 {
    match domain {
        HedgeDomain::WrapSalt => 0,
        HedgeDomain::WrapNonce => 1,
        HedgeDomain::DatabaseKey => 2,
        HedgeDomain::DatabaseKeyNonce => 3,
        HedgeDomain::DeviceAuthKey => 4,
        HedgeDomain::DeviceAuthKeyNonce => 5,
        HedgeDomain::OsKeychainValue => 6,
        HedgeDomain::PrivatePrekeysNonce => 7,
        HedgeDomain::SeedNonce => 8,
        HedgeDomain::MailboxKey => 9,
        HedgeDomain::MailboxKeyNonce => 10,
        HedgeDomain::MailboxWriteKey => 11,
        HedgeDomain::MailboxWriteKeyNonce => 12,
        HedgeDomain::ReceivedWriteKeyNonce => 13,
        HedgeDomain::HistoryObjectId => 14,
        HedgeDomain::RotationDelay => 15,
        HedgeDomain::RecheckInterval => 16,
        HedgeDomain::RecheckNode => 17,
        HedgeDomain::OutboxRetryJitter => 18,
    }
}

fn main() {
    let _ = a_hedged_value_has_one_path;
    let _ = a_hedge_key_comes_from_the_root_key;
    let _ = a_root_key_is_drawn_or_opened;
    let _ = a_root_key_is_opened_sealed_and_hedged_in_place;
    let _ = the_draw_is_the_aborting_one;
    let _ = the_hedge_domain_is_closed;
}
