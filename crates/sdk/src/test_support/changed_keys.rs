// SPDX-License-Identifier: AGPL-3.0-only
//! A contact whose keys changed, in the database of a closed profile. A front end opens the profile
//! after it and sees the mark; no call of the handle brings it about without a node that lies.

use std::{error::Error, fmt::Debug, path::Path};

use pigeon_crypto::{
    identity_records::{RecordSigner, identity_doc::VerifiedIdentityDoc},
    mothers,
    seed::Seed,
};

use crate::{new_device_draft::ProfileEnvironment, profile::Profile};

/// Shows the profile in the database `viewer` the account of the profile in the database `other`,
/// and then the same account with another post-quantum key that its identity key signed: what a
/// node serves when it lies or when the key was stolen. The library keeps the first as a contact,
/// refuses the second and marks the keys as changed. The user of `viewer` has added nobody by it.
///
/// Both profiles are closed, open with `password` in `environment`, and are closed again at the
/// end. `other` has published its first records, and `other_seed` is its seed as a user types it.
/// The other post-quantum key is the one of test account C, so `other` is another account.
///
/// # Errors
/// What failed, when a step fails or when the contact does not carry the mark at the end.
pub fn mark_contact_keys_changed(
    viewer: &Path,
    other: &Path,
    password: &[u8],
    environment: &ProfileEnvironment,
    other_seed: &str,
) -> Result<(), Box<dyn Error>> {
    let profile_of = |database| {
        Profile::open_existing_in(database, password, environment).map_err(failed("the profile"))
    };
    let other = profile_of(other)?;
    let account = other
        .device_account()
        .map_err(failed("the account"))?
        .account_id()
        .map_err(failed("the account id"))?;
    let records = other
        .published_records(&account)
        .map_err(failed("the records"))?
        .ok_or("no published records")?;
    let (doc, list) = records
        .records_to_hand_out()
        .map_err(failed("the records"))?;
    let changed = with_another_key(doc, other_seed)?;

    let viewer = profile_of(viewer)?;
    viewer
        .accept_contact(&account, doc, list)
        .map_err(failed("the first records"))?;
    let refusal = viewer.accept_contact(&account, &changed, list).err();
    let trust = viewer
        .contact_trust(&account)
        .map_err(failed("the trust"))?;
    if !trust.changed() {
        return Err(format!("the keys are not marked as changed, refusal: {refusal:?}").into());
    }
    Ok(())
}

/// The document after `doc` of the account of `seed`, with the post-quantum key of test account C
/// and signed by the identity key of the account and by that key.
fn with_another_key(doc: &[u8], seed: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let seed = Seed::parse_typed(seed).map_err(failed("the seed"))?;
    let identity = seed.identity().map_err(failed("the key"))?;
    let post_quantum = seed.identity_pq().map_err(failed("the key"))?;
    let another = mothers::seed_c()
        .map_err(failed("another seed"))?
        .identity_pq()
        .map_err(failed("another key"))?;
    let signer = RecordSigner::new(&identity, &post_quantum).map_err(failed("the keys"))?;
    let keys = signer.keys();
    let networks = VerifiedIdentityDoc::verify(doc, keys.account_id(), None, None)
        .map_err(failed("the document"))?
        .network_ids()
        .to_vec();
    RecordSigner::conflicting_identity_doc_for_tests(&identity, keys, &another, 2, networks)
        .map_err(failed("the other document"))
}

/// The error of the step `what`, with the error of the library.
fn failed<E: Debug>(what: &'static str) -> impl FnOnce(E) -> Box<dyn Error> {
    move |error| format!("{what}: {error:?}").into()
}

#[cfg(test)]
mod tests;
