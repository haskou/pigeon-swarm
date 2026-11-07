// SPDX-License-Identifier: AGPL-3.0-only
//! `recover --resume`: ends a recovery whose `DeviceList` the node already shows
//! and whose bundle or one-time prekeys are missing (card PS-738; ADR 0025
//! section 2.8.4, the recovery paragraph, point 2 case 4; ADR 0014 sections 2.6
//! and 2.9).
//!
//! It is the operation that signs no `DeviceList`: the SDK publishes the bundle
//! and the batch, the same signed bytes again when an earlier attempt had
//! started (and signs them for the first time when none had), and never builds a
//! `DeviceList`. So it needs no gate, and it is kept apart from
//! `--finish` and `--give-up`, which sign and are gated. It reads the password
//! (the SDK unlocks the profile with it) and the seed (the account is the one
//! the seed derives), like the other two; `recover` stays the only command that
//! reads a seed.

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::Libp2pConnector;
use zeroize::Zeroizing;

use super::{CommandError, find_account, settle::write_finished};
use crate::args::RecoverArgs;

/// `recover --resume`: finds the account of `typed_seed`, shows it, and
/// publishes the bundle and the one-time prekeys of the profile at
/// `args.profile`. Standard output gets the account id and the version of the
/// list that lists this device, as `recover --finish` does.
///
/// # Errors
/// [`CommandError::SeedNotText`], and the errors of `find_account`;
/// [`CommandError::Recovery`] when the profile cannot be opened with the password
/// and the seed, was not made by a recovery, is not listed by the list the node
/// serves, holds a publication signed for another node, already published its
/// keys, or the node refuses or does not answer. The profile is kept on every
/// error and no `DeviceList` is signed.
pub async fn resume(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    let recovered = candidate
        .resume(
            &Libp2pConnector,
            &args.profile.profile,
            password,
            args.one_time_prekeys,
            &SystemClock,
        )
        .await?;
    tracing::info!(
        device_list_version = recovered.device_list_version,
        one_time_prekeys = recovered.published.one_time_prekeys_stored,
        "recovery resumed: bundle and prekeys published"
    );
    write_finished(
        &mut std::io::stdout().lock(),
        &account_id,
        recovered.device_list_version,
    )
    .map_err(CommandError::Output)
}
