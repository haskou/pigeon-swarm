// SPDX-License-Identifier: AGPL-3.0-only
//! `recover --resume`: ends a recovery whose `DeviceList` the node already shows
//! and whose bundle or one-time prekeys are missing (ADR 0025 section 2.8.4, the
//! recovery paragraph, point 2 case 4; ADR 0014 sections 2.6 and 2.9).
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
use pigeon_sdk::RecoveryError;
use zeroize::Zeroizing;

use super::{CommandError, find_account, recovery_connector, settle::write_finished};
use crate::args::RecoverArgs;

/// `recover --resume`: finds the account of `typed_seed`, shows it, and
/// publishes the bundle and the one-time prekeys of the profile at
/// `args.profile`. Standard output gets the account id and the version of the
/// list that lists this device, as `recover --finish` does.
///
/// A publication kept for another node is refused, naming that node and the
/// time from which this node is served instead (24 hours after the first
/// refusal; ADR 0014 section 2.9). When the private keys of a batch that this
/// publication replaced (a move to this node, or a re-sign) wait to be wiped,
/// one note line says until when they are kept.
///
/// # Errors
/// [`CommandError::SeedNotText`], and the errors of `find_account`;
/// [`CommandError::RecoveredDeviceRemoved`] when the node's list shows that this
/// device was removed from the account, with nothing sent;
/// [`CommandError::Recovery`] when the profile cannot be opened with the password
/// and the seed, was not made by a recovery, is not listed by the list the node
/// serves, holds a publication signed for another node less than 24 hours after
/// the first refusal, already published its keys, or the node refuses or does
/// not answer. The profile is kept on every error and no `DeviceList` is signed;
/// [`CommandError::Profile`] when the state of the publication cannot be read
/// after it, and [`CommandError::Output`] when a line cannot be written.
pub async fn resume(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    let recovered = candidate
        .resume(
            &recovery_connector(args),
            &args.profile.profile,
            password,
            args.one_time_prekeys,
            &SystemClock,
        )
        .await
        .map_err(resume_refused)?;
    tracing::info!(
        device_list_version = recovered.device_list_version,
        one_time_prekeys = recovered.published.one_time_prekeys_stored,
        "recovery resumed: bundle and prekeys published"
    );
    let status = recovered.identity.publication_status()?;
    if let Some(wipe_at) = status.next_wipe_at {
        write_retired_note(notes, &args.node, wipe_at).map_err(CommandError::Output)?;
    }
    write_finished(
        &mut std::io::stdout().lock(),
        &account_id,
        recovered.device_list_version,
    )
    .map_err(CommandError::Output)
}

/// What a refused `--resume` is to the user: a removed device is told about
/// `recover --give-up`; any other error is passed on as it is.
fn resume_refused(error: RecoveryError) -> CommandError {
    match error {
        RecoveryError::DeviceRemoved => CommandError::RecoveredDeviceRemoved,
        other => other.into(),
    }
}

/// The note line of a publication that replaced a batch: the node it now
/// stands at and the Unix second from which the old batch's private keys may be
/// wiped (ADR 0014 section 2.6.1).
fn write_retired_note(
    notes: &mut impl std::io::Write,
    node: &str,
    wipe_at: u64,
) -> std::io::Result<()> {
    writeln!(
        notes,
        "the keys are published at {node}; the private keys of the batch they replace \
         are kept until {wipe_at} (Unix seconds) and wiped after that, once the waiting \
         messages were read, or about 30 days later"
    )
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{resume, write_retired_note};
    use crate::{
        args::{DialArgs, ProfileArgs, RecoverArgs, RecoverMode},
        commands::CommandError,
    };

    #[test]
    fn the_note_of_a_replaced_batch_names_the_node_and_the_wipe_time() {
        let mut notes = Vec::new();

        write_retired_note(
            &mut notes,
            "/ip4/127.0.0.1/tcp/4001/p2p/node",
            1_792_592_000,
        )
        .unwrap();

        assert_eq!(
            String::from_utf8(notes).unwrap(),
            "the keys are published at /ip4/127.0.0.1/tcp/4001/p2p/node; the private keys of \
             the batch they replace are kept until 1792592000 (Unix seconds) and wiped after \
             that, once the waiting messages were read, or about 30 days later\n"
        );
    }

    /// `recover --resume` with a seed line that is not text stops with that
    /// refusal before any node is asked and writes no note: the entry itself is
    /// run, so a body that did nothing and said `Ok` fails.
    #[test]
    fn resume_refuses_a_seed_line_that_is_not_text_and_writes_no_note() {
        let args = RecoverArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: "/nonexistent/profile.db".into(),
                password_file: None,
            },
            node: "not an address".to_owned(),
            one_time_prekeys: 1,
            mode: RecoverMode::Resume,
            accept_data_loss: false,
            first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut notes = Vec::new();

        let result = runtime.block_on(resume(
            &args,
            b"password",
            Zeroizing::new(vec![0xFF, 0xFE, 0x80]),
            &mut notes,
        ));

        assert!(
            matches!(result, Err(CommandError::SeedNotText)),
            "{result:?}"
        );
        assert!(notes.is_empty(), "no note is written for a refused seed");
    }
}
