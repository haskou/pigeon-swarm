// SPDX-License-Identifier: AGPL-3.0-only
//! The contact commands: `add-contact`, `verify` and `reconfirm`.

use std::io::{Read, Write};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::{Profile, SafetyNumber, node_address::TypedNodes};

use super::{CommandError, messenger, network, read_card, request_texts::note_deleted_texts};
use crate::{
    args::{AddContactArgs, TrustArgs},
    input::read_number_line,
};

/// `add-contact`: reads the card, asks the nodes it names for the records of the
/// account it claims, in the network of the command and in no other one, stores
/// the contact when they verify, and writes the trust state the profile holds for
/// it and its safety number to `output` (spec section 3.2, "Verification"; ADR
/// 0021 section 2.5).
///
/// Nothing is written to `output` for a card that stores nothing, and no error
/// carries a byte of the card. A new contact is unverified until the user
/// compares the number with the contact and verifies it (flow F09); a contact
/// the profile already holds keeps its state, which is what is printed. When the
/// add accepted a message request and deleted a text of it, a line on standard
/// error says how many.
///
/// # Errors
/// [`CommandError`] for a card that cannot be read or decoded, a card whose
/// nodes do not answer or serve records that do not verify, a card of this
/// account, a removed device, or an output that cannot be written.
pub async fn add_contact(
    args: &AddContactArgs,
    profile: Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    // The person types no node here: every address of the card was written by someone else.
    let connector = Libp2pConnector::new(TypedNodes::default(), args.dial.third_party);
    let notes = &mut std::io::stderr();
    add_contact_through(connector, args, profile, output, notes).await
}

/// [`add_contact`] over `connector`: the seam of the tests, whose party types every node it
/// started, as [`super::messaging::send_through`]. `notes` is standard error in `add_contact`.
pub(super) async fn add_contact_through(
    connector: Libp2pConnector,
    args: &AddContactArgs,
    profile: Profile,
    output: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let messenger = messenger(&profile, connector)?;
    let card = read_card(&args.card)?;
    let network = network(&args.network.0)?;
    let added = messenger.add_contact(&network, &card).await?;
    tracing::info!("contact added");
    note_deleted_texts(notes, added.request_texts_deleted());
    let trust = added.trust();
    write_added_contact(
        output,
        trust_words(trust.verified(), trust.changed()),
        added.safety_number(),
    )
}

/// The words of the trust state the user reads: whether the safety number was
/// verified, and whether the identity of the contact is marked changed and not
/// reconfirmed (ADR 0025 section 10, "Verification"; a change keeps the
/// Verified bit, ADR 0011 section 2.8).
const fn trust_words(verified: bool, changed: bool) -> &'static str {
    match (verified, changed) {
        (false, false) => "unverified",
        (true, false) => "verified",
        (false, true) => "unverified, identity changed",
        (true, true) => "verified, identity changed",
    }
}

/// The two lines the user reads: the trust state of the contact, and the
/// number to compare out of band, 60 digits in 12 groups of 5.
fn write_added_contact(
    output: &mut impl Write,
    state: &str,
    safety_number: &SafetyNumber,
) -> Result<(), CommandError> {
    writeln!(output, "contact added: {state}").map_err(CommandError::Output)?;
    writeln!(output, "safety number: {safety_number}").map_err(CommandError::Output)
}

/// The line `reconfirm` adds: what changed, and why the number is the same.
pub(super) const RECONFIRMED_NOTE: &str = "the identity key material of this contact changed and its \
     safety number did not: the number you compared is the one shown before";

/// `verify`: the contact the profile holds for the account of `--card` is
/// recorded as verified when the number line of `number` is its safety number
/// (spec section 3.2, "Verification"). The contact is looked up before the
/// number is read, and no node is asked. On success `output` gets the line
/// `contact verified: account <hex>`, so a card of another contact shows.
///
/// # Errors
/// [`CommandError::NotAContact`] when the profile holds no contact of the
/// card's account (no number is read); [`CommandError::Input`] for a number
/// line that is refused; [`CommandError::Trust`] for a number that differs, a
/// contact marked changed (use `reconfirm`) or a state that moved meanwhile;
/// the errors of the card, the profile and the output.
pub fn verify(
    args: &TrustArgs,
    profile: &Profile,
    number: impl Read,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let account = confirm(Confirmation::Verify, args, profile, number)?;
    tracing::info!("contact verified");
    writeln!(output, "contact verified: account {account}").map_err(CommandError::Output)
}

/// `reconfirm`: as [`verify`], for a contact whose identity is marked changed:
/// the contact stays or becomes verified and the changed key is accepted
/// (ADR 0011 section 2.6.7). `output` gets the line `contact reconfirmed:
/// account <hex>`, then [`RECONFIRMED_NOTE`].
///
/// # Errors
/// As [`verify`]; [`CommandError::Trust`] also for a contact that is not
/// marked changed.
pub fn reconfirm(
    args: &TrustArgs,
    profile: &Profile,
    number: impl Read,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let account = confirm(Confirmation::Reconfirm, args, profile, number)?;
    tracing::info!("contact reconfirmed");
    writeln!(output, "contact reconfirmed: account {account}")
        .and_then(|()| writeln!(output, "{RECONFIRMED_NOTE}"))
        .map_err(CommandError::Output)
}

/// Which of the two user actions on a held contact runs.
#[derive(Clone, Copy)]
enum Confirmation {
    Verify,
    Reconfirm,
}

/// The steps `verify` and `reconfirm` share, in this order: the card, the
/// contact the profile holds for its account (the id comes from the stored
/// contact, never from the claim: `Profile::held_contact_account`), and only
/// then the number line, which the SDK compares with the stored keys. Returns
/// the account of the contact as lowercase hexadecimal.
fn confirm(
    action: Confirmation,
    args: &TrustArgs,
    profile: &Profile,
    number: impl Read,
) -> Result<String, CommandError> {
    let card = read_card(&args.card)?;
    let peer = profile
        .held_contact_account(&card)?
        .ok_or(CommandError::NotAContact)?;
    let account = profile.device_account()?;
    let typed = read_number_line(number)?;
    match action {
        Confirmation::Verify => profile.verify_contact(&account, &peer, typed.as_str()),
        Confirmation::Reconfirm => profile.reconfirm_contact(&account, &peer, typed.as_str()),
    }?;
    Ok(pigeon_sdk::lowercase_hex(peer.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{add_contact, trust_words};
    use crate::{
        args::{AddContactArgs, DialArgs, ProfileArgs},
        commands::CommandError,
    };

    #[test]
    fn each_trust_state_has_its_own_words() {
        let words = [
            trust_words(false, false),
            trust_words(true, false),
            trust_words(false, true),
            trust_words(true, true),
        ];
        assert_eq!(
            words,
            [
                "unverified",
                "verified",
                "unverified, identity changed",
                "verified, identity changed"
            ]
        );
    }

    /// `add-contact` on a card path that holds no file stops with the file
    /// error and writes nothing: the entry itself is run, with a real profile
    /// and no node behind it, so a body that did nothing and said `Ok` fails.
    #[test]
    fn add_contact_refuses_a_card_path_without_a_file_and_writes_nothing() {
        // A profile whose first records a node confirmed: a messenger is refused for any other.
        let account = crate::notice_support::account_with_one_device();
        let profile = crate::notice_support::reopen(
            &account.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        );
        let args = AddContactArgs {
            dial: DialArgs::default(),
            profile: ProfileArgs {
                profile: account.first_profile.clone(),
                password_file: None,
            },
            card: account.directory.path().join("no-such.card"),
            network: crate::args::NetworkIdBytes(b"public".to_vec()),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut output = Vec::new();

        let result = runtime.block_on(add_contact(&args, profile, &mut output));

        assert!(
            matches!(result, Err(CommandError::File { .. })),
            "{result:?}"
        );
        assert!(output.is_empty(), "nothing is written for a refused card");
    }
}
