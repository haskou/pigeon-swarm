// SPDX-License-Identifier: AGPL-3.0-only
//! The contact commands: `add-contact`, `verify` and `reconfirm`.

use std::io::{Read, Write};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::{ContactCard, KeptNodesChange, Profile, SafetyNumber};

use super::{
    CommandError, connector, messenger, network, read_card, request_texts::note_deleted_texts,
};
use crate::{
    args::{AddContactArgs, ContactSource, TrustArgs},
    input::read_number_line,
};

pub(super) mod by_username;

/// `add-contact`: asks the nodes of the card, or the typed node for a full username, for the
/// records of the account, stores the contact when they verify, and writes its trust state and its
/// safety number to `output` (spec section 3.2, "Verification"; ADR 0021 section 2.5).
///
/// A new contact is unverified until the user compares the number (flow F09); one the profile
/// already holds keeps its state. A line on standard error says how many texts of a message request
/// the add deleted, and another one what it changed of the nodes kept with a contact held before.
///
/// # Errors
/// [`CommandError`] for a card that cannot be read or decoded, a username that no account holds or
/// that the node did not look up, nodes that do not answer or serve records that do not verify,
/// the own account, a removed device, or an output that cannot be written. No error carries a byte
/// of the card, and nothing is written to `output`.
pub async fn add_contact(
    args: &AddContactArgs,
    profile: Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let typed_nodes: &[String] = match &args.contact {
        // Every address of a card was written by someone else.
        ContactSource::Card(_) => &[],
        ContactSource::Username { node, .. } => std::slice::from_ref(node),
    };
    let connector = connector(typed_nodes, args.dial.third_party);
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
    let network = network(&args.network.0)?;
    let (added, had) = match &args.contact {
        ContactSource::Card(path) => {
            let messenger = messenger(&profile, connector)?;
            let card = read_card(path)?;
            // Asked before the add, which makes it a contact.
            let had = may_be_contact(&profile, &card);
            (messenger.add_contact(&network, &card).await?, had)
        }
        // This add stores no node: it only removes the ones of a card, which a new contact has not.
        ContactSource::Username { username, node } => {
            let added = by_username::add(connector, profile, &network, username, node).await?;
            (added, true)
        }
    };
    tracing::info!("contact added");
    note_deleted_texts(notes, added.request_texts_deleted());
    if let Some(line) = kept_nodes_line(added.kept_nodes(), had) {
        // Best effort: the contact is added already, and a failed line must not read as a failure.
        let _ = writeln!(notes, "{line}");
    }
    let trust = added.trust();
    write_added_contact(
        output,
        trust_words(trust.verified(), trust.changed()),
        added.safety_number(),
    )
}

/// Whether the account of `card` is a contact that the user accepted: the sender of an open message
/// request is none. One that cannot be read may be a contact.
fn may_be_contact(profile: &Profile, card: &ContactCard) -> bool {
    profile
        .held_contact_account(card)
        .and_then(|held| held.map_or(Ok(false), |peer| profile.is_correspondent(&peer)))
        .unwrap_or(true)
}

/// The add of a card gave nodes to a contact that was held with none.
pub(crate) const NODES_STORED: &str = "note: this contact had no nodes of a card; the nodes of \
     this card are now kept with it, and it is looked for through them";

/// The add by a username deleted the nodes that an earlier card gave the contact.
pub(crate) const NODES_REMOVED: &str = "note: the nodes of the earlier card of this contact are no \
     longer kept with it; add that card again to bring them back";

/// The add of a card replaced the nodes that an earlier card gave the contact.
pub(crate) const NODES_REPLACED: &str = "note: the nodes of this card replaced the nodes of the \
     earlier card of this contact; add the earlier card again to bring them back";

/// What the user is told of the nodes kept with the contact, so that no add changes them unseen
/// (ADR 0021 section 2.16.1, item 4). The first nodes of a contact that the user did not have
/// before (`had`) change nothing. A change this program does not know is told as a replacement.
const fn kept_nodes_line(change: KeptNodesChange, had: bool) -> Option<&'static str> {
    match change {
        KeptNodesChange::None | KeptNodesChange::Unchanged => None,
        KeptNodesChange::Stored if !had => None,
        KeptNodesChange::Stored => Some(NODES_STORED),
        KeptNodesChange::Removed => Some(NODES_REMOVED),
        _ => Some(NODES_REPLACED),
    }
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
    use pigeon_sdk::KeptNodesChange;

    use super::{
        NODES_REMOVED, NODES_REPLACED, NODES_STORED, add_contact, kept_nodes_line, trust_words,
    };
    use crate::{
        args::{AddContactArgs, ContactSource, DialArgs, ProfileArgs},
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

    #[test]
    fn each_change_of_the_kept_nodes_has_its_own_line_and_the_first_nodes_of_a_new_contact_none() {
        for (change, had, line) in [
            (KeptNodesChange::None, true, None),
            (KeptNodesChange::Unchanged, true, None),
            (KeptNodesChange::Stored, false, None),
            (KeptNodesChange::Stored, true, Some(NODES_STORED)),
            (KeptNodesChange::Removed, true, Some(NODES_REMOVED)),
            (KeptNodesChange::Replaced, true, Some(NODES_REPLACED)),
        ] {
            assert_eq!(kept_nodes_line(change, had), line, "{change:?}, {had}");
        }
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
            contact: ContactSource::Card(account.directory.path().join("no-such.card")),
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
