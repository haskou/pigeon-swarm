// SPDX-License-Identifier: AGPL-3.0-only
//! The contact commands: `add-contact`.

use std::io::Write;

use pigeon_sdk::{Profile, SafetyNumber};

use super::{CommandError, messenger, read_card};
use crate::args::AddContactArgs;

/// The word that says the contact was not verified, printed with the number.
const UNVERIFIED: &str = "unverified";

/// `add-contact`: reads the card, asks the nodes it names for the records of the
/// account it claims, stores the contact unverified when they verify, and writes
/// its safety number to `output` (spec section 3.2, "Verification"; ADR 0021
/// section 2.5).
///
/// Nothing is written to `output` for a card that stores nothing, and no error
/// carries a byte of the card. The contact stays unverified until the user
/// compares the number with the contact and verifies it (flow F09).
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
    let messenger = messenger(&profile)?;
    let card = read_card(&args.card)?;
    let added = messenger.add_contact(&card).await?;
    tracing::info!("contact added, unverified");
    write_added_contact(output, added.safety_number())
}

/// The two lines the user reads: the contact is unverified, and the number to
/// compare out of band, 60 digits in 12 groups of 5.
fn write_added_contact(
    output: &mut impl Write,
    safety_number: &SafetyNumber,
) -> Result<(), CommandError> {
    writeln!(output, "contact added: {UNVERIFIED}").map_err(CommandError::Output)?;
    writeln!(output, "safety number: {safety_number}").map_err(CommandError::Output)
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{identity::IdentityPrivateKey, seed::Seed};

    use super::{SafetyNumber, write_added_contact};

    fn identity_key_of(seed: &str) -> pigeon_crypto::identity::IdentityPublicKey {
        let identity: IdentityPrivateKey = Seed::from_provisioning(seed.as_bytes())
            .unwrap()
            .identity()
            .unwrap();
        identity.public_key().unwrap()
    }

    const OWN_SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const CONTACT_SEED: &str = "zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

    #[test]
    fn the_added_contact_is_unverified_and_its_number_is_12_groups_of_5_digits() {
        let number =
            SafetyNumber::between(&identity_key_of(OWN_SEED), &identity_key_of(CONTACT_SEED))
                .unwrap();
        let mut output = Vec::new();

        write_added_contact(&mut output, &number).unwrap();

        let text = String::from_utf8(output).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("contact added: unverified"));
        let line = lines.next().unwrap();
        assert_eq!(lines.next(), None);
        let groups: Vec<&str> = line
            .strip_prefix("safety number: ")
            .unwrap()
            .split(' ')
            .collect();
        assert_eq!(groups.len(), 12);
        assert!(
            groups.iter().all(|group| {
                group.len() == 5 && group.bytes().all(|byte| byte.is_ascii_digit())
            })
        );
        assert_eq!(groups.concat(), number.digits());
    }
}
