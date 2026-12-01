// SPDX-License-Identifier: AGPL-3.0-only
//! Test support shared by the unit tests of every domain of the profile
//! (`devices`, `directory`, `sessions`): it sits at the profile level, under no
//! domain, so a test of a lower domain does not import one of a higher domain.

use pigeon_crypto::{mailbox_key::MailboxKey, mailbox_write_key::MailboxWriteKey, seed::Seed};
use pigeon_proto::identity_records::NetworkId;

use super::{Profile, ProfileError};

/// Stores an own mailbox of `profile` in the network `network`, with its first
/// write key, as the registration of a network leaves it: the rotation
/// schedule has one entry per own mailbox (ADR 0021 section 2.6).
pub(crate) fn add_own_mailbox(profile: &Profile, network: &[u8]) {
    profile
        .vault
        .create_mailbox_with_keys(
            &profile.database,
            &NetworkId::new(network.to_vec()).unwrap(),
            (
                &MailboxKey::generate_for_tests().unwrap(),
                &MailboxWriteKey::generate_for_tests().unwrap(),
            ),
            1,
        )
        .unwrap();
}

/// The seed `profile` keeps, as `Vault::stored_seed` opens it.
///
/// # Errors
/// As `Vault::stored_seed`.
pub(in crate::profile) fn stored_seed(profile: &Profile) -> Result<Seed, ProfileError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test open of the stored seed of a profile in pigeon-sdk"
    )]
    let seed = profile.vault.stored_seed(&profile.database);
    seed
}
