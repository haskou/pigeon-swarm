// SPDX-License-Identifier: AGPL-3.0-only
//! Test support shared by the unit tests of every domain of the profile
//! (`devices`, `directory`, `sessions`): it sits at the profile level, under no
//! domain, so a test of a lower domain does not import one of a higher domain.

use pigeon_crypto::{mailbox_key::MailboxKey, mailbox_write_key::MailboxWriteKey, seed::Seed};
use pigeon_proto::identity_records::NetworkId;

use super::{Profile, ProfileError};
use crate::{identifiers::NetworkId as SdkNetworkId, mailbox_vault::MailboxVault as _};

/// Stores an own mailbox of `profile` in the network `network`, with its first
/// write key, as the registration of a network leaves it: the rotation
/// schedule has one entry per own mailbox (ADR 0021 section 2.6), and the record that the
/// node `ADDRESS_ONE` accepted its version, which the grants of the mailbox name.
pub(crate) fn add_own_mailbox(profile: &Profile, network: &[u8]) {
    let network = NetworkId::new(network.to_vec()).unwrap();
    profile
        .vault
        .create_mailbox_with_keys(
            &profile.database,
            &network,
            &MailboxKey::generate_for_tests().unwrap(),
            &MailboxWriteKey::generate_for_tests().unwrap(),
            1,
        )
        .unwrap();
    register_at_the_test_node(profile, &network);
}

/// Records that the node `ADDRESS_ONE` accepted the current version of the own mailbox of
/// `profile` in `network` and that this run reads it there: what the registration of a network
/// leaves, and what the node of a grant of that mailbox is read from.
pub(crate) fn register_at_the_test_node(profile: &Profile, network: &NetworkId) {
    let stored = profile
        .load(&SdkNetworkId::from_proto(network.clone()))
        .unwrap()
        .expect("the mailbox was made");
    profile
        .mark_registered(&stored, crate::test_profile_net::ADDRESS_ONE)
        .unwrap();
    profile.note_reading_node(network, crate::test_profile_net::ADDRESS_ONE);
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

/// Damages the sealed seed record of `profile`: one bit of the sealed bytes flips, so every open
/// of the seed (`device_account`, and with it `Messenger::new`) fails with `SeedUnreadable`.
pub(crate) fn damage_the_stored_seed(profile: &Profile) {
    const SEALED_SEED_RECORD: &str = "seed.sealed.v1";
    let mut sealed = profile
        .database
        .get(SEALED_SEED_RECORD)
        .unwrap()
        .unwrap()
        .to_vec();
    sealed[40] ^= 0x01;
    profile.database.put(SEALED_SEED_RECORD, &sealed).unwrap();
}
