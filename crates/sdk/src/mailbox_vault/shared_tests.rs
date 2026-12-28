// SPDX-License-Identifier: AGPL-3.0-only
//! The shared handle of a vault passes the admission calls to the vault it shares.

use std::sync::Arc;

use pigeon_crypto::{admission_token::AdmissionToken, clock::Clock};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::invitation::{Invitation, InvitationEntry};

use pigeon_store::{
    admission_tokens::HeldAdmission,
    error::StoreError,
    own_mailboxes::{AcceptedVersion, OwnMailbox},
};

use super::{MailboxVault, ProvenNode, RegisteringVault, SharedVault};
use crate::{Profile, error::SdkError, identifiers::NetworkId};

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"shared vault test password";
const TOKEN: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";
const NOW_SECS: u64 = 1_800_000_000;
const PEER_ID_HEADER: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];

fn issuer() -> Vec<u8> {
    let mut id = PEER_ID_HEADER.to_vec();
    id.extend([0x11; 32]);
    id
}

/// The mailboxes of a profile that holds a token, as a vault that owns the profile. It registers
/// nothing: a profile does that only in a use of the network.
struct HoldsAToken(Profile);

impl MailboxVault for HoldsAToken {
    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        self.0.load(network)
    }

    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.0.create(network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.0.rotate(mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError> {
        self.0.registered_version(mailbox, node_peer_id)
    }

    fn held_admission(
        &self,
        mailbox: &OwnMailbox,
        issuer: &[u8],
        clock: &dyn Clock,
    ) -> Result<Option<HeldAdmission>, SdkError> {
        self.0.held_admission(mailbox, issuer, clock)
    }

    fn discard_admission(&self, mailbox: &OwnMailbox, issuer: &[u8]) -> Result<(), SdkError> {
        self.0.discard_admission(mailbox, issuer)
    }

    fn admission_in_flight(&self) -> Option<Arc<tokio::sync::Mutex<()>>> {
        self.0.admission_in_flight()
    }
}

impl RegisteringVault for HoldsAToken {
    fn mark_registered(&self, _: &OwnMailbox, _: &ProvenNode) -> Result<(), StoreError> {
        unreachable!("no test here registers")
    }

    fn move_registered(&self, _: &OwnMailbox, _: &ProvenNode) -> Result<(), StoreError> {
        unreachable!("no test here registers")
    }
}

/// The text of an invitation of one entry of the issuer, valid for an hour after `NOW_SECS`.
fn invitation_text() -> zeroize::Zeroizing<String> {
    let mut entry = vec![0x04, 192, 0, 2, 1, 0x06];
    entry.extend(4001_u16.to_be_bytes());
    entry.extend([0xa5, 0x03, 0x26]);
    entry.extend(issuer());
    let token = AdmissionToken::from_printed(TOKEN).unwrap().to_wire();
    Invitation::new(
        (NOW_SECS + 3_600) * 1_000,
        Some((token, 0)),
        vec![InvitationEntry::from_bytes(&entry).unwrap()],
    )
    .unwrap()
    .to_text()
}

#[test]
fn the_held_token_is_read_and_discarded_through_the_shared_handle() {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
    let clock = ManualClock::at_unix_secs(NOW_SECS);
    let network = NetworkId::new(b"public".to_vec()).unwrap();
    let mailbox = profile.create(&network, &clock).unwrap();
    profile
        .keep_admission_token(&network, invitation_text().as_bytes(), &clock)
        .unwrap();
    let shared = SharedVault::new(HoldsAToken(profile));

    let read = shared.held_admission(&mailbox, &issuer(), &clock).unwrap();
    assert!(read.is_some(), "the token of the shared vault is read");
    shared.discard_admission(&mailbox, &issuer()).unwrap();

    assert!(
        shared
            .held_admission(&mailbox, &issuer(), &clock)
            .unwrap()
            .is_none(),
        "the token is gone from the shared vault"
    );
    assert!(
        shared.admission_in_flight().is_some(),
        "the lock of the shared vault is the one of its profile"
    );
}
