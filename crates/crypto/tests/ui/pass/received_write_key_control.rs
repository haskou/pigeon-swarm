// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the fail tests (`received_*`, `put_signer_*`,
//! `own_grant_has_no_key_exit`): with the same imports and argument types, the
//! allowed shapes compile, so each fail test fails for the reason it names and
//! not for a typo. A grant parsed from a payload is checked against the
//! registration, signs a `Put` proof, is sealed and opened as its own kind and
//! is carried on through a new received grant that takes the key by value; an own key signs and goes into
//! an own grant; the signer goes through a generic and through `dyn`.
use pigeon_crypto::error::{CryptoError, LocalProtectionError};
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::mailbox_key_wrap::{
    WrappedMailboxWriteKey, received::WrappedReceivedWriteKey,
};
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_crypto::mailbox_write_proof::{MailboxWriteProof, PutSigner};
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::secret_payload::{SecretPayload, SecretPayloadError};
use pigeon_crypto::session::linking::error::ProvisioningError;
use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;
use pigeon_crypto::write_grant::{GrantNode, ReceivedWriteGrant, WriteGrant, WriteGrantError};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

fn parsed_grant(
    bytes: &[u8],
    registration: &MailboxRegistration,
    root_key: &RootKey,
) -> Result<(), WriteGrantError> {
    let _: (ReceivedWriteGrant, usize) = WriteGrant::parse_prefix(bytes)?;
    let grant: ReceivedWriteGrant = WriteGrant::parse(bytes)?;
    grant.check_registration(registration)?;
    let key: &ReceivedWriteKey = grant.write_key();
    let _: Result<MailboxWriteProof, MailboxProofError> =
        MailboxWriteProof::sign(key, grant.mailbox_id(), 1, b"blob");
    let wrapped: Result<WrappedReceivedWriteKey, LocalProtectionError> =
        key.wrap(root_key, grant.mailbox_id());
    if let (Ok(wrapped), Ok(public)) = (wrapped, key.public_key()) {
        let public: MailboxWritePublicKey = public;
        let _: Result<ReceivedWriteKey, LocalProtectionError> =
            ReceivedWriteKey::open_sealed(root_key, &wrapped, grant.mailbox_id(), &public);
    }
    Ok(())
}

fn carried_on(
    network: NetworkId,
    mailbox: MailboxId,
    key: ReceivedWriteKey,
    node: GrantNode,
    payload: &mut SecretPayload,
    plaintext: &mut ProvisioningPlaintext,
) -> Result<usize, SecretPayloadError> {
    let grant = ReceivedWriteGrant::new(network, mailbox, key, 1, node);
    let _: Result<(), ProvisioningError> = plaintext.append_received_grant(&grant);
    grant.append_to(payload)?;
    Ok(grant.encoded_len())
}

fn own_key(
    network: NetworkId,
    mailbox: MailboxId,
    key: &MailboxWriteKey,
    root_key: &RootKey,
    payload: &mut SecretPayload,
    plaintext: &mut ProvisioningPlaintext,
) -> Result<(), SecretPayloadError> {
    let _: Result<MailboxWriteProof, MailboxProofError> =
        MailboxWriteProof::sign(key, &mailbox, 1, b"blob");
    let _: Result<WrappedMailboxWriteKey, LocalProtectionError> = key.wrap(root_key, &mailbox);
    let grant = WriteGrant::new(
        network,
        mailbox,
        key,
        1,
        GrantNode::new(b"node-a").expect("node"),
    );
    let _: Result<(), ProvisioningError> = plaintext.append_grant(&grant);
    grant.append_to(payload)
}

fn signers<Key: PutSigner>(
    generic: &Key,
    dynamic: &dyn PutSigner,
    mailbox: &MailboxId,
) -> Result<MailboxWritePublicKey, CryptoError> {
    let _ = MailboxWriteProof::sign(generic, mailbox, 1, b"blob");
    let _ = MailboxWriteProof::sign(dynamic, mailbox, 1, b"blob");
    let _ = generic.write_public_key()?;
    dynamic.write_public_key()
}

fn the_signer_is_either_key(own: &MailboxWriteKey, received: &ReceivedWriteKey) {
    let _: &dyn PutSigner = own;
    let _: &dyn PutSigner = received;
}

fn main() {
    let _ = (
        parsed_grant,
        carried_on,
        own_key,
        signers::<MailboxWriteKey>,
        signers::<ReceivedWriteKey>,
        the_signer_is_either_key,
    );
}
