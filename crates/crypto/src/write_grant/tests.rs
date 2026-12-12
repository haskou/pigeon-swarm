// SPDX-License-Identifier: AGPL-3.0-only
//! The grant record with real keys (ADR 0021 section 2.5). The end-to-end path
//! through real libsignal sessions is in `tests/it/write_grant.rs`.

use super::*;
use crate::mailbox_key::MailboxKey;
use crate::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use crate::test_support::{assert_wiped_on_drop, assert_zeroize_on_drop};

fn write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate_for_tests().expect("write key")
}

fn network(bytes: &[u8]) -> NetworkId {
    NetworkId::new(bytes.to_vec()).expect("network id")
}

fn id(seed: u8) -> MailboxId {
    MailboxId::new([seed; 32])
}

/// The node of the grants of these tests: the length rule is the type's, the
/// canonical form of an address is the session layer's.
fn node() -> GrantNode {
    GrantNode::new(b"node-a").expect("node")
}

fn written(grant: &WriteGrant) -> Vec<u8> {
    let mut payload = SecretPayload::with_capacity(MAX_WRITE_GRANT_LEN + 10).expect("payload");
    grant.append_to(&mut payload).expect("fits");
    payload.plaintext_for_tests().to_vec()
}

fn key_bytes(key: &MailboxWriteKey) -> Vec<u8> {
    key.scalar().expose().to_vec()
}

fn received_bytes(key: &ReceivedWriteKey) -> Vec<u8> {
    key.scalar().expose().to_vec()
}

fn written_received(grant: &ReceivedWriteGrant) -> Vec<u8> {
    let mut payload = SecretPayload::with_capacity(MAX_WRITE_GRANT_LEN + 10).expect("payload");
    grant.append_to(&mut payload).expect("fits");
    payload.plaintext_for_tests().to_vec()
}

/// The grant as the grantee holds it: read back from the record of the owner.
fn as_received(grant: &WriteGrant) -> ReceivedWriteGrant {
    WriteGrant::parse(&written(grant)).expect("parses")
}

#[test]
fn the_record_is_version_network_mailbox_key_registration_version_and_node() {
    let key = write_key();
    let grant = WriteGrant::new(
        network(b"public"),
        id(7),
        &key,
        0x0102_0304_0506_0708,
        node(),
    );
    let record = written(&grant);
    assert_eq!(record.len(), grant.encoded_len());
    assert_eq!(record.len(), 1 + 1 + 6 + 32 + 32 + 8 + 1 + 6);
    assert_eq!(record[0], 1);
    assert_eq!(record[1], 6);
    assert_eq!(&record[2..8], b"public");
    assert_eq!(record[8..40], [7; 32]);
    assert_eq!(record[40..72], *key_bytes(&key));
    assert_eq!(record[72..80], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(record[80], 6);
    assert_eq!(&record[81..], b"node-a");
}

#[test]
fn the_longest_record_is_585_bytes() {
    let longest = GrantNode::new(&[b'a'; 255]).expect("node");
    let grant = WriteGrant::new(network(&[b'n'; 255]), id(1), &write_key(), 1, longest);
    assert_eq!(grant.encoded_len(), 585);
    assert_eq!(written(&grant).len(), 585);
    assert_eq!(MAX_WRITE_GRANT_LEN, 585);
}

#[test]
fn a_node_is_one_to_255_bytes() {
    assert_eq!(GrantNode::new(&[]).err(), Some(WriteGrantError::EmptyNode));
    assert!(GrantNode::new(&[1]).is_ok());
    assert!(GrantNode::new(&[1; MAX_GRANT_NODE_LEN]).is_ok());
    assert_eq!(
        GrantNode::new(&[1; MAX_GRANT_NODE_LEN + 1]).err(),
        Some(WriteGrantError::NodeTooLong)
    );
}

#[test]
fn a_node_shows_only_its_length_in_debug() {
    let shown = format!("{:?}", GrantNode::new(b"secret-address").expect("node"));
    assert!(shown.contains("14"), "the length: {shown}");
    assert!(!shown.contains("secret"), "no address byte: {shown}");
}

#[test]
fn a_record_parses_back_to_the_same_grant() {
    let key = write_key();
    let grant = WriteGrant::new(network(b"family"), id(3), &key, 9, node());
    let parsed = WriteGrant::parse(&written(&grant)).expect("parses");
    assert_eq!(parsed.network_id(), &network(b"family"));
    assert_eq!(parsed.mailbox_id(), &id(3));
    assert_eq!(parsed.registration_version(), 9);
    assert_eq!(parsed.node(), &node());
    assert_eq!(received_bytes(parsed.write_key()), key_bytes(&key));
    assert_eq!(
        parsed.write_key().public_key(),
        key.public_key(),
        "the same public half"
    );
}

#[test]
fn the_grant_holds_its_own_copy_of_the_key() {
    let key = write_key();
    let grant = WriteGrant::new(network(b"public"), id(3), &key, 1, node());
    assert_eq!(key_bytes(&grant.write_key), key_bytes(&key));
    assert_ne!(
        grant.write_key.scalar().expose().as_ptr(),
        key.scalar().expose().as_ptr()
    );
}

/// The grant of a received key, built from its typed parts,
/// carries it on: the same record comes out as went in.
#[test]
fn a_received_grant_built_from_typed_parts_writes_the_record_it_was_read_from() {
    let record = written(&WriteGrant::new(
        network(b"family"),
        id(3),
        &write_key(),
        9,
        node(),
    ));
    let ReceivedWriteGrant {
        network_id,
        mailbox_id,
        write_key,
        registration_version,
        node,
    } = WriteGrant::parse(&record).expect("parses");
    let carried = ReceivedWriteGrant::new(
        network_id,
        mailbox_id,
        write_key,
        registration_version,
        node,
    );
    assert_eq!(carried.encoded_len(), record.len());
    assert_eq!(written_received(&carried), record);
}

/// The received grant takes the key it is given: the locked block of the private
/// key moves into the grant and no second block is filled, so a holder of
/// received grants keeps one copy of each key. A constructor that copies the key into a new
/// block fails here.
#[test]
fn a_received_grant_takes_the_key_block_it_is_given() {
    let record = written(&WriteGrant::new(
        network(b"family"),
        id(3),
        &write_key(),
        9,
        node(),
    ));
    let ReceivedWriteGrant {
        network_id,
        mailbox_id,
        write_key,
        registration_version,
        node,
    } = WriteGrant::parse(&record).expect("parses");
    let bytes = received_bytes(&write_key);
    let block = write_key.scalar().expose().as_ptr();

    let carried = ReceivedWriteGrant::new(
        network_id,
        mailbox_id,
        write_key,
        registration_version,
        node,
    );

    assert_eq!(carried.write_key.scalar().expose().as_ptr(), block);
    assert_eq!(received_bytes(&carried.write_key), bytes);
}

#[test]
fn the_records_of_both_kinds_of_grant_have_the_same_layout() {
    // Any 32 bytes are a key of a record: the reader takes the granter's word.
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[7; 32]);
    record.extend_from_slice(&[0x42; 32]);
    record.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    record.extend_from_slice(&[6]);
    record.extend_from_slice(b"node-a");
    let parsed = WriteGrant::parse(&record).expect("parses");
    assert_eq!(parsed.network_id(), &network(b"public"));
    assert_eq!(parsed.mailbox_id(), &id(7));
    assert_eq!(parsed.registration_version(), 0x0102_0304_0506_0708);
    assert_eq!(parsed.node(), &node());
    assert_eq!(received_bytes(parsed.write_key()), [0x42; 32]);
    assert_eq!(written_received(&parsed), record);
}

#[test]
fn a_prefix_parse_reports_how_many_bytes_the_record_took() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, node());
    let mut payload = written(&grant);
    let record_len = payload.len();
    payload.extend_from_slice(&[0xee; 20]);
    let (_, consumed) = WriteGrant::parse_prefix(&payload).expect("parses");
    assert_eq!(consumed, record_len);
}

#[test]
fn an_exact_parse_refuses_bytes_after_the_record() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, node());
    let mut record = written(&grant);
    record.push(0);
    assert_eq!(
        WriteGrant::parse(&record).err(),
        Some(WriteGrantError::TrailingBytes)
    );
}

#[test]
fn a_record_cut_at_any_length_is_truncated() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, node());
    let record = written(&grant);
    for length in 0..record.len() {
        assert_eq!(
            WriteGrant::parse_prefix(&record[..length]).err(),
            Some(WriteGrantError::Truncated),
            "{length} bytes"
        );
    }
}

#[test]
fn an_unknown_version_byte_is_refused() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, node());
    for version in [0_u8, 2, 255] {
        let mut record = written(&grant);
        record[0] = version;
        assert_eq!(
            WriteGrant::parse(&record).err(),
            Some(WriteGrantError::UnsupportedVersion),
            "version {version}"
        );
    }
}

#[test]
fn an_empty_network_id_is_refused() {
    let grant = WriteGrant::new(network(b"x"), id(3), &write_key(), 1, node());
    let record = written(&grant);
    // Version, length 0, then the rest of the fields.
    let mut empty = vec![1, 0];
    empty.extend_from_slice(&record[3..]);
    assert_eq!(
        WriteGrant::parse(&empty).err(),
        Some(WriteGrantError::EmptyNetworkId)
    );
}

#[test]
fn an_empty_node_is_refused() {
    let record = written(&WriteGrant::new(
        network(b"public"),
        id(3),
        &write_key(),
        1,
        node(),
    ));
    // The node length byte sits 6 bytes from the end: set it to 0 and drop the node.
    let mut empty = record[..record.len() - 7].to_vec();
    empty.push(0);
    assert_eq!(
        WriteGrant::parse(&empty).err(),
        Some(WriteGrantError::EmptyNode)
    );
}

#[test]
fn a_node_longer_than_its_length_byte_says_is_trailing_and_a_shorter_one_is_truncated() {
    let record = written(&WriteGrant::new(
        network(b"public"),
        id(3),
        &write_key(),
        1,
        node(),
    ));
    let mut longer = record.clone();
    longer.push(0);
    assert_eq!(
        WriteGrant::parse(&longer).err(),
        Some(WriteGrantError::TrailingBytes)
    );
    assert_eq!(
        WriteGrant::parse(&record[..record.len() - 1]).err(),
        Some(WriteGrantError::Truncated)
    );
}

#[test]
fn a_node_of_255_bytes_round_trips_and_its_length_byte_is_the_only_cap() {
    let long = GrantNode::new(&[b'z'; 255]).expect("node");
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, long.clone());
    let parsed = WriteGrant::parse(&written(&grant)).expect("parses");
    assert_eq!(parsed.node(), &long);
}

#[test]
fn a_record_that_does_not_fit_the_payload_is_refused_and_writes_nothing() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, node());
    let mut payload = SecretPayload::with_capacity(grant.encoded_len() - 1).expect("payload");
    assert_eq!(grant.append_to(&mut payload), Err(SecretPayloadError::Full));
    assert!(payload.is_empty());
}

#[test]
fn a_received_record_that_does_not_fit_the_payload_is_refused_and_writes_nothing() {
    let parsed = as_received(&WriteGrant::new(
        network(b"public"),
        id(3),
        &write_key(),
        1,
        node(),
    ));
    let mut payload = SecretPayload::with_capacity(parsed.encoded_len() - 1).expect("payload");
    assert_eq!(
        parsed.append_to(&mut payload),
        Err(SecretPayloadError::Full)
    );
    assert!(payload.is_empty());
}

/// The hand-written `impl ZeroizeOnDrop for WriteGrant` holds because every
/// secret field wipes itself. The destructure names every field with no `..`,
/// so a field added to `WriteGrant` fails to compile here until it is classed:
/// a secret field goes through `assert_wiped_on_drop`, a public field is bound
/// to its public type. A public field whose type changes fails as well.
#[test]
fn every_secret_field_of_a_grant_wipes_itself_on_drop() {
    let key = write_key();
    let WriteGrant {
        network_id,
        mailbox_id,
        write_key,
        registration_version,
        node,
    } = WriteGrant::new(network(b"public"), id(3), &key, 9, node());
    assert_wiped_on_drop(&write_key);
    let _: (NetworkId, MailboxId, u64, GrantNode) =
        (network_id, mailbox_id, registration_version, node);
    assert_eq!(
        key_bytes(&write_key),
        key_bytes(&key),
        "the secret field is the key"
    );
}

/// The received grant holds the zeroizing key type itself.
/// The destructure names every field with no `..`, as for `WriteGrant` above.
#[test]
fn every_secret_field_of_a_received_grant_wipes_itself_on_drop() {
    let key = write_key();
    let ReceivedWriteGrant {
        network_id,
        mailbox_id,
        write_key,
        registration_version,
        node,
    } = as_received(&WriteGrant::new(network(b"public"), id(3), &key, 9, node()));
    assert_wiped_on_drop(&write_key);
    let _: (NetworkId, MailboxId, u64, GrantNode) =
        (network_id, mailbox_id, registration_version, node);
    assert_eq!(
        received_bytes(&write_key),
        key_bytes(&key),
        "the secret field is the key"
    );
}

#[test]
fn a_grant_type_is_zeroize_on_drop() {
    assert_zeroize_on_drop::<WriteGrant>();
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
}

#[test]
fn a_record_that_fills_the_payload_to_the_byte_is_written() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1, node());
    let mut payload = SecretPayload::with_capacity(grant.encoded_len()).expect("payload");
    assert_eq!(grant.append_to(&mut payload), Ok(()));
    assert_eq!(payload.remaining(), 0);
}

fn registration(
    mailbox_key: &MailboxKey,
    version: u64,
    write_key: &MailboxWriteKey,
) -> MailboxRegistration {
    MailboxRegistration::sign(
        mailbox_key,
        version,
        &write_key.public_key().expect("public key"),
    )
    .expect("record")
}

#[test]
fn a_grant_matches_the_registration_of_its_mailbox_version_and_key() {
    let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
    let key = write_key();
    let record = registration(&mailbox_key, 4, &key);
    let grant = as_received(&WriteGrant::new(
        network(b"public"),
        record.mailbox_id(),
        &key,
        4,
        node(),
    ));
    assert_eq!(grant.check_registration(&record), Ok(()));
}

#[test]
fn a_grant_for_another_mailbox_version_or_key_does_not_match() {
    let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
    let key = write_key();
    let record = registration(&mailbox_key, 4, &key);
    let other_mailbox = as_received(&WriteGrant::new(network(b"public"), id(9), &key, 4, node()));
    assert_eq!(
        other_mailbox.check_registration(&record),
        Err(WriteGrantError::WrongMailbox)
    );
    let other_version = as_received(&WriteGrant::new(
        network(b"public"),
        record.mailbox_id(),
        &key,
        5,
        node(),
    ));
    assert_eq!(
        other_version.check_registration(&record),
        Err(WriteGrantError::WrongVersion)
    );
    let other_key = as_received(&WriteGrant::new(
        network(b"public"),
        record.mailbox_id(),
        &write_key(),
        4,
        node(),
    ));
    assert_eq!(
        other_key.check_registration(&record),
        Err(WriteGrantError::WrongWriteKey)
    );
}

#[test]
fn a_parsed_grant_signs_a_put_the_registered_key_accepts() {
    let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
    let key = write_key();
    let record = registration(&mailbox_key, 1, &key);
    let grant = WriteGrant::new(network(b"public"), record.mailbox_id(), &key, 1, node());
    let parsed = WriteGrant::parse(&written(&grant)).expect("parses");
    let proof =
        MailboxWriteProof::sign(parsed.write_key(), parsed.mailbox_id(), 5, b"blob").expect("sign");
    assert_eq!(
        proof.verify(
            record.write_public_key(),
            &record.mailbox_id(),
            &BlobDigest::of(b"blob")
        ),
        Ok(())
    );
}

#[test]
fn every_error_has_a_message() {
    for error in [
        WriteGrantError::Truncated,
        WriteGrantError::TrailingBytes,
        WriteGrantError::UnsupportedVersion,
        WriteGrantError::EmptyNetworkId,
        WriteGrantError::EmptyNode,
        WriteGrantError::NodeTooLong,
        WriteGrantError::WrongMailbox,
        WriteGrantError::WrongVersion,
        WriteGrantError::WrongWriteKey,
        WriteGrantError::Internal,
    ] {
        assert_ne!(error.to_string(), "");
    }
}
