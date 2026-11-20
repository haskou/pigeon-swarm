// SPDX-License-Identifier: AGPL-3.0-only
//! The stored layout of a received grant and the record names (documented in
//! [`super`]). Decoding checks the format byte, the exact length and the
//! canonical form of the write public key before anything is opened.

use pigeon_crypto::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::{MAILBOX_ID_BYTES, MailboxId};

use super::SenderDeviceAddress;
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{PUBLIC_LEN, SEALED_LEN, VERSION_LEN, network_from_hex, network_hex};

/// The only format byte a grant record writes and reads (ADR 0012 V20, card
/// PS-864). A record of format 1 holds a received key sealed under the label of
/// an own write key: it is refused at decode, before any AEAD. Pre-release: no
/// such record exists to migrate.
const GRANT_FORMAT: u8 = 2;
/// The prefix of a grant record name; the sender address, a dot and the
/// network id in hex follow.
pub(super) const GRANT_PREFIX: &str = "grant.v1.";
/// The character that ends the sender address in a record name.
const END_OF_SENDER: char = '.';
/// The character right after [`END_OF_SENDER`] in byte order: the first name
/// after every grant of one sender has it in its place.
const END_OF_SENDER_RANGE: char = '/';
/// Where the version starts: after the format byte and the mailbox id.
const VERSION_OFFSET: usize = 1 + MAILBOX_ID_BYTES;
/// Where the public half starts.
const PUBLIC_OFFSET: usize = VERSION_OFFSET + VERSION_LEN;
/// Length of a grant record: format, mailbox id, version, the public half, the
/// sealed received key.
const GRANT_RECORD_LEN: usize = PUBLIC_OFFSET + PUBLIC_LEN + SEALED_LEN;

/// The name of the record of the grant from `sender` for `network`.
pub(super) fn grant_name(sender: &SenderDeviceAddress, network: &NetworkId) -> String {
    sender_part(sender, END_OF_SENDER) + &network_hex(network)
}

/// The names of every grant of `sender`, in every network: from the first,
/// `grant.v1.<address>.`, up to and without the end, `grant.v1.<address>/`.
/// The dot ends the address, so no grant of another sender, whose address
/// differs in some digit, sorts inside the range.
pub(super) fn sender_range(sender: &SenderDeviceAddress) -> (String, String) {
    (
        sender_part(sender, END_OF_SENDER),
        sender_part(sender, END_OF_SENDER_RANGE),
    )
}

/// The prefix, the address of `sender` and `end`: the part of a record name up
/// to the network.
fn sender_part(sender: &SenderDeviceAddress, end: char) -> String {
    format!("{GRANT_PREFIX}{}{end}", sender.as_str())
}

/// The sender and network a grant record name stands for.
pub(super) fn name_parts(name: &str) -> Result<(SenderDeviceAddress, NetworkId), StoreError> {
    let rest = name
        .strip_prefix(GRANT_PREFIX)
        .ok_or(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
    let (address, network) = rest
        .get(..SenderDeviceAddress::LEN)
        .zip(rest.get(SenderDeviceAddress::LEN..))
        .ok_or(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
    let network = network
        .strip_prefix(END_OF_SENDER)
        .and_then(network_from_hex)
        .ok_or(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
    let sender = SenderDeviceAddress::parse(address)
        .map_err(|_| StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
    Ok((sender, network))
}

/// The value of a grant record.
pub(super) struct GrantRecord {
    pub(super) mailbox_id: MailboxId,
    pub(super) version: u64,
    pub(super) write_public: MailboxWritePublicKey,
    pub(super) sealed: WrappedReceivedWriteKey,
}

impl GrantRecord {
    pub(super) fn encode(&self) -> [u8; GRANT_RECORD_LEN] {
        let mut out = [0_u8; GRANT_RECORD_LEN];
        out[0] = GRANT_FORMAT;
        out[1..VERSION_OFFSET].copy_from_slice(self.mailbox_id.as_bytes());
        out[VERSION_OFFSET..PUBLIC_OFFSET].copy_from_slice(&self.version.to_be_bytes());
        out[PUBLIC_OFFSET..PUBLIC_OFFSET + PUBLIC_LEN]
            .copy_from_slice(&self.write_public.serialize());
        out[PUBLIC_OFFSET + PUBLIC_LEN..].copy_from_slice(&self.sealed.to_bytes());
        out
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let record: &[u8; GRANT_RECORD_LEN] = record
            .try_into()
            .map_err(|_| StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
        if record[0] != GRANT_FORMAT {
            return Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed));
        }
        let mailbox_id = MailboxId::from_slice(&record[1..VERSION_OFFSET])
            .map_err(|_| StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
        let version = u64::from_be_bytes(
            record[VERSION_OFFSET..PUBLIC_OFFSET]
                .try_into()
                .map_err(|_| StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?,
        );
        let write_public = MailboxWritePublicKey::from_serialized(
            &record[PUBLIC_OFFSET..PUBLIC_OFFSET + PUBLIC_LEN],
        )
        .map_err(|_| StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))?;
        let sealed = WrappedReceivedWriteKey::from_bytes(&record[PUBLIC_OFFSET + PUBLIC_LEN..])?;
        Ok(Self {
            mailbox_id,
            version,
            write_public,
            sealed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{SenderAccountId, SenderDeviceKeyHash};
    use super::*;

    /// The address of account `ab..ab` and device-key hash `01..01`.
    fn fixed_sender() -> SenderDeviceAddress {
        SenderDeviceAddress::from_parts(
            SenderAccountId([0xAB; 32]),
            SenderDeviceKeyHash([0x01; 32]),
        )
    }

    /// The frozen record name of [`fixed_sender`] for the network `public`.
    const FROZEN_NAME: &str = concat!(
        "grant.v1.",
        "abababababababababababababababababababababababababababababababab",
        ".",
        "0101010101010101010101010101010101010101010101010101010101010101",
        ".7075626c6963",
    );

    #[test]
    fn the_record_name_of_a_grant_is_the_frozen_layout() {
        let public = NetworkId::new(b"public".to_vec()).expect("network");

        assert_eq!(grant_name(&fixed_sender(), &public), FROZEN_NAME);
    }

    #[test]
    fn the_frozen_record_name_reads_back_as_its_sender_and_network() {
        let (sender, network) = name_parts(FROZEN_NAME).expect("a grant name");

        assert_eq!(sender, fixed_sender());
        assert_eq!(network.as_bytes(), b"public");
    }

    #[test]
    fn the_range_of_a_sender_runs_from_its_address_and_a_dot_to_its_address_and_a_slash() {
        assert_eq!(
            sender_range(&fixed_sender()),
            (
                concat!(
                    "grant.v1.",
                    "abababababababababababababababababababababababababababababababab",
                    ".",
                    "0101010101010101010101010101010101010101010101010101010101010101",
                    ".",
                )
                .to_owned(),
                concat!(
                    "grant.v1.",
                    "abababababababababababababababababababababababababababababababab",
                    ".",
                    "0101010101010101010101010101010101010101010101010101010101010101",
                    "/",
                )
                .to_owned(),
            )
        );
    }

    /// The frozen record of format 2 (ADR 0012 V20, AG9): a later release must
    /// still read these 135 bytes until the floor is raised. The mailbox id, the
    /// public half and the sealed key are the rows `mailbox-id`, `wk-public` and
    /// `received-record` of `crates/crypto/tests/vectors/mailbox_key_wrap.txt`,
    /// where the crypto crate opens that seal.
    const FROZEN_RECORD_HEX: &str = concat!(
        "02",
        "49130bffac80ce8daf380c3ac9d55abbcb20b441c52bc567e618b46cc9ffd036",
        "0000000000000007",
        "05675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f",
        "01c0c1c2c3c4c5c6c7c8c9cacb0af25b92e70a2d8c124c34d045b0ad63f13df0a3",
        "68d2201a01367ada89ccd74bfd5fc88e455637ca513e57f825517259",
    );

    fn bytes_of(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|pair| {
                let digits = std::str::from_utf8(pair).expect("ascii");
                u8::from_str_radix(digits, 16).expect("hex")
            })
            .collect()
    }

    #[test]
    fn the_frozen_format_2_record_decodes_to_its_fields_and_encodes_to_the_same_bytes() {
        let frozen = bytes_of(FROZEN_RECORD_HEX);
        assert_eq!(frozen.len(), 135);
        let record = GrantRecord::decode(&frozen).expect("a frozen record decodes");
        assert_eq!(record.mailbox_id.as_bytes().as_slice(), &frozen[1..33]);
        assert_eq!(record.version, 7);
        assert_eq!(record.write_public.serialize().as_slice(), &frozen[41..74]);
        assert_eq!(record.sealed.to_bytes().as_slice(), &frozen[74..]);
        assert_eq!(record.encode().as_slice(), frozen.as_slice());
    }

    #[test]
    fn the_frozen_record_under_format_1_is_refused_at_decode() {
        let mut frozen = bytes_of(FROZEN_RECORD_HEX);
        frozen[0] = 1;
        assert!(matches!(
            GrantRecord::decode(&frozen),
            Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
        ));
    }
}
