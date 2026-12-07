// SPDX-License-Identifier: AGPL-3.0-only
//! The stored layout of a received grant and the record names (documented in
//! [`super`]). Decoding checks the format byte, the exact length and the
//! canonical form of the write public key before anything is opened.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_crypto::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::{MAILBOX_ID_BYTES, MailboxId};

use super::{SenderAccountId, SenderDeviceAddress};
use crate::database::range_of_prefix;
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{PUBLIC_LEN, SEALED_LEN, VERSION_LEN, network_from_hex, network_hex};

/// The only format byte a grant record writes and reads (ADR 0012 V20). A record of format
/// 1 holds a received key sealed under the label of an own write key: it is refused at
/// decode, before any AEAD. Pre-release: no such record exists to migrate.
const GRANT_FORMAT: u8 = 2;
/// The prefix of a grant record name; the sender address, a dot and the
/// network id in hex follow.
pub(super) const GRANT_PREFIX: &str = "grant.v1.";
/// The character that ends the sender address in a record name.
const END_OF_SENDER: char = '.';
/// Length of a grant record: format, mailbox id, version, the public half, the
/// sealed received key.
const GRANT_RECORD_LEN: usize = 1 + MAILBOX_ID_BYTES + VERSION_LEN + PUBLIC_LEN + SEALED_LEN;

/// The name of the record of the grant from `sender` for `network`.
pub(super) fn grant_name(sender: &SenderDeviceAddress, network: &NetworkId) -> String {
    sender_prefix(sender) + &network_hex(network)
}

/// The names of every grant of `sender`, in every network: from the first,
/// `grant.v1.<address>.`, up to and without the end, `grant.v1.<address>/`.
/// The dot ends the address, so no grant of another sender, whose address
/// differs in some digit, sorts inside the range.
pub(super) fn sender_range(sender: &SenderDeviceAddress) -> (String, String) {
    range_of_prefix(&sender_prefix(sender))
}

/// The start of the name of every grant of every device of one account, in every network:
/// `grant.v1.<account hex>.`. The dot ends the account, so no name of an account whose hex shares
/// this one's digits starts with it.
pub(super) fn account_prefix(account: &SenderAccountId) -> String {
    format!("{GRANT_PREFIX}{}{END_OF_SENDER}", hex::encode(&account.0))
}

/// The names of every grant of every device of one account, in every network: from
/// [`account_prefix`] up to and without the end.
pub(super) fn account_range(account_id: &AccountId) -> (String, String) {
    range_of_prefix(&account_prefix(&SenderAccountId(*account_id.as_bytes())))
}

/// The prefix, the address of `sender` and the dot: the part of a record name
/// up to the network.
fn sender_prefix(sender: &SenderDeviceAddress) -> String {
    format!("{GRANT_PREFIX}{}{END_OF_SENDER}", sender.as_str())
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
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = RecordWriter::new(GRANT_FORMAT);
        out.put(self.mailbox_id.as_bytes());
        out.put_u64(self.version);
        out.put(&self.write_public.serialize());
        out.put(&self.sealed.to_bytes());
        out.finish()
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader =
            RecordReader::open_exact(record, GRANT_FORMAT, GRANT_RECORD_LEN).map_err(layout)?;
        let mailbox_id = MailboxId::new(reader.array::<MAILBOX_ID_BYTES>().map_err(layout)?);
        let version = reader.u64().map_err(layout)?;
        let write_public =
            MailboxWritePublicKey::from_serialized(reader.take(PUBLIC_LEN).map_err(layout)?)
                .map_err(|_| malformed())?;
        let sealed = WrappedReceivedWriteKey::from_bytes(reader.take(SEALED_LEN).map_err(layout)?)?;
        reader.finish().map_err(layout)?;
        Ok(Self {
            mailbox_id,
            version,
            write_public,
            sealed,
        })
    }
}

const fn malformed() -> StoreError {
    StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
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
