// SPDX-License-Identifier: AGPL-3.0-only
//! The one refusal of the reader that no slot of `node_keys` reaches: an `n`
//! that its kind does not allow (ADR 0031 section 5.2: the `pnet` key needs a
//! network id of 1 to 255 bytes). The two openers refuse a `pnet` file by its
//! kind first, so the rule is held here, on the private reader.

use pigeon_proto::identity_records::NetworkId;

use super::{Kind, Slot};
use crate::node_keys::{NodeInstance, NodeKeyFileError};

/// In a `pnet` slot of the public instance a header with `n = 0` is refused for
/// its `n`, before the network comparison and the length check; a `pnet`
/// header with `n = 1` in the slot of its network passes every structural check.
#[test]
fn a_pnet_header_needs_a_network_id_of_at_least_one_byte() {
    let public = NodeInstance::Public;
    let mut empty_id = vec![0x01, 0x03, 0x00];
    empty_id.resize(63, 0);
    assert_eq!(
        Slot::new(Kind::Pnet, &public).body_of(&empty_id).err(),
        Some(NodeKeyFileError::NetworkIdNotAllowed)
    );
    let private = NodeInstance::Private(NetworkId::new(vec![7]).expect("one byte"));
    let mut one_byte_id = vec![0x01, 0x03, 0x01, 0x07];
    one_byte_id.resize(64, 0);
    assert_eq!(
        Slot::new(Kind::Pnet, &private).body_of(&one_byte_id),
        Ok(&[0_u8; 60])
    );
}
