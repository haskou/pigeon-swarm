// SPDX-License-Identifier: AGPL-3.0-only
//! Who may write records into a private network: nobody with a first document, and
//! an account that the owner of the node brought in, which holds a place (ADR 0038
//! section 2.2).

use pigeon_proto::directory::{
    DirectoryResponse, ErrorCode, HandleIndexKind, HandlePublishOutcome, HandleRefusedStep,
    RecordKind,
};

use super::support::{ONE, answer, filling_directory, id, node, publish, username};
use crate::common::records::Account;

#[test]
fn a_private_network_takes_records_only_of_an_account_that_was_brought_in() {
    let node = node();
    let networks = node.networks.as_ref().unwrap();
    let one = networks.served(&id(ONE)).unwrap().directory();
    let member = Account::alice();
    let filling = filling_directory(&node, ONE);
    let brought_in = publish(RecordKind::IdentityDoc, member.doc(1, &[ONE]));
    assert_eq!(
        answer(&filling, brought_in),
        DirectoryResponse::PublishRecord { version: 1 }
    );

    for (request, stored) in [
        (
            publish(RecordKind::IdentityDoc, member.doc(2, &[ONE])),
            DirectoryResponse::PublishRecord { version: 2 },
        ),
        (
            username(&member, ONE, HandleIndexKind::FullHandle),
            DirectoryResponse::PublishHandle(HandlePublishOutcome::Stored { version: 1 }),
        ),
    ] {
        assert_eq!(answer(one, request), stored);
    }

    let stranger = Account::bob();
    for (request, refused) in [
        (
            publish(RecordKind::IdentityDoc, stranger.doc(1, &[ONE])),
            DirectoryResponse::error(ErrorCode::RegistrationClosed),
        ),
        (
            username(&stranger, ONE, HandleIndexKind::FullHandle),
            DirectoryResponse::PublishHandle(HandlePublishOutcome::Refused(
                HandleRefusedStep::NotAdmitted,
            )),
        ),
    ] {
        assert_eq!(answer(one, request), refused);
    }
}
