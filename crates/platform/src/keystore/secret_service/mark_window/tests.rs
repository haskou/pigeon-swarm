// SPDX-License-Identifier: AGPL-3.0-only
//! The pure holder tests of the mark window (card PS-1071, holder SL-HOLD-PS1071 P1
//! to P5), written before the code against the signatures of the owner's note
//! `SIGNATURES PS-1071`: [`MarkReply::new`], [`verdict_of_the_window`],
//! [`takes_the_closing_read`] and `item_ops::secret_value_of`.

use zbus::{Message, OwnedObjectPath};
use zeroize::ZeroizeOnDrop;

use super::super::classify::BusFailure;
use super::super::item_ops::secret_value_of;
use super::{MarkReply, takes_the_closing_read, verdict_of_the_window};
use crate::keystore::{FactorSourceError, KeyLossReason, Removal, T1Value, TemporaryReason};

const STORE_LOCKED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::StoreLocked));
const UNCLASSIFIED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::Unclassified));

fn item(number: u32) -> OwnedObjectPath {
    OwnedObjectPath::try_from(format!(
        "/org/freedesktop/secrets/collection/login/{number}"
    ))
    .expect("a valid object path")
}

/// The reply of an exact mark search with the items numbered `unlocked` and
/// `locked`, in the order given.
fn reply(unlocked: &[u32], locked: &[u32]) -> MarkReply {
    MarkReply::new(
        unlocked.iter().copied().map(item).collect(),
        locked.iter().copied().map(item).collect(),
    )
}

/// Holder P1 (H2; killer K4, the verdict inverted): the same reply at both ends
/// passes, whatever order each list comes in.
#[test]
fn the_mark_states_of_both_ends_must_be_equal() {
    let rows = [
        (
            "the mark here at both ends",
            reply(&[1], &[]),
            reply(&[1], &[]),
        ),
        ("no mark at either end", reply(&[], &[]), reply(&[], &[])),
        (
            "two marks, another order",
            reply(&[1, 2], &[]),
            reply(&[2, 1], &[]),
        ),
        (
            "locked marks beside, another order",
            reply(&[1], &[3, 4]),
            reply(&[1], &[4, 3]),
        ),
    ];
    for (row, opening, closing) in rows {
        assert_eq!(verdict_of_the_window(&opening, &closing), Ok(()), "{row}");
    }
}

/// Holder P2 (H2; killers K4, the verdict always passes, K5, the unlocked half of
/// the compare dropped, and K6, the locked half dropped): any change of the reply
/// between the two ends is `Unclassified`. "other unlocked path" and "extra locked
/// path" each differ in one list only; "other unlocked path" and "a locked path
/// replaced" keep both lengths, so a compare of the counts alone passes them.
#[test]
fn a_mark_reply_that_changes_inside_an_operation_is_unclassified() {
    let rows = [
        ("here, then none", reply(&[1], &[]), reply(&[], &[])),
        ("none, then here", reply(&[], &[]), reply(&[1], &[])),
        ("other unlocked path", reply(&[1], &[]), reply(&[2], &[])),
        ("extra locked path", reply(&[1], &[]), reply(&[1], &[3])),
        (
            "a locked path replaced",
            reply(&[1], &[3]),
            reply(&[1], &[4]),
        ),
    ];
    for (row, opening, closing) in rows {
        assert_eq!(
            verdict_of_the_window(&opening, &closing),
            Err(UNCLASSIFIED),
            "{row}"
        );
    }
}

/// Holder P3 (H3; killer K7, the locked check after the compare or dropped): a reply
/// with no unlocked and at least one locked mark, at either end, is `StoreLocked`,
/// before any mismatch; a mark unlocked at both ends is not, even beside a locked one.
#[test]
fn a_mark_only_in_the_locked_list_at_either_end_is_store_locked() {
    let rows = [
        (
            "locked at the opening, then here",
            reply(&[], &[1]),
            reply(&[1], &[]),
        ),
        (
            "here, then locked at the closing",
            reply(&[1], &[]),
            reply(&[], &[1]),
        ),
        ("locked at both ends", reply(&[], &[1]), reply(&[], &[1])),
        (
            "locked at the opening, then none",
            reply(&[], &[1]),
            reply(&[], &[]),
        ),
        (
            "none, then locked at the closing",
            reply(&[], &[]),
            reply(&[], &[1]),
        ),
    ];
    for (row, opening, closing) in rows {
        assert_eq!(
            verdict_of_the_window(&opening, &closing),
            Err(STORE_LOCKED),
            "{row}"
        );
    }
    assert_eq!(
        verdict_of_the_window(&reply(&[1], &[2]), &reply(&[1], &[2])),
        Ok(()),
        "a mark here beside a locked one"
    );
}

/// Holder P4 (H2; killer K9, the gate of the closing read flipped): the closing mark
/// read runs after an answer that returns or retires something, `Ok` and `KeyLost`,
/// and after no other: every other answer already retires nothing and writes
/// nothing.
#[test]
fn only_an_answer_that_retires_or_returns_takes_the_closing_read() {
    assert!(takes_the_closing_read(&Ok::<(), BusFailure>(())));
    assert!(takes_the_closing_read(&Ok::<usize, BusFailure>(
        T1Value::LEN
    )));
    for removal in [
        Removal::Deleted,
        Removal::AbsentFinal,
        Removal::AbsentPending,
    ] {
        assert!(
            takes_the_closing_read(&Ok::<Removal, BusFailure>(removal)),
            "{removal:?}"
        );
    }
    for reason in [KeyLossReason::KeyMissing, KeyLossReason::KeyRejected] {
        let key_lost = BusFailure::Answered(FactorSourceError::KeyLost(reason));
        assert!(
            takes_the_closing_read(&Err::<(), BusFailure>(key_lost)),
            "{reason:?}"
        );
    }
    let mut no_closing_read = vec![
        BusFailure::NoBus,
        BusFailure::Stalled,
        BusFailure::Named("org.freedesktop.DBus.Error.UnknownMethod".to_owned()),
        BusFailure::OwnerLeft,
        BusFailure::PeerUncheckable,
        BusFailure::Unclassified,
    ];
    for reason in [
        TemporaryReason::StoreLocked,
        TemporaryReason::Busy,
        TemporaryReason::PermissionDenied,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::WrongAdapter,
        TemporaryReason::AdapterFault,
        TemporaryReason::Unclassified,
    ] {
        no_closing_read.push(BusFailure::Answered(FactorSourceError::Temporary(reason)));
    }
    for failure in no_closing_read {
        assert!(
            !takes_the_closing_read(&Err::<(), BusFailure>(failure.clone())),
            "{failure:?}"
        );
    }
}

/// Compiles only when `parse` hands its value over in a type that zeroizes on drop:
/// the bound is on the return type of the real function, no marker impl.
fn returns_a_value_that_zeroizes_on_drop<Value: ZeroizeOnDrop>(
    _parse: fn(&Message) -> Result<Value, BusFailure>,
) {
}

/// Holder P5 (c5, ADR 0008 section 2.3 rule 7 (a)): the value of a `GetSecret` reply
/// leaves the real parse function in a type that zeroizes on drop (`Vec<u8>` does
/// not), so a value read before a closing mark read that disagrees is zeroized where
/// it is dropped; the function returns the exact bytes of the reply.
#[test]
fn a_value_read_before_a_disagreeing_end_read_is_dropped_in_its_zeroizing_type() {
    returns_a_value_that_zeroizes_on_drop(secret_value_of);
    let value: Vec<u8> = (0_u8..32).map(|byte| byte.wrapping_mul(37)).collect();
    let call = Message::method_call("/org/freedesktop/secrets/collection/login/2", "GetSecret")
        .destination(":1.2")
        .build(&())
        .expect("a valid message");
    let session =
        OwnedObjectPath::try_from("/org/freedesktop/secrets/session/s1").expect("a valid path");
    let reply = Message::method_return(&call.header())
        .build(&(
            session,
            Vec::<u8>::new(),
            value.clone(),
            "application/octet-stream",
        ))
        .expect("a valid reply");

    let parsed = secret_value_of(&reply).expect("a well-formed reply");

    assert_eq!(parsed.as_slice(), value.as_slice());
}
