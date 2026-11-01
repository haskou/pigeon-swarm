// SPDX-License-Identifier: AGPL-3.0-only
//! The secret-holding fields of the pending-linking state are wiped holders
//! (ADR 0025 section 2.8.4; review SL-PS024 F6).

use zeroize::ZeroizeOnDrop;

use super::*;

/// Every field of `PendingLinking` is named below, with no `..`: a field added
/// later does not compile here until it is classified.
///
/// - `session`: libsignal session state, which libsignal does not wipe (ADR
///   0001 section 3, residual risk; it is dropped with the state).
/// - `reply`: a `ConfirmedReply`, whose grants are `ReceivedWriteGrant`s.
/// - `overflow`: `CarriedGrant`s, whose grant is a `WriteGrant` or a
///   `ReceivedWriteGrant`.
/// - the rest is public: account ids, a device id, public keys, a duration, a flag, a count.
#[test]
fn the_secret_fields_of_the_pending_linking_are_wiped_holders() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(PendingLinking) = |pending| {
        let PendingLinking {
            own_account: _,
            own_device: _,
            session: _,
            temporary_account: _,
            temporary_identity_key: _,
            temporary_device_key: _,
            sent_at: _,
            safety_number_confirmed: _,
            reply: _,
            overflow: _,
            total_grants: _,
        } = pending;
    };
    const _: fn(PendingLinking) -> Option<ConfirmedReply> = |pending| pending.reply;
    const _: fn(PendingLinking) -> Vec<CarriedGrant> = |pending| pending.overflow;
    assert_zeroize_on_drop::<pigeon_crypto::write_grant::WriteGrant>();
    assert_zeroize_on_drop::<pigeon_crypto::write_grant::ReceivedWriteGrant>();
}

#[test]
fn the_deadline_is_over_exactly_ten_minutes_after_the_send() {
    let deadline = Deadline {
        sent_at: Duration::from_secs(100),
    };
    let sent = Duration::from_secs(100);
    assert_eq!(deadline.remaining_at(sent), Some(PENDING_LINKING_TIMEOUT));
    assert_eq!(
        deadline.remaining_at(
            (sent + PENDING_LINKING_TIMEOUT)
                .checked_sub(Duration::from_nanos(1))
                .expect("after the send")
        ),
        Some(Duration::from_nanos(1))
    );
    assert_eq!(deadline.remaining_at(sent + PENDING_LINKING_TIMEOUT), None);
    assert_eq!(
        deadline.remaining_at(sent + PENDING_LINKING_TIMEOUT + Duration::from_hours(24)),
        None,
        "a clock that jumped far past the deadline (a suspend) is over"
    );
}

#[test]
fn a_reading_before_the_send_is_not_yet_over() {
    let deadline = Deadline {
        sent_at: Duration::from_secs(100),
    };
    assert_eq!(
        deadline.remaining_at(Duration::from_secs(1)),
        Some(PENDING_LINKING_TIMEOUT)
    );
}
