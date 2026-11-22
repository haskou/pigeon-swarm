// SPDX-License-Identifier: AGPL-3.0-only
//! The parser half of the harness (holder cases 1 to 7): the seeds, the frame decode the adapter's
//! socket reader makes, and oracle O1.
#![expect(
    clippy::expect_used,
    reason = "the helpers of a test stop it at the first broken expectation, like its asserts"
)]

use std::num::NonZeroU32;

use pigeon_fuzz::breach::Severity;
use pigeon_fuzz::frame::{self, PRIMARY_HEADER_LENGTH, SERIAL_MARKER};
use pigeon_fuzz::header_oracle::{self, HEADER_STRING_FIELDS, HeaderStringField};
use pigeon_fuzz::message_target::{self, endian_of_selector, selector_of};
use pigeon_fuzz::sasl::{self, SaslReading};
use pigeon_fuzz::sender_patch::with_sender;
use pigeon_fuzz::{reply_types, seeds};
use zbus::wire::Endian;
use zbus::{Message, ObjectPath, OwnedObjectPath, Variant};

fn every_seed_frame() -> Vec<(Endian, Vec<u8>)> {
    let mut frames = Vec::new();
    for endian in [Endian::Little, Endian::Big] {
        for message in seeds::reply_frames(endian).expect("the seeds build") {
            frames.push((endian, message.data().to_vec()));
        }
    }
    frames
}

#[test]
fn every_generated_seed_parses_in_both_byte_orders() {
    let frames = every_seed_frame();
    assert!(frames.len() >= 2 * 18, "{} seed frames", frames.len());
    for (endian, bytes) in frames {
        let message = frame::decode(&bytes, endian).expect("a seed parses");
        header_oracle::check_frame(&message).expect("a seed passes O1");
    }
    for seed in seeds::parser_seeds().expect("the seeds build") {
        let (selector, bytes) = seed.split_first().expect("a selector byte");
        frame::decode(bytes, endian_of_selector(*selector)).expect("a parser seed parses");
    }
}

#[test]
fn empty_or_cut_frames_are_refused_without_panic() {
    assert!(frame::decode(&[], Endian::Little).is_err());
    assert!(frame::split_frames(&[]).is_empty());
    for (endian, bytes) in every_seed_frame() {
        let header = bytes
            .first_chunk::<PRIMARY_HEADER_LENGTH>()
            .expect("a primary header");
        assert_eq!(frame::frame_length(header), Some(bytes.len()));
        let whole = frame::split_frames(&bytes);
        assert!(
            matches!(whole.as_slice(), [Ok(_)]),
            "a whole seed is one frame"
        );
        for length in 0..bytes.len() {
            let prefix = &bytes[..length];
            // The socket reader of the product waits for the length the header declares; a cut frame
            // never reaches the parser.
            assert!(frame::split_frames(prefix).is_empty(), "prefix {length}");
            // `zbus` 6.2.1 `from_bytes` does not check the body length (`frame.rs`, module doc): a
            // prefix it accepts still goes through O1, with no panic and no breach.
            if let Ok(message) = frame::decode(prefix, endian) {
                header_oracle::check_frame(&message).expect("a cut frame passes O1");
            }
        }
    }
}

#[test]
fn a_wrong_endian_byte_is_refused() {
    for (endian, bytes) in every_seed_frame() {
        let other = match endian {
            Endian::Little => Endian::Big,
            Endian::Big => Endian::Little,
        };
        assert!(frame::decode(&bytes, other).is_err());
    }
}

fn call_with_every_header_string() -> Message {
    let call = Message::method_call("/org/freedesktop/secrets", "Probe")
        .build(&())
        .expect("a call");
    Message::error(&call.header(), "org.freedesktop.DBus.Error.Failed")
        .sender(":1.7")
        .destination(":1.100")
        .reply_serial(NonZeroU32::new(SERIAL_MARKER))
        .build(&"detail")
        .expect("an error")
}

#[test]
fn each_header_string_field_reaches_the_checked_constructor() {
    let signal = Message::signal(
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
        "Probe",
    )
    .sender(":1.7")
    .destination(":1.100")
    .build(&())
    .expect("a signal");
    let in_signal = header_oracle::check_header_strings(&signal.header()).expect("O1 passes");
    let in_error = header_oracle::check_header_strings(&call_with_every_header_string().header())
        .expect("O1 passes");
    // path, interface, member, destination, sender in the signal; error name, destination, sender in
    // the error: every one of the six fields is counted at least once.
    assert_eq!(in_signal, 5);
    assert_eq!(in_error, 3);
    assert_eq!(HEADER_STRING_FIELDS.len(), 6);
}

#[test]
fn an_invalid_header_path_is_refused_by_the_decode() {
    // The builder does not check a path made unchecked; the frame carries `N/` where a path goes. The
    // built message is never read (`zbus` 6.2.1 panics on reading its header): only its bytes are.
    let invalid = Message::method_call(ObjectPath::from_static_str_unchecked("N/"), "Probe")
        .build(&())
        .expect("a call");
    assert!(frame::decode(invalid.data(), Endian::Little).is_err());
    let valid = Message::method_call("/N", "Probe")
        .build(&())
        .expect("a call");
    let reparsed = frame::decode(valid.data(), Endian::Little).expect("the same call with a path");
    assert_eq!(reparsed.header().path().map(ObjectPath::as_str), Some("/N"));
}

fn valid_text_of(field: HeaderStringField) -> &'static str {
    match field {
        HeaderStringField::Path => "/org/freedesktop/secrets",
        HeaderStringField::Interface => "org.freedesktop.Secret.Service",
        HeaderStringField::Member => "Probe",
        HeaderStringField::ErrorName => "org.freedesktop.DBus.Error.Failed",
        HeaderStringField::Destination => ":1.100",
        HeaderStringField::Sender => ":1.7",
    }
}

#[test]
#[should_panic(expected = "HIGH oracle O1")]
fn an_invalid_header_string_fails_the_oracle() {
    // No message of `zbus` 6.2.1 carries such a text (the decode refuses it, above), so the oracle is
    // proved on the text itself, field by field.
    for field in HeaderStringField::ALL {
        header_oracle::check_header_string(field, valid_text_of(field)).expect("a valid text");
        let breach = header_oracle::check_header_string(field, "N/").expect_err("`N/` is refused");
        assert_eq!(
            (breach.severity, breach.oracle),
            (Severity::High, "O1"),
            "{}",
            field.name()
        );
    }
    if let Err(breach) = header_oracle::check_header_string(HeaderStringField::Path, "N/") {
        breach.raise();
    }
}

#[test]
fn each_header_string_field_is_named_by_its_own_row() {
    let expected = [
        (HeaderStringField::Path, "path"),
        (HeaderStringField::Interface, "interface"),
        (HeaderStringField::Member, "member"),
        (HeaderStringField::ErrorName, "error name"),
        (HeaderStringField::Destination, "destination"),
        (HeaderStringField::Sender, "sender"),
    ];
    assert_eq!(
        HeaderStringField::ALL.map(HeaderStringField::name),
        HEADER_STRING_FIELDS
    );
    assert_eq!(HeaderStringField::ALL, expected.map(|(field, _)| field));
    for (field, name) in expected {
        assert_eq!(field.name(), name);
        let breach = header_oracle::check_header_string(field, "N/").expect_err("`N/` is refused");
        assert!(breach.detail.starts_with(name), "{}", breach.detail);
    }
}

fn input_of(endian: Endian, frames: &[&[u8]]) -> Vec<u8> {
    let mut input = vec![selector_of(endian)];
    for frame in frames {
        input.extend_from_slice(frame);
    }
    input
}

#[test]
fn the_reader_replay_checks_each_whole_frame_once() {
    for (endian, bytes) in every_seed_frame() {
        assert_eq!(
            message_target::run_through_reader(&input_of(endian, &[&bytes])),
            1
        );
        assert_eq!(
            message_target::run_through_reader(&input_of(endian, &[&bytes, &bytes])),
            2
        );
        let tail = &bytes[..PRIMARY_HEADER_LENGTH - 1];
        assert_eq!(
            message_target::run_through_reader(&input_of(endian, &[&bytes, tail])),
            1,
            "a short tail is no frame"
        );
    }
    assert_eq!(message_target::run_through_reader(&[]), 0);
}

#[test]
fn the_reader_replay_parses_no_cut_frame() {
    for (endian, bytes) in every_seed_frame() {
        for length in 0..bytes.len() {
            let input = input_of(endian, &[&bytes[..length]]);
            assert_eq!(
                message_target::run_through_reader(&input),
                0,
                "prefix {length}"
            );
        }
    }
}

#[test]
fn the_reader_replay_takes_the_byte_order_from_the_frame() {
    for (endian, bytes) in every_seed_frame() {
        let other = match endian {
            Endian::Little => Endian::Big,
            Endian::Big => Endian::Little,
        };
        assert_eq!(
            message_target::run_through_reader(&input_of(other, &[&bytes])),
            1
        );
    }
}

#[test]
fn each_adapter_reply_type_deserializes_from_its_seed() {
    let frames = seeds::reply_frames(Endian::Little).expect("the seeds build");
    assert!(reply_types::hello(&frames[0]).is_some());
    assert!(reply_types::open_session(&frames[1]).is_some());
    assert!(reply_types::object_path(&frames[2]).is_some());
    assert_eq!(reply_types::locked(&frames[4]), Some(false));
    assert_eq!(
        reply_types::collections(&frames[6]).map(|paths| paths.len()),
        Some(1)
    );
    assert_eq!(
        reply_types::search(&frames[7]).map(|(unlocked, _)| unlocked.len()),
        Some(1)
    );
    assert!(
        reply_types::attributes(&frames[9])
            .is_some_and(|attributes| attributes.contains_key("store"))
    );
    assert!(reply_types::create_item(&frames[10]).is_some());
    assert_eq!(
        reply_types::secret(&frames[11]).map(|(_, _, value, _)| value.len()),
        Some(32)
    );
    assert!(reply_types::error_name(&frames[12]).is_some());
    assert_eq!(
        reply_types::error_detail(&frames[12]).as_deref(),
        Some("seed")
    );
    // The two witness search seeds come last: one unlocked witness, one only locked.
    let listing = |index: usize| {
        reply_types::search(&frames[index]).map(|(unlocked, locked)| (unlocked.len(), locked.len()))
    };
    assert_eq!(frames.len(), 22);
    assert_eq!(listing(20), Some((1, 0)));
    assert_eq!(listing(21), Some((0, 1)));
}

#[test]
fn a_variant_path_stays_unchecked_by_zbus() {
    // Finding F2: when a bump of zbus starts to check this path, this test fails and the finding is
    // reviewed again (docs/security/fuzzing.md, "Findings").
    let call = Message::method_call("/", "Probe")
        .build(&())
        .expect("a call");
    let reply = Message::method_return(&call.header())
        .build(&Variant::new(vec![ObjectPath::from_static_str_unchecked(
            "N/",
        )]))
        .expect("a reply");
    let reparsed = frame::decode(reply.data(), Endian::Little).expect("the frame parses");
    let paths: Vec<OwnedObjectPath> =
        reply_types::collections(&reparsed).expect("the downcast passes");
    assert_eq!(
        paths.iter().map(|path| path.as_str()).collect::<Vec<_>>(),
        ["N/"]
    );
    assert!(
        ObjectPath::try_from("N/").is_err(),
        "the checked constructor refuses it"
    );
}

// Case 60 (holder SL-HOLD-PS958-r3, note 1/4): `zbus` 6.2.1 parses as a sender a unique name or the bus
// daemon name, nothing else; a zbus bump that changes it fails here first (then review O3).
#[test]
fn only_a_peer_name_or_the_bus_daemon_parses_as_a_sender() {
    use zbus::names::UniqueName;
    assert!(UniqueName::try_from("org.freedesktop.DBus").is_ok());
    assert!(UniqueName::try_from(":1.7").is_ok());
    assert!(UniqueName::try_from("org.freedesktop.secrets").is_err());
    for near_miss in [
        "org.freedesktop.dbus",
        "org.freedesktop.DBusX",
        "org.freedesktop.DBus.Foo",
    ] {
        assert!(UniqueName::try_from(near_miss).is_err(), "{near_miss}");
    }
    let call = Message::method_call("/", "Probe")
        .build(&())
        .expect("a call");
    let reply = Message::method_return(&call.header())
        .sender(":1.7")
        .build(&"body")
        .expect("a reply");
    let daemon = with_sender(reply.data(), b"org.freedesktop.DBus", None).expect("a rewrite");
    assert!(
        frame::decode(&daemon, Endian::Little).is_ok(),
        "the rewrite itself parses"
    );
    let service = with_sender(reply.data(), b"org.freedesktop.secrets", None).expect("a rewrite");
    assert!(frame::decode(&service, Endian::Little).is_err());
}

#[test]
fn the_sasl_model_follows_the_zbus_rules_without_descriptors() {
    let guid = "0123456789abcdef0123456789abcdef";
    let answer = format!("OK {guid}\r\n");
    assert_eq!(
        sasl::zbus_reading(answer.as_bytes(), false),
        SaslReading::Completes {
            stream_start: answer.len()
        }
    );
    assert_eq!(
        sasl::zbus_reading(b"\nOK", false),
        SaslReading::Refused,
        "F1: a line feed first"
    );
    assert_eq!(
        sasl::zbus_reading(b"OK", false),
        SaslReading::Refused,
        "the bytes end first"
    );
    assert_eq!(
        sasl::zbus_reading(answer.as_bytes(), true),
        SaslReading::Refused,
        "a second answer is read when descriptors were asked for"
    );
}
