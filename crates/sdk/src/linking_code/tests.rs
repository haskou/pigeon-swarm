// SPDX-License-Identifier: AGPL-3.0-only
//! The writer and the one parser of the `psw1` code (ADR 0025 section 2.4),
//! with a real temporary id and a real fingerprint.

use pigeon_crypto::identity_records::linking_bundle::{
    fingerprint::LinkingFingerprint,
    temporary::{LINKING_NONCE_BYTES, TemporaryIdentity, sign_linking_bundle},
    temporary_id::LinkingTemporaryId,
};
use pigeon_platform::clock::SystemClock;
use zeroize::Zeroizing;

use crate::test_network::fixed_peer_id;

use super::{
    FIXED_PAYLOAD_BYTES, LinkingCode, LinkingCodeError, MAX_CODE_INPUT_BYTES, PREFIX, crockford,
    payload_after_prefix, symbols_of,
};

/// A real temporary identity, its temporary id, and the fingerprint of the
/// bundle it signed.
fn temporary() -> (LinkingTemporaryId, LinkingFingerprint) {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, 1_700_000_000_000).unwrap();
    (identity.temporary_id(), bundle.fingerprint())
}

fn node_address() -> String {
    format!("/ip4/127.0.0.1/tcp/4001/p2p/{}", fixed_peer_id(1))
}

fn code() -> LinkingCode {
    let (temporary_id, fingerprint) = temporary();
    LinkingCode::new_crypto(
        &node_address(),
        &temporary_id,
        fingerprint,
        [0x5A; LINKING_NONCE_BYTES],
    )
    .unwrap()
}

/// The text of a payload built by hand, with the prefix the writer uses.
fn text_of_payload(payload: &[u8]) -> String {
    format!("PSW1{}", crockford::encode(payload).as_str())
}

/// The binary payload of `code`, as a test can edit it.
fn payload_of(code: &LinkingCode) -> Vec<u8> {
    code.payload().to_vec()
}

fn refused(text: &str) {
    assert_eq!(
        LinkingCode::parse(text),
        Err(LinkingCodeError::NotALinkingCode),
        "{text:?} must be refused"
    );
}

#[test]
fn a_code_reads_back_to_the_values_it_was_written_from() {
    let code = code();
    let parsed = LinkingCode::parse(&code.to_text()).unwrap();
    assert_eq!(parsed, code);
    assert_eq!(parsed.node_peer_id(), code.node_peer_id());
    assert_eq!(parsed.temporary_id(), code.temporary_id());
    assert_eq!(parsed.fingerprint_crypto(), code.fingerprint_crypto());
    assert_eq!(parsed.nonce(), &[0x5A; LINKING_NONCE_BYTES]);
}

#[test]
fn the_writer_emits_the_prefix_and_upper_case_symbols_only() {
    let text = code().to_text();
    assert!(text.starts_with("PSW1"));
    assert!(
        text.chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
    );
    assert!(!text.contains(['I', 'L', 'O', 'U']));
}

#[test]
fn the_grouped_display_text_reads_back_to_the_same_code() {
    let code = code();
    let display = code.to_display_text();
    assert!(display.contains(' '));
    assert!(display.split(' ').all(|group| group.len() <= 4));
    assert_eq!(LinkingCode::parse(&display).unwrap(), code);
}

#[test]
fn either_case_is_accepted() {
    let code = code();
    let lower = code.to_text().to_ascii_lowercase();
    assert_eq!(LinkingCode::parse(&lower).unwrap(), code);
}

#[test]
fn space_tab_cr_lf_and_nbsp_are_skipped_anywhere() {
    let code = code();
    let text = code.to_text();
    let mut noisy = String::new();
    for (index, character) in text.chars().enumerate() {
        noisy.push(character);
        noisy.push(match index % 5 {
            0 => ' ',
            1 => '\t',
            2 => '\r',
            3 => '\n',
            _ => '\u{a0}',
        });
    }
    assert_eq!(LinkingCode::parse(&noisy).unwrap(), code);
}

#[test]
fn the_prefix_may_be_split_by_separators() {
    let code = code();
    let text = code.to_text();
    let split = format!("P S\nW\t1{}", &text[4..]);
    assert_eq!(LinkingCode::parse(&split).unwrap(), code);
}

#[test]
fn any_other_character_is_refused() {
    let text = code().to_text();
    for intruder in [
        "-", "_", "=", ".", "I", "L", "O", "U", "i", "l", "o", "u", "\u{ff21}", "é", "\0",
    ] {
        refused(&format!("{}{intruder}{}", &text[..10], &text[10..]));
    }
}

#[test]
fn a_zero_width_space_is_not_a_separator() {
    let text = code().to_text();
    refused(&format!("{}\u{200b}{}", &text[..10], &text[10..]));
}

#[test]
fn the_prefix_must_be_psw1() {
    let text = code().to_text();
    for wrong in ["PSW2", "PSX1", "PSW0", "SW1P", "0000", "PSW"] {
        refused(&format!("{wrong}{}", &text[4..]));
    }
    refused(&text[4..]);
    refused("");
    refused("PSW1");
}

#[test]
fn an_input_of_exactly_the_cap_is_read_and_one_byte_more_is_not() {
    let code = code();
    let text = code.to_text();
    let at_cap = format!(
        "{}{}",
        text.as_str(),
        " ".repeat(MAX_CODE_INPUT_BYTES - text.len())
    );
    assert_eq!(at_cap.len(), MAX_CODE_INPUT_BYTES);
    assert_eq!(LinkingCode::parse(&at_cap).unwrap(), code);
    let above = format!("{at_cap} ");
    assert_eq!(above.len(), MAX_CODE_INPUT_BYTES + 1);
    refused(&above);
}

#[test]
fn the_cap_counts_bytes_so_a_two_byte_nbsp_counts_twice() {
    let code = code();
    let text = code.to_text();
    let padding = MAX_CODE_INPUT_BYTES - text.len();
    let at_cap = format!("{}{}", text.as_str(), "\u{a0}".repeat(padding / 2));
    assert_eq!(at_cap.len(), MAX_CODE_INPUT_BYTES - padding % 2);
    assert_eq!(LinkingCode::parse(&at_cap).unwrap(), code);
    let above = format!("{}{}", text.as_str(), "\u{a0}".repeat(padding / 2 + 1));
    assert!(above.len() > MAX_CODE_INPUT_BYTES);
    refused(&above);
}

#[test]
fn a_huge_input_is_refused_by_its_size() {
    refused(&"A".repeat(16 * 1024 * 1024));
}

#[test]
fn the_longest_code_is_542_characters_and_reads_back() {
    let (temporary_id, fingerprint) = temporary();
    let peer = fixed_peer_id(1);
    let tail = format!("/tcp/4001/p2p/{peer}");
    // `/dns4/<name>` is 1 code byte, a length varint and the name; the rest is
    // fixed. A name over 127 bytes has a two-byte varint, so the one-character
    // address is `fixed` bytes and a name of `n` bytes makes `fixed + n - 1 + 1`.
    // Pick the name length that makes the whole address 255 bytes.
    let fixed = LinkingCode::new_crypto(
        &format!("/dns4/a{tail}"),
        &temporary_id,
        fingerprint,
        [1; 16],
    )
    .unwrap()
    .node_address()
    .as_ref()
    .len();
    let name = "a".repeat(255 - fixed);
    let longest = LinkingCode::new_crypto(
        &format!("/dns4/{name}{tail}"),
        &temporary_id,
        fingerprint,
        [1; 16],
    )
    .unwrap();
    assert_eq!(longest.node_address().as_ref().len(), 255);
    let text = longest.to_text();
    assert_eq!(text.len(), 542);
    assert_eq!(LinkingCode::parse(&text).unwrap(), longest);
}

#[test]
fn an_address_one_byte_over_the_limit_cannot_be_written() {
    let (temporary_id, fingerprint) = temporary();
    let tail = format!("/tcp/4001/p2p/{}", fixed_peer_id(1));
    let fixed = LinkingCode::new_crypto(
        &format!("/dns4/a{tail}"),
        &temporary_id,
        fingerprint,
        [1; 16],
    )
    .unwrap()
    .node_address()
    .as_ref()
    .len();
    let name = "a".repeat(256 - fixed);
    assert_eq!(
        LinkingCode::new_crypto(
            &format!("/dns4/{name}{tail}"),
            &temporary_id,
            fingerprint,
            [1; 16]
        ),
        Err(LinkingCodeError::InvalidNodeAddress)
    );
}

#[test]
fn an_address_without_a_final_peer_id_cannot_be_written() {
    let (temporary_id, fingerprint) = temporary();
    let peer = fixed_peer_id(1);
    for address in [
        "/ip4/127.0.0.1/tcp/4001".to_owned(),
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}/tcp/1"),
        format!("/p2p/{peer}/p2p-circuit"),
        "not an address".to_owned(),
        String::new(),
    ] {
        assert_eq!(
            LinkingCode::new_crypto(&address, &temporary_id, fingerprint, [1; 16]),
            Err(LinkingCodeError::InvalidNodeAddress),
            "{address}"
        );
    }
}

#[test]
fn a_payload_with_an_address_that_has_no_final_peer_id_is_refused() {
    let code = code();
    let mut payload = payload_of(&code);
    // Replace the address by `/ip4/127.0.0.1/tcp/4001` (1 + 4, 1 + 2 bytes).
    let address_length = usize::from(payload[0]);
    let rest = payload.split_off(1 + address_length);
    let address = Vec::from(
        "/ip4/127.0.0.1/tcp/4001"
            .parse::<multiaddr::Multiaddr>()
            .unwrap()
            .as_ref(),
    );
    let mut edited = vec![u8::try_from(address.len()).unwrap()];
    edited.extend_from_slice(&address);
    edited.extend_from_slice(&rest);
    refused(&text_of_payload(&edited));
}

#[test]
fn a_length_byte_of_zero_or_one_that_disagrees_with_the_total_is_refused() {
    let code = code();
    let payload = payload_of(&code);
    let mut zero = payload.clone();
    zero[0] = 0;
    refused(&text_of_payload(&zero));
    for delta in [-1_i16, 1] {
        let mut off = payload.clone();
        off[0] = u8::try_from(i16::from(off[0]) + delta).unwrap();
        refused(&text_of_payload(&off));
    }
}

#[test]
fn a_payload_with_a_missing_or_extra_byte_is_refused() {
    let payload = payload_of(&code());
    let mut short = payload.clone();
    short.pop();
    refused(&text_of_payload(&short));
    let mut long = payload.clone();
    long.push(0);
    refused(&text_of_payload(&long));
    assert_eq!(payload.len(), FIXED_PAYLOAD_BYTES + usize::from(payload[0]));
}

#[test]
fn an_address_with_trailing_garbage_is_refused() {
    let code = code();
    let mut payload = payload_of(&code);
    // Grow the address by one byte that is no protocol and keep the total in
    // step, so that only the multiaddr parser can refuse it.
    let address_length = usize::from(payload[0]);
    payload.insert(1 + address_length, 0xFF);
    payload[0] += 1;
    refused(&text_of_payload(&payload));
}

#[test]
fn an_extra_symbol_is_refused() {
    refused(&format!("{}0", code().to_text().as_str()));
}

#[test]
fn a_padding_bit_that_is_not_zero_is_refused() {
    let text = code().to_text();
    let symbols = text.len() - PREFIX_SYMBOLS;
    assert!(
        !(symbols * 5).is_multiple_of(8),
        "this address leaves padding bits"
    );
    let (body, last) = text.split_at(text.len() - 1);
    let last_value = crockford::symbol_value(last.chars().next().unwrap()).unwrap();
    assert_eq!(last_value & 1, 0, "the writer leaves the padding at zero");
    let dirty = crockford::symbol_char(last_value | 1);
    refused(&format!("{body}{dirty}"));
}

/// The symbols of the `PSW1` prefix.
const PREFIX_SYMBOLS: usize = 4;

#[test]
fn a_refusal_and_its_debug_form_carry_nothing_of_the_input() {
    let text = code().to_text();
    let secret_looking = format!("{}-{}", &text[..12], &text[12..]);
    let error = LinkingCode::parse(&secret_looking).unwrap_err();
    for shown in [error.to_string(), format!("{error:?}")] {
        assert!(!shown.contains(&text[..12]));
        assert!(!shown.contains(&text[12..]));
    }
}

#[test]
fn debug_of_a_code_leaves_the_nonce_and_the_temporary_id_out() {
    let code = code();
    let shown = format!("{code:?}");
    assert!(!shown.contains("5a5a5a"));
    assert!(!shown.contains("5A5A5A"));
    assert!(!shown.contains(code.to_text().as_str()));
    assert!(!shown.contains("nonce"));
    assert!(!shown.contains("account"));
    assert!(!shown.contains("temporary"));
}

/// The code with the longest node address the code can carry: 255 bytes.
fn longest_code() -> LinkingCode {
    let (temporary_id, fingerprint) = temporary();
    let tail = format!("/tcp/4001/p2p/{}", fixed_peer_id(1));
    let fixed = LinkingCode::new_crypto(
        &format!("/dns4/a{tail}"),
        &temporary_id,
        fingerprint,
        [1; 16],
    )
    .unwrap()
    .node_address()
    .as_ref()
    .len();
    let name = "a".repeat(255 - fixed);
    LinkingCode::new_crypto(
        &format!("/dns4/{name}{tail}"),
        &temporary_id,
        fingerprint,
        [1; 16],
    )
    .unwrap()
}

/// The code with the shortest address that ends in a peer id: the peer id alone.
fn shortest_code() -> LinkingCode {
    let (temporary_id, fingerprint) = temporary();
    LinkingCode::new_crypto(
        &format!("/p2p/{}", fixed_peer_id(1)),
        &temporary_id,
        fingerprint,
        [1; 16],
    )
    .unwrap()
}

#[test]
fn the_code_text_is_a_wiping_buffer_in_both_forms() {
    // The annotations are the proof: a plain `String` return does not compile.
    let code = code();
    let text: Zeroizing<String> = code.to_text();
    let display: Zeroizing<String> = code.to_display_text();
    assert!(text.starts_with("PSW1"));
    assert!(display.starts_with("PSW1 "));
}

#[test]
fn the_code_text_buffer_is_never_regrown_in_both_forms() {
    for code in [shortest_code(), longest_code()] {
        let text = code.to_text();
        assert_eq!(text.capacity(), text.len());
        let display = code.to_display_text();
        assert_eq!(display.capacity(), display.len());
    }
}

#[test]
fn the_parser_holds_its_symbols_and_payload_in_wiping_buffers() {
    // The annotations are the proof: a plain `Vec` return does not compile.
    let code = code();
    let text = code.to_text();
    let symbols: Option<Zeroizing<Vec<u8>>> = symbols_of(&text);
    let symbols = symbols.unwrap();
    let payload: Option<Zeroizing<Vec<u8>>> = payload_after_prefix(&symbols);
    assert_eq!(payload.unwrap().to_vec(), payload_of(&code));
}

#[test]
fn the_writer_payload_is_a_wiping_buffer() {
    // The annotation is the proof: a plain `Vec` return does not compile.
    let code = code();
    let payload: Zeroizing<Vec<u8>> = code.payload();
    assert_eq!(payload.len(), FIXED_PAYLOAD_BYTES + usize::from(payload[0]));
}

#[test]
fn the_writer_payload_buffer_is_never_regrown() {
    for code in [shortest_code(), longest_code()] {
        let payload = code.payload();
        assert_eq!(payload.capacity(), payload.len());
    }
}

#[test]
fn the_parser_symbol_buffer_is_never_regrown() {
    for code in [shortest_code(), longest_code()] {
        let display = code.to_display_text();
        let noisy = format!("{}\n\u{a0}\t ", display.as_str());
        for input in [display.as_str(), noisy.as_str()] {
            let symbols = symbols_of(input).unwrap();
            assert_eq!(symbols.capacity(), input.len(), "{} bytes", input.len());
        }
    }
}

#[test]
fn the_debug_form_of_the_code_text_shows_no_symbol() {
    // `Zeroizing` redacts its `Debug`; a bump of `zeroize` that prints the
    // content would fail here.
    let code = code();
    let symbols_start = PREFIX.len();
    for text in [code.to_text(), code.to_display_text()] {
        let shown = format!("{text:?}");
        let sample: String = text
            .chars()
            .filter(|character| *character != ' ')
            .skip(symbols_start)
            .take(8)
            .collect();
        assert!(!shown.contains(&sample), "{shown}");
        assert!(!shown.contains("PSW1"), "{shown}");
    }
}

#[test]
fn the_nonce_field_is_a_wiping_array() {
    // The annotation is the proof: a plain array field does not compile.
    let code = code();
    let field: &Zeroizing<[u8; LINKING_NONCE_BYTES]> = &code.nonce;
    assert_eq!(field.as_slice(), &[0x5A; LINKING_NONCE_BYTES]);
}
