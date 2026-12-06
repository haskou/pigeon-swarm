// SPDX-License-Identifier: AGPL-3.0-only
//! Test L5b (spec section 3.8.3 rule 1): the code line is at most
//! `MAX_CODE_INPUT_BYTES` (1 024) bytes, its line end excluded. A longer line
//! is refused after exactly one byte over the bound, and nothing more is read;
//! a line that is not UTF-8 is refused. Each refusal is the SDK's one text,
//! which repeats no byte of the input.

use pigeon_crypto::identity_records::linking_bundle::temporary::{
    LINKING_NONCE_BYTES, TemporaryIdentity, sign_linking_bundle,
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::linking_code::{LinkingCode, LinkingCodeError, MAX_CODE_INPUT_BYTES};

use crate::{
    input::linking::{CodeLineError, read_code_line},
    scripted::Scripted,
};

fn refused(result: Result<impl Sized, CodeLineError>) -> String {
    match result {
        Err(CodeLineError::NotACode(LinkingCodeError::NotALinkingCode)) => {
            LinkingCodeError::NotALinkingCode.to_string()
        }
        Err(other) => panic!("not the code refusal: {other:?}"),
        Ok(_) => panic!("the line must be refused"),
    }
}

/// The text of a real code: a fresh temporary identity and the fingerprint of
/// the bundle it signed.
fn real_code() -> String {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, 1_700_000_000_000).unwrap();
    let code = LinkingCode::new(
        "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
        &crate::notice_support::sdk_temporary_id(&identity),
        *bundle.fingerprint().as_bytes(),
        [0x5A; LINKING_NONCE_BYTES],
    )
    .unwrap();
    code.to_text().to_string()
}

/// A real code padded with spaces, which the parser drops, to `length` bytes.
fn line_of(length: usize) -> Vec<u8> {
    let mut line = real_code().into_bytes();
    assert!(line.len() < length);
    line.resize(length, b' ');
    line
}

#[test]
fn a_valid_code_padded_to_exactly_the_bound_reaches_the_parser_with_either_line_end() {
    assert_eq!(MAX_CODE_INPUT_BYTES, 1024);
    for end in [&b"\n"[..], b"\r\n", b""] {
        let mut input = line_of(MAX_CODE_INPUT_BYTES);
        input.extend_from_slice(end);
        if !end.is_empty() {
            input.extend_from_slice(b"yes\n");
        }
        let mut source = Scripted::piped(&input);
        let line = read_code_line(&mut source).unwrap();
        assert_eq!(line.as_str().len(), MAX_CODE_INPUT_BYTES, "{end:?}");
        LinkingCode::parse(line.as_str()).unwrap();
        let left: &[u8] = if end.is_empty() { b"" } else { b"yes\n" };
        assert_eq!(source.rest(), left, "{end:?}");
    }
}

#[test]
fn a_line_one_byte_over_the_bound_is_refused_after_exactly_that_byte() {
    let mut input = line_of(MAX_CODE_INPUT_BYTES + 1);
    let over = input.len();
    input.extend_from_slice(b"\nyes\n");
    let mut source = Scripted::piped(&input);
    let text = refused(read_code_line(&mut source));
    assert_eq!(input.len() - source.rest().len(), over);
    assert_eq!(source.rest(), b"\nyes\n");
    assert_eq!(text, "this is not a valid linking code");
}

#[test]
fn a_line_that_is_not_utf8_is_refused_with_the_same_text() {
    let mut source = Scripted::piped(b"PSW1\xff\xfeABCD\nyes\n");
    assert_eq!(
        refused(read_code_line(&mut source)),
        "this is not a valid linking code"
    );
    assert_eq!(source.rest(), b"yes\n");
}

#[test]
fn a_line_at_the_end_of_input_is_taken_as_it_is() {
    let code = real_code();
    let mut source = Scripted::piped(format!("{code}\r").as_bytes());
    assert_eq!(read_code_line(&mut source).unwrap().as_str(), code);
    let mut source = Scripted::piped(b"");
    assert_eq!(read_code_line(&mut source).unwrap().as_str(), "");
}

#[test]
fn a_carriage_return_over_the_bound_ends_the_line_only_before_a_line_feed() {
    let mut input = line_of(MAX_CODE_INPUT_BYTES);
    input.extend_from_slice(b"\rx\nyes\n");
    let mut source = Scripted::piped(&input);
    assert_eq!(
        refused(read_code_line(&mut source)),
        "this is not a valid linking code"
    );
    assert_eq!(
        source.rest(),
        b"\nyes\n",
        "the byte after the return was read, no more"
    );
}

/// A reader whose first read is interrupted by a signal, then gives `data`, or
/// one whose every read fails. A failed read is never asked again: the second
/// one panics, so a loop that retries it fails the test instead of hanging it.
struct Unsteady {
    interrupted: bool,
    fails: bool,
    failed_reads: usize,
    data: Scripted,
}

impl std::io::Read for Unsteady {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.fails {
            self.failed_reads += 1;
            assert_eq!(self.failed_reads, 1, "a failed read was read again");
            return Err(std::io::Error::other("the terminal went away"));
        }
        if !self.interrupted {
            self.interrupted = true;
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        std::io::Read::read(&mut self.data, buffer)
    }
}

#[test]
fn an_interrupted_read_is_retried_and_a_failed_read_is_no_code() {
    let code = real_code();
    let mut steady_after_one = Unsteady {
        interrupted: false,
        fails: false,
        failed_reads: 0,
        data: Scripted::piped(format!("{code}\n").as_bytes()),
    };
    assert_eq!(
        read_code_line(&mut steady_after_one).unwrap().as_str(),
        code
    );

    let mut broken = Unsteady {
        interrupted: true,
        fails: true,
        failed_reads: 0,
        data: Scripted::piped(b""),
    };
    assert!(matches!(
        read_code_line(&mut broken),
        Err(CodeLineError::Read(_))
    ));
}
