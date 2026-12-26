// SPDX-License-Identifier: AGPL-3.0-only
//! Tests L2, L3a, L5a and L10: every refusal on the existing device before the
//! send sends nothing. A wrong password at the gate, a gate with no password
//! line (the opening password and `--password-file` are never the gate), a
//! check code that is not confirmed, a code that is not a code and a code that
//! does not match the bundle the node serves: each ends with its own line and
//! exit code 1, the new device receives nothing and the node serves the same
//! list.

use std::{fs::Permissions, os::unix::fs::PermissionsExt as _, thread, time::Duration};

use pigeon_crypto::identity_records::linking_bundle::{
    fingerprint::LINKING_FINGERPRINT_BYTES,
    temporary::{LINKING_NONCE_BYTES, TemporaryIdentity, sign_linking_bundle},
    temporary_id::LINKING_TEMPORARY_ID_LEN,
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::linking_code::LinkingCode;

use super::{
    Live, NETWORK_HEX, PASSWORD, Run, SEND_QUESTION_END, SENT_LINE, Scene, W1, WRONG_PASSWORD,
    failure, memory_slot, shown_code, up_to_the_send_question,
};
use pigeon_test_support::{files, login_keychain};

/// The refusal of every text that is not a linking code (R1).
const NOT_A_CODE: &str = "nothing was sent: this is not a valid linking code";
/// The refusal of a code the node does not serve (R2).
const UNKNOWN_CODE: &str = "nothing was sent: the linking code has expired or is unknown";
/// The symbols of a code after its prefix (Crockford base 32).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PREFIX: &str = "PSW1";

/// Asserts that no new device of `devices` received an account: a sent
/// provisioning shows its account number within a few of the new device's reads,
/// and the cancel then says that nothing was received. The devices read the node
/// at the same time, so one wait serves all of them.
fn received_nothing<const DEVICES: usize>(devices: [Live; DEVICES], scene: &Scene, version: u64) {
    // A fixed 3 s (about six reads of the new device): its reads of the node
    // leave no line or event that a test can wait on, and an absence needs them.
    thread::sleep(Duration::from_secs(3));
    for device in &devices {
        assert!(!device.err_has("Account number: "), "{}", device.err.text());
    }
    for device in devices {
        device.interrupt();
        device.finish().expect_code(1).expect_last_line(&failure(
            "cancelled: nothing was received; the code no longer works (at the latest when its 2 \
             minutes end)",
        ));
        assert!(!scene.new_profile.exists());
        assert_eq!(scene.served_version(), version, "no list was signed");
    }
}

/// Asserts that `run` ended before the send: no send line.
fn sent_nothing(run: &Run) {
    assert!(!run.stderr.contains(SENT_LINE), "{}", run.stderr);
}

/// The new device replies in the public network only, so a seed sent for a linking in another one
/// would be sent for nothing. The command ends while its standard input is still open and holds no
/// code: it read none, and the new device is still waiting. Kills: a check after the code line,
/// which hangs here until the step deadline.
#[test]
fn approve_link_in_a_private_network_ends_before_it_reads_the_code() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut existing = scene.approve_link_in("6e31", "warn");

    existing.wait_err("linking runs through the public network only for now");
    let run = existing.finish();

    run.expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(
            "approve-link: linking runs through the public network only for now; give --network \
             7075626c6963. Nothing was sent.",
        ));
    assert!(!run.stderr.contains("Never paste a code"), "{}", run.stderr);
    sent_nothing(&run);
    assert_eq!(scene.served_version(), before);
}

/// The gate of `approve-link` through the real binary: a wrong password, and a
/// gate with no password line (the opening password and `--password-file` are
/// never the gate) each send nothing. The three runs of the existing device go
/// against one new device, which still receives nothing at the end.
#[test]
fn approve_link_sends_nothing_for_a_wrong_password_or_a_gate_with_no_password_line() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);

    // A wrong password at the gate.
    let mut existing = scene.approve_link("warn");
    up_to_the_send_question(&mut existing, &code);
    existing.write_line("yes");
    existing.write_line(WRONG_PASSWORD);
    let run = existing.finish();
    run.expect_code(1).expect_no_password();
    assert!(
        run.stderr
            .lines()
            .any(|line| line == failure("the password is wrong; nothing was sent")),
        "{}",
        run.stderr
    );
    sent_nothing(&run);

    let no_gate = failure("no password was read to confirm the send; nothing was sent");

    // The opening password on standard input, then the code and the yes, then
    // the end of input: the gate has no line.
    let mut existing = scene.approve_link("warn");
    up_to_the_send_question(&mut existing, &code);
    existing.write_line("yes");
    existing.close();
    let run = existing.finish();
    run.expect_code(1)
        .expect_no_password()
        .expect_last_line(&no_gate);
    sent_nothing(&run);

    // The opening password in `--password-file`, the code and the yes on
    // standard input, then its end.
    let file = scene.account.directory.path().join("password");
    files::write(&file, format!("{PASSWORD}\n")).unwrap();
    files::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    let mut existing = Live::spawn(
        "approve-link",
        &[
            "approve-link",
            "--profile",
            &scene.existing_profile().to_string_lossy(),
            "--password-file",
            &file.to_string_lossy(),
            "--node",
            scene.address(),
            "--network",
            NETWORK_HEX,
        ],
        "warn",
    );
    up_to_the_send_question(&mut existing, &code);
    existing.write_line("yes");
    existing.close();
    let run = existing.finish();
    run.expect_code(1)
        .expect_no_password()
        .expect_last_line(&no_gate);
    sent_nothing(&run);

    received_nothing([new], &scene, before);
}

#[test]
fn a_refused_check_code_sends_nothing() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);
    let mut existing = scene.approve_link("warn");
    up_to_the_send_question(&mut existing, &code);
    existing.write_line("no");
    // A password follows, as a user may type it: it is never read.
    existing.write_line(PASSWORD);
    let run = existing.finish();
    run.expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(
            "not sent: the check code was not confirmed; nothing was sent",
        ));
    sent_nothing(&run);
    received_nothing([new], &scene, before);
}

/// The text of a real code for the node at `address`, of a temporary identity
/// no node holds.
fn real_code(address: &str) -> String {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, 1_700_000_000_000).unwrap();
    LinkingCode::new(
        address,
        &crate::notice_support::sdk_temporary_id(&identity),
        *bundle.fingerprint().as_bytes(),
        [0x5A; LINKING_NONCE_BYTES],
    )
    .unwrap()
    .to_text()
    .to_string()
}

/// The body of `code` with the symbol at `index` replaced by `symbol`.
fn with_symbol(code: &str, index: usize, symbol: char) -> String {
    let mut text: Vec<char> = code.chars().collect();
    text[PREFIX.len() + index] = symbol;
    text.into_iter().collect()
}

/// `code` with the lowest padding bit of its last symbol set; `None` when the
/// payload fills its last symbol.
fn with_a_padding_bit(code: &str) -> Option<String> {
    let symbols = code.len() - PREFIX.len();
    if (symbols * 5).is_multiple_of(8) {
        return None;
    }
    let last = code.as_bytes()[code.len() - 1];
    let value = ALPHABET.iter().position(|symbol| *symbol == last).unwrap();
    assert_eq!(value & 1, 0, "the writer leaves the padding at zero");
    Some(with_symbol(
        code,
        symbols - 1,
        char::from(ALPHABET[value | 1]),
    ))
}

/// Asserts that no four characters of `input` in a row appear in `run`.
fn echoes_nothing_of(run: &Run, input: &[u8]) {
    let all = format!("{}{}", run.stdout, run.stderr);
    for window in input.windows(4) {
        let Ok(text) = std::str::from_utf8(window) else {
            continue;
        };
        assert!(
            !all.contains(text),
            "{text:?} of the input is printed: {all}"
        );
    }
}

#[test]
fn a_malformed_code_is_refused_without_echo() {
    let scene = Scene::new();
    let code = real_code(scene.address());
    let mut inputs: Vec<Vec<u8>> = vec![format!("PSW2{}", &code[PREFIX.len()..]).into_bytes()];
    for letter in ['I', 'L', 'O', 'U'] {
        inputs.push(with_symbol(&code, 3, letter).into_bytes());
    }
    if let Some(dirty) = with_a_padding_bit(&code) {
        inputs.push(dirty.into_bytes());
    }
    let mut not_text = code.clone().into_bytes();
    not_text.splice(8..8, [0xFF, 0xFE]);
    inputs.push(not_text);

    let _slot = memory_slot();
    for input in inputs {
        let mut existing = scene.approve_link("warn");
        existing.wait_err(W1);
        existing.write_bytes(&input);
        existing.write_bytes(b"\n");
        let run = existing.finish();
        run.expect_code(1)
            .expect_no_password()
            .expect_last_line(&failure(NOT_A_CODE));
        assert!(!run.stderr.contains(SEND_QUESTION_END), "{}", run.stderr);
        echoes_nothing_of(&run, &input);
    }
}

/// The Crockford symbols of a code body as bytes, the padding bits dropped.
fn decode(body: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for symbol in body.bytes() {
        let value = ALPHABET.iter().position(|known| *known == symbol).unwrap();
        buffer = (buffer << 5) | u32::try_from(value).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xFF).unwrap());
        }
    }
    bytes
}

/// `bytes` as Crockford symbols, the padding bits zero.
fn encode(bytes: &[u8]) -> String {
    let mut text = String::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(ALPHABET[((buffer >> bits) & 0x1F) as usize]));
        }
    }
    if bits > 0 {
        text.push(char::from(
            ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize],
        ));
    }
    text
}

/// Where the temporary id and the fingerprint sit in a payload (spec section
/// 3.8.3: the address length, the address, the temporary id, the fingerprint,
/// the nonce).
fn fields(payload: &[u8]) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
    let id_start = 1 + usize::from(payload[0]);
    let fingerprint_start = id_start + LINKING_TEMPORARY_ID_LEN;
    (
        id_start..fingerprint_start,
        fingerprint_start..fingerprint_start + LINKING_FINGERPRINT_BYTES,
    )
}

/// `code` with the bytes of `range` taken from `other`.
fn spliced(code: &str, other: &[u8], range: std::ops::Range<usize>) -> String {
    let mut payload = decode(&code[PREFIX.len()..]);
    payload[range.clone()].copy_from_slice(&other[range]);
    let text = format!("{PREFIX}{}", encode(&payload));
    LinkingCode::parse(&text).expect("the spliced code is well formed");
    text
}

#[test]
fn a_code_that_does_not_match_the_fetched_bundle_is_refused() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut first = scene.link_device("warn");
    let (code, _) = shown_code(&mut first);
    assert_eq!(encode(&decode(&code[PREFIX.len()..])), code[PREFIX.len()..]);

    let mut second = Live::spawn(
        "link-device",
        &[
            "link-device",
            "--profile",
            &scene
                .account
                .directory
                .path()
                .join("second.db")
                .to_string_lossy(),
            "--node",
            scene.address(),
        ],
        "warn",
    );
    second.write_line(super::NEW_PASSWORD);
    let (second_code, _) = shown_code(&mut second);

    let own = decode(&code[PREFIX.len()..]);
    let (id, fingerprint) = fields(&own);
    let stranger = decode(&real_code(scene.address())[PREFIX.len()..]);
    let other_live = decode(&second_code[PREFIX.len()..]);
    let forged = [
        // The live temporary id with the fingerprint of another bundle.
        spliced(&code, &stranger, fingerprint),
        // The fingerprint of the first invitation with the second's id.
        spliced(&code, &other_live, id),
    ];
    for text in forged {
        let mut existing = scene.approve_link("warn");
        existing.wait_err(W1);
        existing.write_line(&text);
        existing.write_line("yes");
        let run = existing.finish();
        run.expect_code(1).expect_no_password();
        let last = run.stderr.lines().last().unwrap_or_default();
        assert!(
            last.starts_with("pigeon-cli: nothing was sent: "),
            "{}",
            run.stderr
        );
        assert_ne!(last, failure(NOT_A_CODE));
        assert_ne!(last, failure(UNKNOWN_CODE));
        assert!(!run.stderr.contains(SEND_QUESTION_END), "{}", run.stderr);
        sent_nothing(&run);
    }
    received_nothing([second, first], &scene, before);
}
