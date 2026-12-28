// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary and a real profile: `accept-invitation` takes a public
//! invitation from a file or from standard input only, keeps its admission
//! token in the profile, and never shows the token or the text.
//!
//! The invitation text is the token secret in another form, so it never comes
//! from the command line: a value that starts with the invitation prefix, in
//! any case, is refused before any file is looked at, and the refusal of a
//! value never repeats it. The input is read up to the text cap and no
//! further. The invitations are written here byte for byte from the format
//! (version, expiry, token flag, token, issuer index, entries; Crockford base32
//! after `PIGEON://INVITE/`), independent of the product writer.
//!
//! Expected command line: `pigeon-cli accept-invitation --profile <path>
//! --network <hex> [--password-file <path>] <PATH|->`. With `-` and no
//! password file, standard input is the password line, then the invitation;
//! with a password file, all of standard input is the invitation. The token is
//! checked with `Profile::admission_held_for_test` of `pigeon-sdk`.
//!
//! A module of `profile`, so `.config/nextest.toml` runs it in the group of the
//! tests that derive at the production cost.

use std::{
    io::Write as _,
    path::Path,
    process::{Child, Command, ExitStatus, Output, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_sdk::{NetworkId, Profile, new_device_draft::ProfileEnvironment};
use pigeon_test_support::files;

use super::{PASSWORD, SEED, exclusive_memory_lock, made_profile, stderr_of, write_password_file};

const TOKEN: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";
/// `public` in hex, the network of the token.
const NETWORK_HEX: &str = "7075626c6963";
const PREFIX: &str = "PIGEON://INVITE/";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The text cap of the invitation reader: prefix, 903 symbols, CRLF.
const TEXT_CAP: usize = 921;
const PEER_ID_HEADER: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
const P2P_PREFIX: [u8; 3] = [0xa5, 0x03, 0x26];
const ISSUER_KEY: u8 = 0x11;
/// How long a refusal of an endless input may take.
const WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);

fn peer_id(key: u8) -> Vec<u8> {
    let mut id = PEER_ID_HEADER.to_vec();
    id.extend([key; 32]);
    id
}

/// `/ip4/192.0.2.<last>/tcp/4001/p2p/<issuer>`: 49 bytes.
fn tcp4(last: u8) -> Vec<u8> {
    let mut entry = vec![0x04, 192, 0, 2, last, 0x06];
    entry.extend(4001_u16.to_be_bytes());
    entry.extend(P2P_PREFIX);
    entry.extend(peer_id(ISSUER_KEY));
    entry
}

/// `/ip6/2001:db8::<last>/udp/4001/quic-v1/p2p/<issuer>`: 64 bytes, the
/// longest entry.
fn quic6(last: u8) -> Vec<u8> {
    let mut entry = vec![0x29, 0x20, 0x01, 0x0d, 0xb8];
    entry.extend([0; 11]);
    entry.push(last);
    entry.extend([0x91, 0x02]);
    entry.extend(4001_u16.to_be_bytes());
    entry.extend([0xcd, 0x03]);
    entry.extend(P2P_PREFIX);
    entry.extend(peer_id(ISSUER_KEY));
    entry
}

fn token_bytes() -> Vec<u8> {
    AdmissionToken::from_printed(TOKEN)
        .unwrap()
        .to_wire()
        .as_wire_bytes()
        .to_vec()
}

/// Crockford base32: one big-endian bit string, five bits a symbol, the last
/// one padded with zero bits.
fn crockford(bytes: &[u8]) -> String {
    let mut text = String::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(
                ALPHABET[usize::try_from((buffer >> bits) & 31).unwrap()],
            ));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(
            ALPHABET[usize::try_from((buffer << (5 - bits)) & 31).unwrap()],
        ));
    }
    text
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// The body (no prefix) of an invitation of `entries`, valid for a day, with
/// the token issued by the first entry when `with_token`.
fn body(with_token: bool, entries: &[Vec<u8>]) -> String {
    let mut payload = vec![0x01];
    payload.extend((now_ms() + 86_400_000).to_be_bytes());
    if with_token {
        payload.push(0x01);
        payload.extend(token_bytes());
        payload.push(0);
    } else {
        payload.push(0x00);
    }
    payload.push(u8::try_from(entries.len()).unwrap());
    for entry in entries {
        payload.push(u8::try_from(entry.len()).unwrap());
        payload.extend(entry);
    }
    crockford(&payload)
}

/// The text of a two-entry invitation with the token.
fn small_text() -> String {
    format!("{PREFIX}{}", body(true, &[tcp4(1), tcp4(2)]))
}

/// Runs `accept-invitation` on `profile` with `argument`, `stdin` written and
/// closed, and `--password-file` when given, from `directory`.
fn accept(
    directory: &Path,
    profile: &Path,
    password_file: Option<&Path>,
    argument: &str,
    stdin: &[u8],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .current_dir(directory)
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["accept-invitation", "--profile"])
        .arg(profile)
        .args(["--network", NETWORK_HEX]);
    if let Some(password_file) = password_file {
        command.arg("--password-file").arg(password_file);
    }
    let mut child = command
        .arg(argument)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut pipe = child.stdin.take().unwrap();
    // A refusal may come before the pipe is read: a closed pipe is fine.
    let _ = pipe.write_all(stdin);
    drop(pipe);
    child.wait_with_output().unwrap()
}

fn token_held(profile: &Path) -> bool {
    let opened = Profile::open_or_create_in(
        profile,
        PASSWORD.as_bytes(),
        SEED.as_bytes(),
        &ProfileEnvironment::for_open().without_key_store(),
    )
    .unwrap();
    opened
        .admission_held_for_test(
            &NetworkId::new(b"public".to_vec()).unwrap(),
            &peer_id(ISSUER_KEY),
        )
        .unwrap()
}

/// Neither stream shows the token, the invitation text or the password.
fn assert_quiet(output: &Output, text: &str) {
    let all = format!(
        "{}{}",
        stderr_of(output),
        String::from_utf8_lossy(&output.stdout)
    );
    let body = text.strip_prefix(PREFIX).unwrap_or(text);
    log_forms::assert_no_leaks(
        &all,
        &[
            Watched::text("the token", TOKEN),
            Watched::bytes("the token bytes", &token_bytes()),
            Watched::text("the invitation body", body),
            Watched::text("the password marker", "PROFILE-PASSWORD-MARKER"),
        ],
    );
}

/// A made profile with a password file, in a directory of its own.
struct Bench {
    directory: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory.path().join("profile.db"));
        write_password_file(&directory.path().join("password"), 0o600);
        Self { directory }
    }

    fn profile(&self) -> std::path::PathBuf {
        self.directory.path().join("profile.db")
    }

    fn password_file(&self) -> std::path::PathBuf {
        self.directory.path().join("password")
    }

    /// Writes `bytes` to a file of the directory and returns its path.
    fn file(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = self.directory.path().join(name);
        files::write(&path, bytes).unwrap();
        path
    }

    fn accept_with_password_file(&self, argument: &str, stdin: &[u8]) -> Output {
        accept(
            self.directory.path(),
            &self.profile(),
            Some(&self.password_file()),
            argument,
            stdin,
        )
    }
}

#[test]
fn an_invitation_from_a_file_is_accepted_and_its_token_kept_without_a_trace_in_the_output() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let text = small_text();
    let file = bench.file("invitation.txt", format!("{text}\n").as_bytes());

    let output = bench.accept_with_password_file(file.to_str().unwrap(), b"");

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_quiet(&output, &text);
    assert!(token_held(&bench.profile()));
}

#[test]
fn an_invitation_on_standard_input_after_the_password_line_is_accepted() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let text = small_text();
    let stdin = format!("{PASSWORD}\n{text}\n");

    let output = accept(
        bench.directory.path(),
        &bench.profile(),
        None,
        "-",
        stdin.as_bytes(),
    );

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_quiet(&output, &text);
    assert!(token_held(&bench.profile()));
}

#[test]
fn with_a_password_file_all_of_standard_input_is_the_invitation() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let text = small_text();

    let output = bench.accept_with_password_file("-", text.as_bytes());

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_quiet(&output, &text);
    assert!(token_held(&bench.profile()));
}

#[test]
fn the_largest_invitation_of_921_bytes_is_accepted() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let entries: Vec<Vec<u8>> = (1..=8).map(quic6).collect();
    let text = format!("{PREFIX}{}", body(true, &entries));
    let bytes = format!("{text}\r\n");
    assert_eq!(bytes.len(), TEXT_CAP);
    let file = bench.file("largest.txt", bytes.as_bytes());

    let output = bench.accept_with_password_file(file.to_str().unwrap(), b"");

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_quiet(&output, &text);
    assert!(token_held(&bench.profile()));
}

#[test]
fn an_input_over_the_921_byte_cap_is_refused_and_keeps_nothing() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let entries: Vec<Vec<u8>> = (1..=8).map(quic6).collect();
    let text = format!("{PREFIX}{}", body(true, &entries));
    let bytes = format!("{text}\r\n\n");
    assert_eq!(bytes.len(), TEXT_CAP + 1);
    let file = bench.file("over.txt", bytes.as_bytes());

    let output = bench.accept_with_password_file(file.to_str().unwrap(), b"");

    assert!(!output.status.success());
    assert_quiet(&output, &text);
    assert!(!token_held(&bench.profile()));
}

/// Waits for `child` to end; one still running after [`WAIT`] is killed and
/// fails the test.
fn wait_or_kill(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("still running after {WAIT:?}: it reads past the cap");
        }
        std::thread::sleep(POLL);
    }
}

#[test]
fn an_endless_standard_input_is_refused_at_the_cap_without_waiting_for_its_end() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .current_dir(bench.directory.path())
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["accept-invitation", "--profile"])
        .arg(bench.profile())
        .args(["--network", NETWORK_HEX, "--password-file"])
        .arg(bench.password_file())
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // More than the cap, and the write end stays open until the command ends.
    let mut held_stdin = child.stdin.take().unwrap();
    held_stdin.write_all(&[b'0'; 4 * TEXT_CAP]).unwrap();

    let status = wait_or_kill(&mut child);
    drop(held_stdin);

    assert!(!status.success());
    assert!(!token_held(&bench.profile()));
}

#[test]
fn invitation_text_on_the_command_line_is_refused_before_any_file_is_read() {
    let directory = tempfile::tempdir().unwrap();
    let missing_profile = directory.path().join("profile.db");
    let text = small_text();
    let lower = text.to_ascii_lowercase();
    let mixed = format!("Pigeon://Invite/{}", text.strip_prefix(PREFIX).unwrap());
    for argument in [&text, &lower, &mixed] {
        // The value is also a relative path to a real invitation file: a
        // command that opened it would read a valid invitation.
        let planted = directory.path().join(argument.as_str());
        files::create_dir_all(planted.parent().unwrap()).unwrap();
        files::write(&planted, text.as_bytes()).unwrap();

        let output = accept(directory.path(), &missing_profile, None, argument, b"");

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{argument}");
        assert!(
            !stderr.contains("no profile was found"),
            "{argument}: refused before the profile is looked for: {stderr}"
        );
        assert_quiet(&output, argument);
    }
    assert!(!missing_profile.exists(), "nothing was made");
}

#[test]
fn a_pasted_body_without_the_prefix_is_refused_without_repeating_it() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let text = small_text();
    let pasted = text.strip_prefix(PREFIX).unwrap();

    let output = bench.accept_with_password_file(pasted, b"");

    assert!(!output.status.success());
    assert_quiet(&output, &text);
    assert!(!token_held(&bench.profile()));
}

#[test]
fn an_invitation_without_a_token_is_refused() {
    let _lock = exclusive_memory_lock();
    let bench = Bench::new();
    let text = format!("{PREFIX}{}", body(false, &[tcp4(1), tcp4(2)]));
    let file = bench.file("tokenless.txt", text.as_bytes());

    let output = bench.accept_with_password_file(file.to_str().unwrap(), b"");

    assert!(!output.status.success());
    assert_quiet(&output, &text);
    assert!(!token_held(&bench.profile()));
}
