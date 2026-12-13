// SPDX-License-Identifier: AGPL-3.0-only
//! A closed source rule on `public_items.txt` (ADR 0025 sections 2.1 and 2.6.2).
//!
//! The witness types and the secret type of device linking are
//! `VerifiedLinkingBundle`, `CanonicalLinkingBundle`, `VerifiedLinkingTarget`
//! and `TemporaryIdentity`. **Every line of the public list that names one of
//! them anywhere** (as the item, a parameter, a return type, a closure type, a
//! trait or its generic arguments) must be one of the exact lines of
//! [`REVIEWED_LINES`]; any other such line fails, whatever its shape. So a new
//! constructor, a `From` or `TryFrom` impl, a closure exit, a free function or
//! trait method that takes a `&TemporaryIdentity` and hands out a key or its
//! wrap, or a function in another module, is a reviewed edit of this file and
//! not a case the rule has to know about.
//!
//! It also fails on a line of an unknown kind, on an empty or truncated list,
//! and on a reviewed line that is no longer in the list (a stale allowlist
//! forbids nothing). Every shape that a review found is a planted line in the
//! tests below and must fire; they are permanent adversarial fixtures.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

const LIST_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/public_items.txt");

const GUARDED: [&str; 4] = [
    "VerifiedLinkingBundle",
    "CanonicalLinkingBundle",
    "VerifiedLinkingTarget",
    "TemporaryIdentity",
];

/// The first word of every kind of line of `public_items.txt` (its header).
const KINDS: [&str; 14] = [
    "mod",
    "struct",
    "enum",
    "variant",
    "field",
    "fn",
    "const",
    "static",
    "type",
    "trait",
    "trait-item",
    "impl",
    "derive",
    "use",
];

/// The reviewed lines of the public list that name a guarded type, exact.
///
/// **Changing this list needs a security review.** Adding a line here is
/// how a new way to build a witness, to read the temporary identity's secrets,
/// or to convert out of it enters the crate: the lines that exist are the
/// checks (`check_keys`, `verify`, `verify_for_code`, `from_verified_bundle`,
/// `sign_linking_bundle`, `generate`), the accessors of public data, the three
/// proofs signed inside `TemporaryIdentity`, the nonce borrow, and the derives
/// and impls `Clone`, `Debug` and `ZeroizeOnDrop`. None hands out a key.
///
/// `VerifiedLinkingTarget::public_bundle` is crate-private (a public bundle would
/// let a caller start an unbound account-only session to the temporary identity);
/// the surface has the two
/// provisioning entries: `ProvisioningSession::start` takes the target and
/// `UnboundProvisioning::open` borrows the temporary identity as the receiver.
/// Neither hands out a key: the session seals one message and opens one reply,
/// and the open lends the frame only.
///
/// `generate_with_registration_id` is the `test-support` twin of
/// `generate`: same body, the chosen id instead of a drawn one. It exists only
/// when the `test-support` feature is on, a product edge that enables that
/// feature fails `tools/guards` (`crypto-test-support`), and it hands out no key.
///
/// `sign_linking_confirm` (ADR 0025 sections 2.1 and 2.6.8) is the
/// third proof: it returns the 64-byte `LinkingConfirmProof` over the confirm
/// bytes `pigeon-proto` builds, for the queue the temporary identity derives
/// itself, and hands out no key.
const REVIEWED_LINES: [&str; 48] = [
    "const fn identity_records::linking_bundle::target::VerifiedLinkingTarget::temporary_id(&self)->&LinkingTemporaryId",
    "const fn identity_records::linking_bundle::target::VerifiedLinkingTarget::device_id(&self)->DeviceId",
    "const fn identity_records::linking_bundle::target::VerifiedLinkingTarget::device_key(&self)->&DeviceAuthPublicKey",
    "const fn identity_records::linking_bundle::temporary::TemporaryIdentity::device_auth_public_key(&self)->&DeviceAuthPublicKey",
    "const fn identity_records::linking_bundle::temporary::TemporaryIdentity::identity_public_key(&self)->&IdentityPublicKey",
    "const fn identity_records::linking_bundle::temporary::TemporaryIdentity::registration_id(&self)->RegistrationId",
    "const fn identity_records::linking_bundle::verified::CanonicalLinkingBundle::temporary_id(&self)->&LinkingTemporaryId",
    "const fn identity_records::linking_bundle::verified::CanonicalLinkingBundle::created_at_ms(&self)->u64",
    "const fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::temporary_id(&self)->&LinkingTemporaryId",
    "const fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::created_at_ms(&self)->u64",
    "const fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::device_auth_public_key(&self)->&DeviceAuthPublicKey",
    "const fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::device_id(&self)->DeviceId",
    "const fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::identity_public_key(&self)->&IdentityPublicKey",
    "const fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::registration_id(&self)->RegistrationId",
    "derive Clone for identity_records::linking_bundle::target::VerifiedLinkingTarget",
    "derive Clone for identity_records::linking_bundle::verified::CanonicalLinkingBundle",
    "derive Clone for identity_records::linking_bundle::verified::VerifiedLinkingBundle",
    "fn identity_records::linking_bundle::bundle::LinkingBundle::check_keys(self)->Result<CanonicalLinkingBundle,LinkingBundleError>",
    "fn identity_records::linking_bundle::close_proof::LinkingCloseProof::verify(&self,bundle:&VerifiedLinkingBundle,node_peer_id:&[u8],nonce:&ChallengeNonce)->Result<(),MailboxProofError>",
    "fn identity_records::linking_bundle::target::VerifiedLinkingTarget::from_verified_bundle(bundle:&VerifiedLinkingBundle)->Result<Self,LinkingBundleError>",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::temporary_id(&self)->LinkingTemporaryId",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::generate(clock:&dyn Clock)->Result<Self,LinkingBundleError>",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::generate_with_registration_id(clock:&dyn Clock,registration_id:RegistrationId)->Result<Self,LinkingBundleError>",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::kyber_prekey_id(&self)->u32",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::nonce_matches(&self,candidate:&[u8])->bool",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::sign_intro_read(&self,node_peer_id:&[u8],challenge_nonce:&ChallengeNonce)->Result<IntroReadProof,MailboxProofError>",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::sign_linking_close(&self,node_peer_id:&[u8],challenge_nonce:&ChallengeNonce)->Result<LinkingCloseProof,MailboxProofError>",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::sign_linking_confirm(&self,node_peer_id:&[u8],challenge_nonce:&ChallengeNonce,names:&IntroBlobNames)->Result<LinkingConfirmProof,MailboxProofError>",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::signed_prekey_id(&self)->u32",
    "fn identity_records::linking_bundle::temporary::TemporaryIdentity::with_nonce<R>(&self,show:impl FnOnce(&[u8;LINKING_NONCE_BYTES])->R)->R",
    "fn identity_records::linking_bundle::temporary::sign_linking_bundle(identity:&TemporaryIdentity,created_at_ms:u64)->Result<VerifiedLinkingBundle,LinkingBundleError>",
    "fn identity_records::linking_bundle::verified::CanonicalLinkingBundle::as_bytes(&self)->&[u8;LINKING_BUNDLE_BYTES]",
    "fn identity_records::linking_bundle::verified::CanonicalLinkingBundle::verify(self)->Result<VerifiedLinkingBundle,LinkingBundleError>",
    "fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::as_bytes(&self)->&[u8;LINKING_BUNDLE_BYTES]",
    "fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::fingerprint(&self)->LinkingFingerprint",
    "fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::intro_queue_key(&self)->IntroQueueKey",
    "fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::to_wire(&self)->LinkingBundleBytes",
    "fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::verify(bundle:LinkingBundle)->Result<Self,LinkingBundleError>",
    "fn identity_records::linking_bundle::verified::VerifiedLinkingBundle::verify_for_code(bundle:LinkingBundle,code_account_id:&[u8;ACCOUNT_ID_BYTES],code_fingerprint:&LinkingFingerprint)->Result<Self,LinkingBundleError>",
    "impl ZeroizeOnDrop for identity_records::linking_bundle::temporary::TemporaryIdentity",
    "impl fmt::Debug for identity_records::linking_bundle::verified::CanonicalLinkingBundle",
    "impl fmt::Debug for identity_records::linking_bundle::verified::VerifiedLinkingBundle",
    "struct identity_records::linking_bundle::target::VerifiedLinkingTarget",
    "struct identity_records::linking_bundle::temporary::TemporaryIdentity",
    "struct identity_records::linking_bundle::verified::CanonicalLinkingBundle",
    "struct identity_records::linking_bundle::verified::VerifiedLinkingBundle",
    "fn session::linking::initiator::ProvisioningSession::start(own:&IdentityPrivateKey,own_keys:&AccountKeys,own_device_id:DeviceId,registration_id:RegistrationId,target:&VerifiedLinkingTarget,clock:Arc<dyn Clock>)->Result<Self,ProvisioningError>",
    "fn session::linking::responder::UnboundProvisioning<'a>::open(identity:&'a TemporaryIdentity,sender_identity:&IdentityPublicKey,sender_claim:&ClaimedPqKeyHash,sender_device_id:DeviceId,ciphertext:&[u8],clock:Arc<dyn Clock>)->Result<Self,ProvisioningError> in impl<'a>",
];

/// Every violation of the rule in `list`.
fn violations(list: &str) -> Vec<String> {
    let lines: Vec<&str> = list
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        // An item behind the `test-support` feature has the same line with a prefix.
        .map(|line| line.strip_prefix("test-support ").unwrap_or(line))
        .collect();
    let mut found = Vec::new();
    for line in &lines {
        // An `impl<O:Bound>` line of a generic type starts with its kind, then the generics.
        let first = line.split_whitespace().next().unwrap_or_default();
        let first = first.split('<').next().unwrap_or_default();
        if !KINDS.contains(&first) {
            found.push(format!("unknown kind of line: {line}"));
        }
        let names_guarded = GUARDED.iter().any(|guarded| line.contains(guarded));
        if names_guarded && !REVIEWED_LINES.contains(line) {
            found.push(format!(
                "a line naming a guarded type is not reviewed: {line}"
            ));
        }
    }
    for reviewed in REVIEWED_LINES {
        if !lines.contains(&reviewed) {
            found.push(format!(
                "a reviewed line is no longer in the list: {reviewed}"
            ));
        }
    }
    found
}

fn the_list() -> String {
    fs::read_to_string(LIST_PATH).expect("public_items.txt is checked in")
}

#[test]
fn the_checked_in_list_obeys_the_rule() {
    assert_eq!(violations(&the_list()), Vec::<String>::new());
}

/// The violations of the checked-in list with `planted` appended.
fn with(planted: &str) -> Vec<String> {
    violations(&format!("{}\n{planted}\n", the_list()))
}

fn assert_fires(planted: &str) {
    let found = with(planted);
    assert!(
        found.iter().any(|violation| violation.contains(planted)),
        "the planted line was not refused: {planted}\nviolations: {found:?}"
    );
}

fn assert_all_fire(planted: &[&str]) {
    for line in planted {
        assert_fires(line);
    }
}

const WITNESS: &str = "identity_records::linking_bundle::verified::VerifiedLinkingBundle";
const SECRET_OWNER: &str = "identity_records::linking_bundle::temporary::TemporaryIdentity";
const TEMPORARY: &str = "identity_records::linking_bundle::temporary";

// A method that hands out a key, and a witness built from parts.

#[test]
fn a_function_that_hands_out_the_device_key_is_refused() {
    assert_fires(&format!(
        "const fn {SECRET_OWNER}::device_auth_key(&self)->&DeviceAuthKey"
    ));
}

#[test]
fn a_constructor_of_a_witness_from_parts_is_refused() {
    assert_fires(&format!(
        "fn {WITNESS}::from_parts(bundle:LinkingBundle)->Result<Self,LinkingBundleError>"
    ));
}

// Trait-impl constructors, closure exits, other modules.

#[test]
fn trait_impls_and_derives_on_a_guarded_type_are_refused() {
    assert_all_fire(&[
        &format!("impl From<[u8;1881]> for {WITNESS}"),
        &format!("impl TryFrom<&[u8]> for {WITNESS}"),
        &format!("impl Default for {WITNESS}"),
        &format!("impl FromStr for {WITNESS}"),
        &format!("impl Deserialize<'de> for {WITNESS}"),
        &format!("impl From<u8> for {SECRET_OWNER}"),
        "derive Deserialize for identity_records::linking_bundle::target::VerifiedLinkingTarget",
        &format!("derive Default for {SECRET_OWNER}"),
        &format!("derive Clone for {SECRET_OWNER}"),
    ]);
}

#[test]
fn a_trait_method_that_returns_a_witness_is_refused() {
    assert_fires("trait-item util::Make::fn make(&self)->VerifiedLinkingBundle");
}

#[test]
fn closure_exits_are_refused() {
    assert_all_fire(&[
        &format!(
            "fn {SECRET_OWNER}::with_device_key<R>(&self,show:impl FnOnce(&DeviceAuthKey)->R)->R"
        ),
        &format!(
            "fn {SECRET_OWNER}::with_scalar<R>(&self,show:impl FnOnce(&Secret<[u8;32]>)->R)->R"
        ),
        "fn util::build<R>(show:impl FnOnce(VerifiedLinkingBundle)->R)->R",
    ]);
}

#[test]
fn a_function_outside_the_linking_module_that_returns_a_witness_is_refused() {
    assert_fires(
        "fn session::linking::start(bytes:&[u8])->Result<VerifiedLinkingTarget,CryptoError>",
    );
}

#[test]
fn a_witness_inside_another_return_shape_is_refused() {
    assert_all_fire(&[
        "fn util::a()->Option<VerifiedLinkingBundle>",
        "fn util::b()->(u8,CanonicalLinkingBundle)",
        "fn util::c()->Box<dyn Fn()->VerifiedLinkingTarget>",
        "fn util::d()->Vec<TemporaryIdentity>",
        &format!("fn {WITNESS}::e()->Option<Self>"),
        &format!("const fn {SECRET_OWNER}::f()->Self"),
    ]);
}

#[test]
fn a_public_field_a_const_or_a_re_export_of_a_guarded_type_is_refused() {
    assert_all_fire(&[
        &format!("field {WITNESS}.bundle:LinkingBundle"),
        &format!("field {SECRET_OWNER}.nonce:[u8;16]"),
        "const util::WITNESS:VerifiedLinkingBundle",
        "use util::Alias=identity_records::linking_bundle::verified::VerifiedLinkingBundle",
        "type util::Alias=VerifiedLinkingBundle",
    ]);
}

// A key or its wrap handed out by a function that is not a method of
// the secret type, and a conversion out of it.

#[test]
fn a_free_function_that_hands_out_the_device_key_of_a_temporary_identity_is_refused() {
    assert_fires(&format!(
        "fn {TEMPORARY}::device_key_of(identity:&TemporaryIdentity)->&DeviceAuthKey"
    ));
}

#[test]
fn a_free_function_that_wraps_the_device_key_of_a_temporary_identity_is_refused() {
    assert_fires(&format!(
        "fn {TEMPORARY}::wrap_device_key(identity:&TemporaryIdentity,root_key:&RootKey)->Result<WrappedDeviceAuthKey,LocalProtectionError>"
    ));
}

#[test]
fn a_method_of_the_key_type_that_reads_a_temporary_identity_is_refused() {
    assert_fires("fn device_auth::DeviceAuthKey::of_temporary(identity:&TemporaryIdentity)->&Self");
}

#[test]
fn a_trait_method_that_reads_the_key_out_of_a_temporary_identity_is_refused() {
    assert_fires("trait-item util::KeyOf::fn key(identity:&TemporaryIdentity)->&DeviceAuthKey");
}

#[test]
fn a_from_impl_out_of_a_temporary_identity_is_refused() {
    assert_all_fire(&[
        "impl From<&TemporaryIdentity> for device_auth::DeviceAuthKey",
        "impl From<&TemporaryIdentity> for local_protection::device_key_wrap::WrappedDeviceAuthKey",
    ]);
}

// Silent-pass cases of the guard itself.

#[test]
fn the_nonce_closure_stays_allowed() {
    let line = format!(
        "fn {SECRET_OWNER}::with_nonce<R>(&self,show:impl FnOnce(&[u8;LINKING_NONCE_BYTES])->R)->R"
    );
    assert!(REVIEWED_LINES.contains(&line.as_str()));
    assert_eq!(violations(&the_list()), Vec::<String>::new());
}

#[test]
fn an_unknown_kind_of_line_is_refused() {
    assert_fires("macro util::make_witness");
}

#[test]
fn an_empty_list_fails_loudly() {
    assert_eq!(violations("").len(), REVIEWED_LINES.len());
}

#[test]
fn a_reviewed_line_that_is_gone_fails_loudly() {
    let list = the_list();
    let kept: Vec<&str> = list
        .lines()
        .filter(|line| !line.contains("::sign_linking_bundle"))
        .collect();
    let found = violations(&kept.join("\n"));
    assert!(
        found
            .iter()
            .any(|v| v.contains("sign_linking_bundle") && v.contains("no longer in the list")),
        "{found:?}"
    );
}

#[test]
fn a_comment_or_blank_line_is_not_a_line_of_the_list() {
    let found = violations(&format!(
        "# fn x()->VerifiedLinkingBundle\n\n{}",
        the_list()
    ));
    assert_eq!(found, Vec::<String>::new());
}
