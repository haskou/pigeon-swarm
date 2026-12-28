// SPDX-License-Identifier: AGPL-3.0-only
// The calls of the `signing_domain_*`, `device_auth_*_domain`, `dual_*_domain`,
// `mailbox_key_sign_*_domain` and `mailbox_write_key_sign_*_domain` cases compile
// with a domain of the right key kind.
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::dual_signature::{DualSignature, dual_sign, dual_verify};
use pigeon_crypto::identity::{IdentityPrivateKey, IdentityPublicKey};
use pigeon_crypto::identity_pq::{IdentityPqKey, IdentityPqPublicKey};
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_proto::identity_records::DEVICE_LIST_DOMAIN;
use pigeon_proto::mailbox_v1::{MAILBOX_PUT_DOMAIN, MAILBOX_READ_DOMAIN};
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;
use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};

fn main() {
    fn device(
        key: &DeviceAuthKey,
        public: &DeviceAuthPublicKey,
        signature: &DeviceAuthSignature,
    ) {
        let domain: SigningDomain<DeviceAuth> = SESSION_BINDING_DOMAIN;
        let _ = key.sign_for_tests(domain, b"fields");
        let _ = public.verify(domain, b"fields", signature);
    }
    fn identity(key: &IdentityPrivateKey, key_pq: &IdentityPqKey) {
        let _ = dual_sign(key, key_pq, DEVICE_LIST_DOMAIN, b"fields");
    }
    fn dual(key: &IdentityPublicKey, key_pq: &IdentityPqPublicKey, signature: &DualSignature) {
        let _ = dual_verify(key, key_pq, None, DEVICE_LIST_DOMAIN, b"fields", signature);
    }
    fn mailbox(key: &MailboxKey, write_key: &MailboxWriteKey) {
        let _ = key.sign_for_tests(MAILBOX_READ_DOMAIN, b"fields");
        let _ = write_key.sign_for_tests(MAILBOX_PUT_DOMAIN, b"fields");
    }
    let _ = (device, identity, dual, mailbox);
}
