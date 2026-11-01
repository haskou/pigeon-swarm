// SPDX-License-Identifier: AGPL-3.0-only
// Oracle of the sealed mailbox keys (ADR 0001 [A23], ADR 0021 section 2.2, card PS-510):
// Node's own `node:crypto` (OpenSSL AES-256-GCM, X25519 and SHA-256), no code shared with
// libsignal or RustCrypto. Test tooling, not product code.
//   node mailbox_key_wrap_oracle.mjs             print the rows (`key = value`)
//   node mailbox_key_wrap_oracle.mjs <file>      check the file, exit 1 on any mismatch
// Inputs (test values, not keys of any profile): root key = 20 21 .. 3f; MK scalar = 40 41 .. 5f;
// WK scalar = 60 61 .. 7f; nonce of the MK record = a0 .. ab; nonce of the WK record = b0 .. bb.
// The received write key (card PS-864, ADR 0001 [A30]) seals the WK scalar for the same mailbox id
// and public half under its own label; nonce of that record = c0 .. cb.
import { createCipheriv, createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';

const counting = (first, length) => Buffer.from(Array.from({ length }, (_, i) => (first + i) & 0xff));
const PKCS8_X25519_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

// 0x05 type byte, then the X25519 u coordinate of the (clamped by OpenSSL) scalar.
const publicKeyOf = (scalar) => {
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_X25519_PREFIX, scalar]),
    format: 'der',
    type: 'pkcs8',
  });
  const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
  return Buffer.concat([Buffer.from([0x05]), Buffer.from(jwk.x, 'base64url')]);
};

const mailboxIdOf = (publicKey) =>
  createHash('sha256').update('pigeon.mailbox-id.v1').update(publicKey).digest();

// version (1) || nonce (12) || ciphertext (32) || tag (16); AAD = label || version || id || public.
const record = (rootKey, label, nonce, mailboxId, publicKey, scalar) => {
  const version = Buffer.from([1]);
  const aad = Buffer.concat([Buffer.from(label), version, mailboxId, publicKey]);
  const cipher = createCipheriv('aes-256-gcm', rootKey, nonce);
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(scalar), cipher.final()]);
  return Buffer.concat([version, nonce, body, cipher.getAuthTag()]);
};

const rootKey = counting(0x20, 32);
const mkScalar = counting(0x40, 32);
const wkScalar = counting(0x60, 32);
const mkPublic = publicKeyOf(mkScalar);
const wkPublic = publicKeyOf(wkScalar);
const mailboxId = mailboxIdOf(mkPublic);

const rows = {
  'root-key': rootKey,
  'mk-scalar': mkScalar,
  'mk-nonce': counting(0xa0, 12),
  'mk-public': mkPublic,
  'mailbox-id': mailboxId,
  'mk-record': record(rootKey, 'pigeon.store.mailbox-key.v1', counting(0xa0, 12), mailboxId, mkPublic, mkScalar),
  'wk-scalar': wkScalar,
  'wk-nonce': counting(0xb0, 12),
  'wk-public': wkPublic,
  'wk-record': record(rootKey, 'pigeon.store.mailbox-write-key.v1', counting(0xb0, 12), mailboxId, wkPublic, wkScalar),
  'received-nonce': counting(0xc0, 12),
  'received-record': record(rootKey, 'pigeon.store.received-write-key.v1', counting(0xc0, 12), mailboxId, wkPublic, wkScalar),
};
const printed = Object.entries(rows).map(([key, value]) => `${key} = ${value.toString('hex')}`);

if (process.argv.length > 2) {
  const stored = readFileSync(process.argv[2], 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
  if (JSON.stringify(stored) !== JSON.stringify(printed)) {
    console.error('MISMATCH between the file and the oracle');
    process.exit(1);
  }
  console.log(`ok: ${printed.length} rows match`);
} else {
  printed.forEach((line) => console.log(line));
}
