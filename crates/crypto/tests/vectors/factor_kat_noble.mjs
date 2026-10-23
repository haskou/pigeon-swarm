// SPDX-License-Identifier: AGPL-3.0-only
// Oracle 2 of ADR 0008 section 2.11: the factor vectors from @noble/curves 2.4.0
// and @noble/hashes 2.4.0, an implementation that shares no code with RustCrypto.
// Run by reproduce.sh in a pinned, non-root node image; argument: the RFC 9380
// J.1.1 TSV. Test tooling, not product code.
import { readFileSync } from 'node:fs';
import { p256, p256_hasher } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';

const te = new TextEncoder();
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const seq = (start, len) => Uint8Array.from({ length: len }, (_, i) => (start + i) & 0xff);
const hkdf32 = (ikm, info) => hkdf(sha256, ikm, undefined, te.encode(info), 32);
const h2c = (dst, msg) => p256_hasher.hashToCurve(msg, { DST: dst }).toBytes(false);
const out = (k, v) => console.log(`${k} = ${v}`);

let n = 0;
for (const line of readFileSync(process.argv[2], 'utf8').split('\n').filter((l) => l && !l.startsWith('#'))) {
  const [m, x, y] = line.split('\t');
  const got = hex(h2c('QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_', unhex(m)));
  if (got !== '04' + x + y) throw new Error('RFC 9380 J.1.1 mismatch for msg ' + m);
  n++;
}
console.log(`# rfc9380_j11_vectors_matched = ${n}`);
if (n !== 5) throw new Error(`expected 5 RFC 9380 J.1.1 vectors, read ${n}`);

const d = seq(0x40, 32);
out('device_scalar', hex(d));
out('device_pub', hex(p256.getPublicKey(d, false)));
for (const name of ['macos-se', 'windows-tpm']) {
  const dst = `pigeon.factor.${name}.peer.v1`;
  const peer = h2c(dst, new Uint8Array(0));
  out(`${name}.peer_dst`, dst);
  out(`${name}.peer_pub`, hex(peer));
  const raw = p256.getSharedSecret(d, peer, true).slice(1);
  out(`${name}.raw`, hex(raw));
  out(`${name}.factor`, hex(hkdf32(raw, `pigeon.factor.${name}.v1`)));
}
const key = seq(0x60, 32);
const input = te.encode('pigeon.factor.linux-tpm.input.v1');
const lraw = hmac(sha256, key, input);
out('linux-tpm.hmac_key', hex(key));
out('linux-tpm.input', hex(input));
out('linux-tpm.raw', hex(lraw));
out('linux-tpm.factor', hex(hkdf32(lraw, 'pigeon.factor.linux-tpm.v1')));
const rin = te.encode('pigeon.factor.windows-tpm-rsa.input.v1');
out('windows-tpm-rsa.input', hex(rin));
out('windows-tpm-rsa.digest', hex(sha256(rin)));
out('windows-tpm-rsa.raw', hex(seq(0, 256)));
out('windows-tpm-rsa.factor', hex(hkdf32(seq(0, 256), 'pigeon.factor.windows-tpm-rsa.v1')));
const stored = seq(0x80, 32);
out('os-keychain.raw', hex(stored));
out('os-keychain.factor', hex(hkdf32(stored, 'pigeon.factor.os-keychain.v1')));
for (const name of ['macos-se', 'windows-tpm', 'windows-tpm-rsa', 'linux-tpm', 'os-keychain'])
  out(`common.${name}.factor`, hex(hkdf32(seq(0x20, 32), `pigeon.factor.${name}.v1`)));
for (const [tag, pw] of [['A_256MiB', '446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db'], ['A_1MiB', '00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19']])
  out(`pwonly.${tag}.wrap_key`, hex(hkdf32(unhex(pw), 'pigeon.unlock.pwonly.v1')));
const peer = h2c('pigeon.factor.macos-se.peer.v1', new Uint8Array(0));
const factor = hkdf32(p256.getSharedSecret(d, peer, true).slice(1), 'pigeon.factor.macos-se.v1');
const ikm = new Uint8Array([...unhex('00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19'), ...factor]);
out('chain.A_1MiB.macos-se.unlock_v1.wrap_key', hex(hkdf32(ikm, 'pigeon.unlock.v1')));
