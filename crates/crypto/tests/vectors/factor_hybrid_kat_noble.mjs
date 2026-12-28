// SPDX-License-Identifier: AGPL-3.0-only
// Oracle 2 of factor_hybrid_kat.txt (ADR 0008 section 2.11): @noble/post-quantum
// 0.8.1 (ML-KEM-1024) with @noble/curves 2.5.2 and @noble/hashes 2.5.1, which
// share no code with RustCrypto or libsignal. Run by reproduce.sh in a pinned,
// non-root node image; arguments: the RFC 9380 J.1.1 TSV and the directory of the
// NIST ACVP cases of ML-KEM-1024. Test tooling, not product code.
import { readFileSync } from 'node:fs';
import { p256, p256_hasher } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const KIND = 'macos-se-hybrid';
const te = new TextEncoder();
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const seq = (start, len) => Uint8Array.from({ length: len }, (_, i) => (start + i) & 0xff);
const cat = (...parts) => Uint8Array.from(Buffer.concat(parts));
const hkdf32 = (ikm, info) => hkdf(sha256, ikm, undefined, info, 32);
const h2c = (dst, msg) => p256_hasher.hashToCurve(msg, { DST: dst }).toBytes(false);
const out = (k, v) => console.log(`${k} = ${v}`);
const rows = (path) => readFileSync(path, 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
const must = (ok, what) => { if (!ok) throw new Error(what); };

let n = 0;
for (const line of rows(process.argv[2])) {
  const [m, x, y] = line.split('\t');
  must(hex(h2c('QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_', unhex(m))) === '04' + x + y, 'RFC 9380 J.1.1 msg ' + m);
  n++;
}
must(n === 5, `expected 5 RFC 9380 J.1.1 vectors, read ${n}`);
console.log(`# rfc9380_j11_vectors_matched = ${n}`);
n = 0;
for (const line of rows(`${process.argv[3]}/acvp_keygen.txt`)) {
  const [id, d, z, ek, dk] = line.split(' ');
  const pair = ml_kem1024.keygen(cat(unhex(d), unhex(z)));
  must(hex(pair.publicKey) === ek.toLowerCase() && hex(pair.secretKey) === dk.toLowerCase(), 'ACVP key generation ' + id);
  n++;
}
for (const line of rows(`${process.argv[3]}/acvp_encap.txt`)) {
  const [id, ek, m, c, k] = line.split(' ');
  const got = ml_kem1024.encapsulate(unhex(ek), unhex(m));
  must(hex(got.cipherText) === c.toLowerCase() && hex(got.sharedSecret) === k.toLowerCase(), 'ACVP encapsulation ' + id);
  n++;
}
must(n === 50, `expected 50 ACVP cases, read ${n}`);
console.log(`# acvp_ml_kem_1024_cases_matched = ${n}`);

const label = te.encode(`pigeon.factor.${KIND}.v1`);
const info = (ciphertext) => cat(label, Uint8Array.of(0), ciphertext);
const scalar = seq(0x40, 32);
const dst = `pigeon.factor.${KIND}.peer.v1`;
const peer = h2c(dst, new Uint8Array(0));
const ecdh = p256.getSharedSecret(scalar, peer, true).slice(1);
out('device_scalar', hex(scalar));
out(`${KIND}.peer_dst`, dst);
out(`${KIND}.peer_pub`, hex(peer));
out(`${KIND}.ecdh`, hex(ecdh));

const [d, z, m] = [seq(0xa0, 32), seq(0xc0, 32), seq(0xe0, 32)];
const { publicKey, secretKey } = ml_kem1024.keygen(cat(d, z));
const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, m);
must(hex(ml_kem1024.decapsulate(cipherText, secretKey)) === hex(sharedSecret), 'decapsulation');
out('kem.d', hex(d));
out('kem.z', hex(z));
out('kem.m', hex(m));
out('kem.public_key', hex(publicKey));
out('kem.secret_key', hex(secretKey));
out('kem.ciphertext', hex(cipherText));
out('kem.secret', hex(sharedSecret));

const factor = hkdf32(cat(ecdh, sharedSecret), info(cipherText));
out(`${KIND}.factor`, hex(factor));
for (const at of [0, 1567]) {
  const changed = Uint8Array.from(cipherText);
  changed[at] ^= 1;
  const rejected = ml_kem1024.decapsulate(changed, secretKey);
  out(`changed_${at}.kem_secret`, hex(rejected));
  out(`changed_${at}.factor`, hex(hkdf32(cat(ecdh, rejected), info(changed))));
}
out('not.swapped.factor', hex(hkdf32(cat(sharedSecret, ecdh), info(cipherText))));
out('not.unbound.factor', hex(hkdf32(cat(ecdh, sharedSecret), label)));
out('not.unseparated.factor', hex(hkdf32(cat(ecdh, sharedSecret), cat(label, cipherText))));
out(`common.${KIND}.factor`, hex(hkdf32(seq(0x20, 64), info(cipherText))));
const pwKey = unhex('00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19');
out(`chain.A_1MiB.${KIND}.unlock_v1.wrap_key`, hex(hkdf32(cat(pwKey, factor), te.encode('pigeon.unlock.v1'))));
