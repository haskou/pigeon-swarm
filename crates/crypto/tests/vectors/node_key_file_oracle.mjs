// SPDX-License-Identifier: AGPL-3.0-only
// Oracle of the sealed node key files (ADR 0031 sections 5.2, 5.8 and 6.2, ADR 0013
// rows 11 and 37 to 39 and 40): Node's own `node:crypto` (OpenSSL AES-256-GCM,
// HKDF-SHA-256 and SHA-256), no code shared with the `hkdf`, `aes-gcm` or
// libsignal crates. Test tooling, not product code.
//   node node_key_file_oracle.mjs          print the rows (`key = value`) of each file
//   node node_key_file_oracle.mjs <file>   check node_key_file.txt or pnet_key_file.txt,
//                                          exit 1 on any mismatch or another file name
// Inputs of node_key_file.txt (test values, not keys of any node): operator key = 40 41 .. 5f;
// R = a0 a1 .. bf for every hedged draw; process start time 1792800000123 ms;
// network id of the private instance = 10 11 .. 1f (16 bytes).
// The file of each row is the one a fresh process seals, in this order:
//   node-secret-public   row 39 counter 0, public instance (n = 0)
//   node-secret-private  row 39 counter 1, the private instance
//   identity-private     row 40 counter 0, S = NHK of the node secret that
//                        node-secret-private holds, the private instance
// Inputs of pnet_key_file.txt (public test values): the operator key and the pnet key are
// the two 32-byte ASCII texts below; the same R; network id = "private".
//   pnet-private         the pnet key of that network
// Layout: version 0x01 | kind | n | network id | nonce (12) | ciphertext (32) |
// tag (16); AAD = "pigeon.node.sealed-key.v1" | version | kind | n | network id.
// Kind 0x01 is the identity seed, 0x02 the node secret, 0x03 the pnet key.
import { createCipheriv, createHash, hkdfSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';

const counting = (first, length) => Buffer.from(Array.from({ length }, (_, i) => (first + i) & 0xff));
const u64be = (value) => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const u16be = (value) => {
  const bytes = Buffer.alloc(2);
  bytes.writeUInt16BE(value);
  return bytes;
};

// Plain HKDF, no salt (RFC 5869: a zero-length salt is the hash length of zeros).
const plain = (ikm, label) => Buffer.from(hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from(label), 32));
// The hedged derivation of ADR 0013 section 3.2: salt R, IKM S || X, info domain || 0x00 || context.
const hedged = (length, r, ikm, label, context) =>
  Buffer.from(hkdfSync('sha256', ikm, r, Buffer.concat([Buffer.from(label), Buffer.from([0]), context]), length));

const OPERATOR_KEY = counting(0x40, 32);
const R = counting(0xa0, 32);
const START_MILLIS = 1792800000123;
const NETWORK_ID = counting(0x10, 16);
const KIND_IDENTITY = 0x01;
const KIND_NODE_SECRET = 0x02;
const KIND_PNET = 0x03;
const PNET_OPERATOR_KEY = Buffer.from('pigeon-test-operator-key-public!');
const PNET_KEY = Buffer.from('pigeon-test-pnet-key-not-secret!');
const PNET_NETWORK_ID = Buffer.from('private');

const operatorHedgeKey = (operatorKey) => plain(operatorKey, 'pigeon.random.operator-hedge-key.v1');
const OHK = operatorHedgeKey(OPERATOR_KEY);

const header = (kind, networkId) => Buffer.concat([Buffer.from([0x01, kind, networkId.length]), networkId]);
const aadOf = (kind, networkId) => Buffer.concat([Buffer.from('pigeon.node.sealed-key.v1'), header(kind, networkId)]);
// Rows 39 and 40: u64 BE start || u64 BE counter || u8 len(network id) || network id.
const processContext = (counter, networkId) =>
  Buffer.concat([u64be(START_MILLIS), u64be(counter), Buffer.from([networkId.length]), networkId]);

const seal = (kind, networkId, plaintext, operatorKey = OPERATOR_KEY) => {
  const aad = aadOf(kind, networkId);
  const nonce = hedged(12, R, Buffer.concat([operatorHedgeKey(operatorKey), plaintext]), 'pigeon.random.node-file-nonce.v1',
    Buffer.concat([u16be(aad.length), aad]));
  const cipher = createCipheriv('aes-256-gcm', operatorKey, nonce);
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([header(kind, networkId), nonce, body, cipher.getAuthTag()]);
};

const locator = (networkId) => createHash('sha256').update(networkId).digest('hex');

const nodeSecretPublic = hedged(32, R, OHK, 'pigeon.random.node-secret.v1', processContext(0, Buffer.alloc(0)));
const nodeSecretPrivate = hedged(32, R, OHK, 'pigeon.random.node-secret.v1', processContext(1, NETWORK_ID));
const nhkPrivate = plain(nodeSecretPrivate, 'pigeon.random.node-hedge-key.v1');
const identitySeedPrivate = hedged(32, R, nhkPrivate, 'pigeon.random.node-identity-key.v1', processContext(0, NETWORK_ID));

const rows = {
  'operator-key': OPERATOR_KEY,
  'network-id': NETWORK_ID,
  'operator-hedge-key': OHK,
  'node-secret-public-value': nodeSecretPublic,
  'node-secret-public': seal(KIND_NODE_SECRET, Buffer.alloc(0), nodeSecretPublic),
  'node-secret-private-value': nodeSecretPrivate,
  'node-secret-private': seal(KIND_NODE_SECRET, NETWORK_ID, nodeSecretPrivate),
  'node-hedge-key-private': nhkPrivate,
  'identity-seed-private': identitySeedPrivate,
  'identity-private': seal(KIND_IDENTITY, NETWORK_ID, identitySeedPrivate),
  'locator-private': locator(NETWORK_ID),
};
const pnetRows = {
  'operator-key': PNET_OPERATOR_KEY,
  'pnet-key': PNET_KEY,
  'network-id': PNET_NETWORK_ID,
  'locator': locator(PNET_NETWORK_ID),
  'pnet-private': seal(KIND_PNET, PNET_NETWORK_ID, PNET_KEY, PNET_OPERATOR_KEY),
};
// A locator is text, every other value is bytes.
const print = (table) => Object.entries(table).map(([key, value]) =>
  `${key} = ${typeof value === 'string' ? value : value.toString('hex')}`);
const files = { 'node_key_file.txt': print(rows), 'pnet_key_file.txt': print(pnetRows) };

if (process.argv.length > 2) {
  const printed = files[basename(process.argv[2])];
  if (printed === undefined) {
    console.error(`no rows for this file name, expected one of: ${Object.keys(files).join(', ')}`);
    process.exit(1);
  }
  const stored = readFileSync(process.argv[2], 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
  if (JSON.stringify(stored) !== JSON.stringify(printed)) {
    console.error('MISMATCH between the file and the oracle');
    process.exit(1);
  }
  console.log(`ok: ${printed.length} rows match (node ${process.versions.node}, OpenSSL ${process.versions.openssl})`);
} else {
  console.log(Object.entries(files).map(([name, printed]) => `# ${name}\n${printed.join('\n')}`).join('\n'));
}
