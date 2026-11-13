#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for tests/vectors/linking_bundle_v1.txt (ADR 0025, PS-594).

Checks the frozen bundle and close proof with no libsignal and no RustCrypto:
SHA-256 and SHA-512 from the standard library, and RFC 8032 Ed25519
verification written out in plain integers, with the XEdDSA conversion of the
Curve25519 key (y = (u - 1) / (u + 1), the sign bit from the top bit of the
signature). It re-derives the account id, the fingerprint, the intro queue key
and the layout offsets, and verifies the bundle signature, the two prekey
signatures and the close proof. It also checks the negative A4 vectors (the
`a4_*` entries, PS-619): bundles whose bundle signature is a valid signature of
the identity key over another account than the one the key hashes to.

Usage: python3 linking_bundle_oracle.py linking_bundle_v1.txt [mirror file ...]
"""
import hashlib, sys
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
def inv(x): return pow(x, p - 2, p)
Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202
By = 46316835694926478169428394003475163141307993866256225615783033603165251855960
def add(P, Q):
    x1,y1=P; x2,y2=Q
    x3=(x1*y2+x2*y1)*inv(1+d*x1*x2*y1*y2)%p
    y3=(y1*y2+x1*x2)*inv(1-d*x1*x2*y1*y2)%p
    return (x3,y3)
def mul(P, n):
    R=(0,1)
    while n:
        if n&1: R=add(R,P)
        P=add(P,P); n>>=1
    return R
def recover_x(y, sign):
    x2=(y*y-1)*inv(d*y*y+1)%p
    x=pow(x2,(p+3)//8,p)
    if (x*x-x2)%p: x=x*pow(2,(p-1)//4,p)%p
    if (x*x-x2)%p: return None
    if x&1!=sign: x=p-x
    return x
def decode_point(b):
    y=int.from_bytes(b,'little'); sign=y>>255; y&=(1<<255)-1
    x=recover_x(y,sign); return (x,y)
def xeddsa_verify(u33, msg, sig):
    assert u33[0]==5 and len(u33)==33
    u=int.from_bytes(u33[1:],'little') & ((1<<255)-1)
    y=(u-1)*inv(u+1)%p
    sign=sig[63]>>7
    A_bytes=(y|(sign<<255)).to_bytes(32,'little')
    s_bytes=bytearray(sig[32:]); s_bytes[31]&=0x7f
    s=int.from_bytes(s_bytes,'little')
    if s>=L: return False
    R=decode_point(sig[:32]); A=decode_point(A_bytes)
    h=int.from_bytes(hashlib.sha512(sig[:32]+A_bytes+msg).digest(),'little')%L
    lhs=mul((Bx,By),s); rhs=add(R,mul(A,h))
    return lhs==rhs
vec={}
for line in open(sys.argv[1]):
    if '=' in line and not line.startswith('#'):
        k,v=line.strip().split('=',1); vec[k]=bytes.fromhex(v)
b=vec['bundle']; assert len(b)==1881
ident=b[1:34]; dev=b[34:67]
assert vec['identity_public_key']==ident and vec['device_auth_public_key']==dev
acct=hashlib.sha256(b"pigeon.account-id.v1"+ident).digest()
assert acct==vec['account_id'], "account"
fp=hashlib.sha256(b"pigeon.linking-fingerprint.v1"+b).digest()
assert fp==vec['fingerprint'], "fingerprint"
iq=hashlib.sha256(b"pigeon.intro-queue-key.v1"+acct+bytes([1])).digest()
assert iq==vec['intro_queue_key'], "queue key"
assert b[0]==1 and b[75]==5 and b[176]==0x0A
signed_prekey=b[75:108]; sps=b[108:172]; kyber=b[176:176+1569]; ks=b[1745:1809]; created=int.from_bytes(b[1809:1817],'big'); bs=b[1817:]
assert int.from_bytes(b[67:71],'big') in range(1,0x3FFD)
msg=b"pigeon.linking-bundle.v1"+acct+b[:1817]; assert len(msg)==1873
close = (b"pigeon.linking-close.v1" + bytes([len(vec['node_peer_id'])]) + vec['node_peer_id'] + acct + vec['nonce'])
checks = {
    "bundle signature": xeddsa_verify(ident, msg, bs),
    "signed prekey signature": xeddsa_verify(ident, signed_prekey, sps),
    "kyber prekey signature": xeddsa_verify(ident, kyber, ks),
    "close proof": xeddsa_verify(dev, close, vec["close_proof"]),
}

# Case A4 (PS-619): the bundle signature covers domain || X || bytes[0:1817]
# for an account X that is not SHA-256("pigeon.account-id.v1" || identity key).
# Each forged signature must be valid for X (it is a real signature by the
# identity key) and invalid for the derived account the node computes.
def check_a4(vec, label):
    a4_ident = vec['a4_identity_public_key']
    a4_derived = hashlib.sha256(b"pigeon.account-id.v1" + a4_ident).digest()
    a4_no_domain = hashlib.sha256(a4_ident).digest()
    a4_victim = vec['a4_victim_account_id']
    assert len(a4_victim) == 32
    assert a4_derived == vec['a4_derived_account_id'], "a4 derived account"
    assert a4_no_domain == vec['a4_no_domain_account_id'], "a4 hash without domain"
    assert len({a4_derived, a4_no_domain, a4_victim}) == 3, "a4 accounts differ"
    def a4_message(account, bundle): return b"pigeon.linking-bundle.v1" + account + bundle[:1817]
    a4 = {n: vec['a4_' + n + '_bundle'] for n in ('honest', 'victim', 'no_domain')}
    for n, bundle in a4.items():
        assert len(bundle) == 1881 and bundle[1:34] == a4_ident, n
        assert bundle[:1817] == a4['honest'][:1817], n + " signed part"
        assert int.from_bytes(bundle[1809:1817], 'big') == 1_800_000_000_000, n + " created_at"
        assert bundle[1817:] != a4['honest'][1817:] or n == 'honest', n + " signature"
        checks[label + " a4 " + n + " signed prekey signature"] = xeddsa_verify(a4_ident, bundle[75:108], bundle[108:172])
        checks[label + " a4 " + n + " kyber prekey signature"] = xeddsa_verify(a4_ident, bundle[176:1745], bundle[1745:1809])
    def a4_sig(n, account): return xeddsa_verify(a4_ident, a4_message(account, a4[n]), a4[n][1817:])
    checks[label + " a4 honest signature valid for the derived account"] = a4_sig('honest', a4_derived)
    checks[label + " a4 victim signature valid for the victim account"] = a4_sig('victim', a4_victim)
    checks[label + " a4 victim signature invalid for the derived account"] = not a4_sig('victim', a4_derived)
    checks[label + " a4 victim signature invalid for the other forged account"] = not a4_sig('victim', a4_no_domain)
    checks[label + " a4 no-domain signature valid for the hash without domain"] = a4_sig('no_domain', a4_no_domain)
    checks[label + " a4 no-domain signature invalid for the derived account"] = not a4_sig('no_domain', a4_derived)
    checks[label + " a4 no-domain signature invalid for the victim account"] = not a4_sig('no_domain', a4_victim)
check_a4(vec, "source")
# The node tests keep a byte-for-byte mirror of the a4_* entries (they cannot
# include a file of another crate): each extra file is checked the same way and
# must hold exactly the same a4_* values.
for extra in sys.argv[2:]:
    mirror = {}
    for line in open(extra):
        if '=' in line and not line.startswith('#'):
            k, v = line.strip().split('=', 1); mirror[k] = bytes.fromhex(v)
    a4_keys = sorted(k for k in vec if k.startswith('a4_'))
    assert sorted(mirror) == a4_keys, "the mirror holds exactly the a4 entries"
    assert all(mirror[k] == vec[k] for k in a4_keys), "the mirror equals the source"
    check_a4(mirror, "mirror")
for name, ok in checks.items():
    print(name, "OK" if ok else "FAIL")
print("created_at_ms", created)
sys.exit(0 if all(checks.values()) else 1)
