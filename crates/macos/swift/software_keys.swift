// SPDX-License-Identifier: AGPL-3.0-only
//
// For the tests of `src/sys/chip/tests.rs` only: `deriveKemHalf` and `deriveEcdhHalf`, the functions
// the chip keys go through, with software keys of known bytes, so their output can be compared with
// the vectors of `crates/crypto/tests/vectors/factor_hybrid_kat.txt`. It has its own object file in
// the static library, which a program that does not name the function never links.

import CryptoKit
import Foundation

/// Reads 32 bytes of `scalar`, 64 of `seed` (d, then z, FIPS 203 algorithm 16), 65 of `peer` and
/// 1568 of `ciphertext`; writes as `pigeon_chip_derive` does.
@_cdecl("pigeon_chip_test_software_derive")
public func pigeonChipTestSoftwareDerive(
    _ scalar: UnsafePointer<UInt8>, _ seed: UnsafePointer<UInt8>,
    _ peer: UnsafePointer<UInt8>, _ ciphertext: UnsafePointer<UInt8>,
    _ ecdh: UnsafeMutablePointer<UInt8>, _ ecdhWritten: UnsafeMutablePointer<UInt>,
    _ kem: UnsafeMutablePointer<UInt8>, _ kemWritten: UnsafeMutablePointer<UInt>
) -> Int32 {
    guard #available(macOS 26.0, *) else { return Answer.absent.rawValue }
    let scalarBytes = UnsafeRawBufferPointer(start: scalar, count: 32)
    let seedBytes = UnsafeRawBufferPointer(start: seed, count: 64)
    let point = UnsafeRawBufferPointer(start: peer, count: peerPointLength)
    guard let ecdhKey = try? P256.KeyAgreement.PrivateKey(rawRepresentation: scalarBytes) else {
        return Answer.loadEcdhKey.rawValue
    }
    guard let kemKey = try? MLKEM1024.PrivateKey(seedRepresentation: seedBytes, publicKey: nil) else {
        return Answer.loadKemKey.rawValue
    }
    guard let peerKey = try? P256.KeyAgreement.PublicKey(x963Representation: point) else {
        return Answer.peerPoint.rawValue
    }
    let kemAnswer = deriveKemHalf(
        kemKey, ciphertext: Data(bytes: ciphertext, count: ciphertextLength),
        to: Output(bytes: kem, written: kemWritten))
    guard kemAnswer == .done else { return kemAnswer.rawValue }
    return deriveEcdhHalf(ecdhKey, peer: peerKey, to: Output(bytes: ecdh, written: ecdhWritten)).rawValue
}
