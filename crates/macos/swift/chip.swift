// SPDX-License-Identifier: AGPL-3.0-only
//
// The two keys of the kind `macos-se-hybrid` in the Secure Enclave, over CryptoKit (ADR 0004
// section 15, ADR 0008 section 2.7). Three C functions; the caller is `src/sys/chip.rs`.
//
// - Rust owns every buffer; no pointer is used after a function returns.
// - A secret stays in the function that asked for it and goes only through `copyHalf`, never into
//   a `Data`, an `Array` or a `String`. A key file is encrypted by the chip and is no secret.
// - A trap here ends the whole program, so nothing is unwrapped by force and every length is
//   checked before a pointer is read. The error of a call that throws is dropped: only the number
//   of the step crosses.

import CryptoKit
import Foundation
import Security

/// The answer of a call: done, or the step that failed. `ChipError` of `src/chip.rs` has the same numbers.
enum Answer: Int32, Error {
    case done = 0
    case absent = 1
    case inputLength = 2
    case accessControl = 3
    case makeEcdhKey = 4
    case makeKemKey = 5
    case ecdhKeyFileSize = 6
    case kemKeyFileSize = 7
    case publicKeySize = 8
    case loadEcdhKey = 9
    case loadKemKey = 10
    case peerPoint = 11
    case keyAgreement = 12
    case decapsulation = 13
    case ecdhHalfLength = 14
    case kemHalfLength = 15
}

let ecdhKeyFileLimit: UInt = 1024
let kemKeyFileLimit: UInt = 5120
let peerPointLength = 65
let ciphertextLength = 1568
let kemPublicKeyLength = 1568
let halfLength = 32

/// The place in Rust memory for bytes of a length that only this side knows.
struct Output {
    let bytes: UnsafeMutablePointer<UInt8>
    let written: UnsafeMutablePointer<UInt>
}

/// When the chip uses a new key: on this Mac only, after the first unlock since the start, with no
/// question. The value is given here, never taken from a default of the library.
private func accessControl() -> SecAccessControl? {
    SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [], nil)
}

/// Writes the length of `keyFile` and, when it is within `limit`, its bytes.
private func copyKeyFile(_ keyFile: Data, to output: Output, limit: UInt) -> Bool {
    output.written.pointee = UInt(keyFile.count)
    guard !keyFile.isEmpty, UInt(keyFile.count) <= limit else { return false }
    keyFile.copyBytes(to: output.bytes, count: keyFile.count)
    return true
}

/// The one step that copies a secret: straight from CryptoKit into the 32 bytes of `output`.
private func copyHalf<Secret: ContiguousBytes>(_ secret: Secret, to output: Output) -> Bool {
    secret.withUnsafeBytes { (source: UnsafeRawBufferPointer) -> Bool in
        output.written.pointee = UInt(source.count)
        guard source.count == halfLength, let first = source.baseAddress else { return false }
        UnsafeMutableRawPointer(output.bytes).copyMemory(from: first, byteCount: halfLength)
        return true
    }
}

/// Writes the ML-KEM-1024 secret.
@available(macOS 26.0, *)
func deriveKemHalf<Key: KEMPrivateKey>(_ key: Key, ciphertext: Data, to output: Output) -> Answer {
    guard let secret = try? key.decapsulate(ciphertext) else { return .decapsulation }
    return copyHalf(secret, to: output) ? .done : .kemHalfLength
}

/// Writes the x-coordinate of the P-256 result, big-endian.
@available(macOS 26.0, *)
func deriveEcdhHalf<Key: DiffieHellmanKeyAgreement>(
    _ key: Key, peer: Key.PublicKey, to output: Output
) -> Answer {
    guard let shared = try? key.sharedSecretFromKeyAgreement(with: peer) else { return .keyAgreement }
    return copyHalf(shared, to: output) ? .done : .ecdhHalfLength
}

@available(macOS 26.0, *)
private struct ChipKeys {
    let ecdh: SecureEnclave.P256.KeyAgreement.PrivateKey
    let kem: SecureEnclave.MLKEM1024.PrivateKey
}

/// Two new keys. Nothing is stored anywhere: a key lives on only in its key file.
@available(macOS 26.0, *)
private func makeKeys() -> Result<ChipKeys, Answer> {
    guard let access = accessControl() else { return .failure(.accessControl) }
    guard
        let ecdh = try? SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: true, accessControl: access)
    else { return .failure(.makeEcdhKey) }
    guard let kem = try? SecureEnclave.MLKEM1024.PrivateKey(accessControl: access) else {
        return .failure(.makeKemKey)
    }
    return .success(ChipKeys(ecdh: ecdh, kem: kem))
}

/// Uses the keys of two key files; `peer` is nil for the probe, which takes the public key of the
/// loaded P-256 key.
///
/// The ML-KEM key is loaded and used before the P-256 file is loaded. CryptoKit can end the program
/// (`try!` inside `SEP_P256.swift`) at some P-256 files, and the chip refuses a changed ML-KEM file at
/// the latest when the key is used, with an error.
@available(macOS 26.0, *)
private func deriveHalves(
    ecdhKeyFile: Data, peer: P256.KeyAgreement.PublicKey?, kemKeyFile: Data, ciphertext: Data,
    ecdh: Output, kem: Output
) -> Answer {
    guard let kemKey = try? SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: kemKeyFile) else {
        return .loadKemKey
    }
    let kemAnswer = deriveKemHalf(kemKey, ciphertext: ciphertext, to: kem)
    guard kemAnswer == .done else { return kemAnswer }
    guard let ecdhKey = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: ecdhKeyFile)
    else { return .loadEcdhKey }
    return deriveEcdhHalf(ecdhKey, peer: peer ?? ecdhKey.publicKey, to: ecdh)
}

/// Makes two keys and uses them again from their key files in memory, on the path of a real
/// question: the decapsulation of 1568 zero bytes and a key agreement with its own public key.
@available(macOS 26.0, *)
private func probeChip(ecdh: Output, kem: Output) -> Answer {
    switch makeKeys() {
    case .failure(let answer): return answer
    case .success(let made):
        return deriveHalves(
            ecdhKeyFile: made.ecdh.dataRepresentation, peer: nil, kemKeyFile: made.kem.dataRepresentation,
            ciphertext: Data(count: ciphertextLength), ecdh: ecdh, kem: kem)
    }
}

/// Makes two keys and writes their key files and the ML-KEM-1024 public key.
@available(macOS 26.0, *)
private func createKeys(
    ecdhKeyFile: Output, kemKeyFile: Output, kemPublicKey: UnsafeMutablePointer<UInt8>
) -> Answer {
    switch makeKeys() {
    case .failure(let answer): return answer
    case .success(let keys):
        guard copyKeyFile(keys.ecdh.dataRepresentation, to: ecdhKeyFile, limit: ecdhKeyFileLimit) else {
            return .ecdhKeyFileSize
        }
        guard copyKeyFile(keys.kem.dataRepresentation, to: kemKeyFile, limit: kemKeyFileLimit) else {
            return .kemKeyFileSize
        }
        let publicKey = keys.kem.publicKey.rawRepresentation
        guard publicKey.count == kemPublicKeyLength else { return .publicKeySize }
        publicKey.copyBytes(to: kemPublicKey, count: kemPublicKeyLength)
        return .done
    }
}

/// Writes 32 bytes to each of `ecdh` and `kem`.
@_cdecl("pigeon_chip_probe")
public func pigeonChipProbe(
    _ ecdh: UnsafeMutablePointer<UInt8>, _ ecdhWritten: UnsafeMutablePointer<UInt>,
    _ kem: UnsafeMutablePointer<UInt8>, _ kemWritten: UnsafeMutablePointer<UInt>
) -> Int32 {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable else { return Answer.absent.rawValue }
    return probeChip(
        ecdh: Output(bytes: ecdh, written: ecdhWritten), kem: Output(bytes: kem, written: kemWritten)
    ).rawValue
}

/// Writes at most `ecdhCapacity` and `kemCapacity` bytes of key file and 1568 bytes of public key.
@_cdecl("pigeon_chip_create")
public func pigeonChipCreate(
    _ ecdhKeyFile: UnsafeMutablePointer<UInt8>, _ ecdhCapacity: UInt,
    _ ecdhWritten: UnsafeMutablePointer<UInt>,
    _ kemKeyFile: UnsafeMutablePointer<UInt8>, _ kemCapacity: UInt,
    _ kemWritten: UnsafeMutablePointer<UInt>,
    _ kemPublicKey: UnsafeMutablePointer<UInt8>
) -> Int32 {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable else { return Answer.absent.rawValue }
    guard ecdhCapacity == ecdhKeyFileLimit, kemCapacity == kemKeyFileLimit else {
        return Answer.inputLength.rawValue
    }
    return createKeys(
        ecdhKeyFile: Output(bytes: ecdhKeyFile, written: ecdhWritten),
        kemKeyFile: Output(bytes: kemKeyFile, written: kemWritten), kemPublicKey: kemPublicKey
    ).rawValue
}

/// Reads two key files, 65 bytes of `peer` and 1568 bytes of `ciphertext`; writes as the probe does.
@_cdecl("pigeon_chip_derive")
public func pigeonChipDerive(
    _ ecdhKeyFile: UnsafePointer<UInt8>, _ ecdhKeyFileLength: UInt,
    _ kemKeyFile: UnsafePointer<UInt8>, _ kemKeyFileLength: UInt,
    _ peer: UnsafePointer<UInt8>, _ ciphertext: UnsafePointer<UInt8>,
    _ ecdh: UnsafeMutablePointer<UInt8>, _ ecdhWritten: UnsafeMutablePointer<UInt>,
    _ kem: UnsafeMutablePointer<UInt8>, _ kemWritten: UnsafeMutablePointer<UInt>
) -> Int32 {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable else { return Answer.absent.rawValue }
    guard (1...ecdhKeyFileLimit).contains(ecdhKeyFileLength), (1...kemKeyFileLimit).contains(kemKeyFileLength)
    else { return Answer.inputLength.rawValue }
    let point = UnsafeRawBufferPointer(start: peer, count: peerPointLength)
    guard let peerKey = try? P256.KeyAgreement.PublicKey(x963Representation: point) else {
        return Answer.peerPoint.rawValue
    }
    return deriveHalves(
        ecdhKeyFile: Data(bytes: ecdhKeyFile, count: Int(ecdhKeyFileLength)), peer: peerKey,
        kemKeyFile: Data(bytes: kemKeyFile, count: Int(kemKeyFileLength)),
        ciphertext: Data(bytes: ciphertext, count: ciphertextLength),
        ecdh: Output(bytes: ecdh, written: ecdhWritten), kem: Output(bytes: kem, written: kemWritten)
    ).rawValue
}
