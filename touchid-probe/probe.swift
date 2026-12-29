// SPDX-License-Identifier: AGPL-3.0-only
//
// A test program for one question: does a Secure Enclave key that needs a finger work for a program
// that is signed ad hoc, with ONE Touch ID window for a P-256 key and an ML-KEM-1024 key together?
// `run.sh` builds and starts it; `EXPECTED.md` says what each row should print.
//
// - It prints codes, sizes, times and "equal / not equal". It never prints a key, a secret, a path
//   or the text of a system error.
// - All keys are new and only for this test. A key file is encrypted by the chip and is no secret.
//   A shared secret stays inside the types of CryptoKit and is only compared there.
// - The person has 10 seconds in each row. Then the context is invalidated, which closes the window.
//   `alarm` is the hard stop: the system ends the process, even if every thread of it waits.
// - Nothing is unwrapped by force, and each step catches its own error, so the next one still runs.
// - No row loads a damaged or foreign key file: CryptoKit can end the program at some P-256 files.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

#if SECOND_PROGRAM
let programName = "second"
#else
let programName = "first"
#endif

/// Seconds.
enum Limit {
    static let person = 10
    static let replyAfterStop = 5
    static let untilKill = 4
    static let process: UInt32 = 45
}

/// Bytes.
enum KeyFileLimit {
    static let ecdh = 1024
    static let kem = 5120
}

// MARK: - Output

func say(_ line: String) {
    FileHandle.standardOutput.write(Data((line + "\n").utf8))
}

/// Domains and numbers only: the text of an error could name a path or a person.
func facts(_ error: Error) -> String {
    if let known = error as? CryptoKitError, case .underlyingCoreCryptoError(let number) = known {
        return "CryptoKitError, underlying \(number)"
    }
    var parts: [String] = []
    var next: NSError? = error as NSError
    while let current = next, parts.count < 4 {
        parts.append("\(current.domain) \(current.code)")
        next = current.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return parts.joined(separator: " <- ")
}

/// One row of the test. A row that only collects facts (`decides: false`) is never red.
final class Row {
    let name: String
    private let decides: Bool
    private(set) var red = false

    init(_ name: String, decides: Bool = true) {
        self.name = name
        self.decides = decides
    }

    func fact(_ text: String) {
        say("\(name): \(text)")
    }

    func check(_ text: String, _ good: Bool) {
        if good {
            fact("ok: \(text)")
        } else if decides {
            red = true
            fact("RED: \(text)")
        } else {
            fact("no: \(text)")
        }
    }

    /// The result of `body`, or nil after a line with the facts of its error.
    func step<Result>(_ text: String, _ body: () throws -> Result) -> Result? {
        do {
            return try body()
        } catch {
            check("\(text): error \(facts(error))", false)
            return nil
        }
    }
}

func milliseconds(since start: DispatchTime) -> UInt64 {
    (DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
}

// MARK: - Keys

/// The access rule of a key. All have the same accessibility class, so the flags are the only
/// difference.
enum Rule: String {
    /// The rule under test.
    case finger
    /// The same without `.privateKeyUsage`.
    case fingerWithoutKeyUse
    /// No rule: the control.
    case plain

    var flags: SecAccessControlCreateFlags {
        switch self {
        case .finger: return [.privateKeyUsage, .biometryAny]
        case .fingerWithoutKeyUse: return [.biometryAny]
        case .plain: return []
        }
    }
}

struct NoAccessControl: Error {}

func accessControl(_ rule: Rule) throws -> SecAccessControl {
    var cause: Unmanaged<CFError>?
    let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, rule.flags, &cause)
    if let access { return access }
    if let cause { throw cause.takeRetainedValue() as Error }
    throw NoAccessControl()
}

/// The two keys. `allCases` has the ML-KEM key first: it is loaded and used before the P-256 file.
enum Half: String, CaseIterable {
    case kem = "ML-KEM"
    case ecdh = "P-256"

    var fileLimit: Int {
        switch self {
        case .kem: return KeyFileLimit.kem
        case .ecdh: return KeyFileLimit.ecdh
        }
    }
}

/// What a key leaves behind: its file, encrypted by the chip, and its public key.
struct StoredKey {
    let file: Data
    let publicKey: Data

    private static func place(_ folder: URL, _ rule: Rule, _ half: Half, _ kind: String) -> URL {
        folder.appendingPathComponent("\(rule.rawValue)-\(half.rawValue).\(kind)")
    }

    func write(_ folder: URL, _ rule: Rule, _ half: Half) throws {
        try file.write(to: StoredKey.place(folder, rule, half, "key"), options: .atomic)
        try publicKey.write(to: StoredKey.place(folder, rule, half, "public"), options: .atomic)
    }

    static func read(_ folder: URL, _ rule: Rule, _ half: Half) throws -> StoredKey {
        StoredKey(
            file: try Data(contentsOf: place(folder, rule, half, "key")),
            publicKey: try Data(contentsOf: place(folder, rule, half, "public")))
    }
}

typealias StoredKeys = [Half: StoredKey]

/// A new key of the chip. It gets no context, as in the program that this test prepares.
func makeKey(_ half: Half, _ access: SecAccessControl) throws -> StoredKey {
    switch half {
    case .kem:
        let key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
        return StoredKey(file: key.dataRepresentation, publicKey: key.publicKey.rawRepresentation)
    case .ecdh:
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: true, accessControl: access)
        return StoredKey(file: key.dataRepresentation, publicKey: key.publicKey.x963Representation)
    }
}

/// A loaded key with a question whose right answer is known from software.
struct LoadedKey {
    /// The public key is the one that was written when the key was made.
    let samePublicKey: Bool
    /// One call to the chip: is the answer the right one?
    let ask: () throws -> Bool
}

func load(_ half: Half, _ stored: StoredKey, _ context: LAContext) throws -> LoadedKey {
    switch half {
    case .kem:
        let key = try SecureEnclave.MLKEM1024.PrivateKey(
            dataRepresentation: stored.file, authenticationContext: context)
        let sealed = try key.publicKey.encapsulate()
        return LoadedKey(
            samePublicKey: key.publicKey.rawRepresentation == stored.publicKey,
            ask: { () throws -> Bool in
                let secret = try key.decapsulate(sealed.encapsulated)
                return secret == sealed.sharedSecret
            })
    case .ecdh:
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: stored.file, authenticationContext: context)
        let peer = P256.KeyAgreement.PrivateKey(compactRepresentable: true)
        let peerPublicKey = peer.publicKey
        let expected = try peer.sharedSecretFromKeyAgreement(with: key.publicKey)
        return LoadedKey(
            samePublicKey: key.publicKey.x963Representation == stored.publicKey,
            ask: { () throws -> Bool in
                let secret = try key.sharedSecretFromKeyAgreement(with: peerPublicKey)
                return secret == expected
            })
    }
}

// MARK: - Contexts

/// A context that must never show a window.
func silentContext() -> LAContext {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.interactionNotAllowed = true
    return context
}

/// A context for one question: no password button, no answer taken over from the lock screen.
func questionContext(_ text: String) -> LAContext {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedFallbackTitle = ""
    context.localizedReason = text
    return context
}

/// Runs `body`, which waits for the chip or the person, and invalidates `context` after 10 seconds.
func limited<Result>(_ context: LAContext, _ body: () throws -> Result) rethrows -> Result {
    let stop = DispatchWorkItem { context.invalidate() }
    DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(Limit.person), execute: stop)
    defer { stop.cancel() }
    return try body()
}

// MARK: - The question

/// The answer of the framework, which comes on a thread of its own.
final class ReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: (granted: Bool, error: NSError?)?

    func set(_ granted: Bool, _ error: NSError?) {
        lock.lock()
        defer { lock.unlock() }
        stored = (granted, error)
    }

    func get() -> (granted: Bool, error: NSError?)? {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }
}

struct Reply {
    let granted: Bool
    /// The number of an `LAError`, nil for a yes, for another domain and for no reply at all.
    let code: Int?
    /// The 10 seconds passed and the program closed the window.
    let stopped: Bool
}

/// Shows ONE Touch ID window and waits for the person, 10 seconds at most.
func ask(
    _ row: Row, _ context: LAContext, _ access: SecAccessControl,
    _ operation: LAAccessControlOperation, _ text: String
) -> Reply {
    let box = ReplyBox()
    let done = DispatchSemaphore(value: 0)
    let start = DispatchTime.now()
    context.evaluateAccessControl(access, operation: operation, localizedReason: text) { granted, error in
        box.set(granted, error.map { $0 as NSError })
        done.signal()
    }
    var stopped = false
    if done.wait(timeout: .now() + .seconds(Limit.person)) == .timedOut {
        stopped = true
        let stopStart = DispatchTime.now()
        context.invalidate()
        if done.wait(timeout: .now() + .seconds(Limit.replyAfterStop)) == .timedOut {
            row.check("a reply within \(Limit.replyAfterStop) s after the stop", false)
        } else {
            row.fact("reply \(milliseconds(since: stopStart)) ms after the stop")
        }
    }
    let time = milliseconds(since: start)
    guard let reply = box.get() else {
        return Reply(granted: false, code: nil, stopped: stopped)
    }
    guard let error = reply.error else {
        row.fact("the question ended after \(time) ms: \(reply.granted ? "yes" : "no, without an error")")
        return Reply(granted: reply.granted, code: nil, stopped: stopped)
    }
    row.fact("the question ended after \(time) ms: \(facts(error))")
    return Reply(
        granted: false, code: error.domain == LAErrorDomain ? error.code : nil, stopped: stopped)
}

// MARK: - A key without a person

enum SilentResult {
    case answered(right: Bool)
    case refused(String)
    case notLoaded(String)
}

/// Loads and uses a key with `context`, which must not be able to ask the person.
func useSilently(_ half: Half, _ stored: StoredKey, _ context: LAContext) -> SilentResult {
    limited(context) { () -> SilentResult in
        let key: LoadedKey
        do {
            key = try load(half, stored, context)
        } catch {
            return .notLoaded(facts(error))
        }
        do {
            return .answered(right: try key.ask())
        } catch {
            return .refused(facts(error))
        }
    }
}

/// `mayNotLoad`: with a dead context a refusal at the load is a refusal too. In every other case a
/// key that does not load says nothing about the person, so it is red.
func expectRefusal(
    _ row: Row, _ half: Half, _ stored: StoredKey, _ context: LAContext, _ what: String,
    mayNotLoad: Bool = false
) {
    switch useSilently(half, stored, context) {
    case .answered: row.check("\(half.rawValue), \(what): the key ANSWERED", false)
    case .refused(let why): row.check("\(half.rawValue), \(what): refused, \(why)", true)
    case .notLoaded(let why): row.check("\(half.rawValue), \(what): did not load, \(why)", mayNotLoad)
    }
}

// MARK: - The rows without a window

func readKeys(_ row: Row, _ folder: URL, _ rule: Rule) -> StoredKeys? {
    var keys: StoredKeys = [:]
    for half in Half.allCases {
        let read = row.step("read the \(half.rawValue) files, made by the row P1") {
            try StoredKey.read(folder, rule, half)
        }
        guard let stored = read else { return nil }
        keys[half] = stored
    }
    return keys
}

/// P0: what the system says about the sensor.
func sensorRow() -> Row {
    let row = Row("P0")
    let context = LAContext()
    defer { context.invalidate() }
    var cause: NSError?
    let ready = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &cause)
    row.check("Touch ID can be used: \(cause.map { facts($0) } ?? "no error")", ready)
    row.check("sensor type \(context.biometryType.rawValue), 1 is Touch ID", context.biometryType == .touchID)
    row.check("the Secure Enclave is there", SecureEnclave.isAvailable)
    return row
}

/// P1, and the keys of P10 and P12.
func makeKeys(_ row: Row, _ folder: URL, _ rule: Rule) -> StoredKeys {
    var keys: StoredKeys = [:]
    guard let access = row.step("the access rule", { try accessControl(rule) }) else { return keys }
    for half in Half.allCases {
        let start = DispatchTime.now()
        let result = row.step("make the \(half.rawValue) key") { try makeKey(half, access) }
        guard let made = result else { continue }
        row.check(
            "\(half.rawValue) key made in \(milliseconds(since: start)) ms, file of \(made.file.count) bytes, limit \(half.fileLimit)",
            !made.file.isEmpty && made.file.count <= half.fileLimit)
        let written: Void? = row.step("write the \(half.rawValue) files") { try made.write(folder, rule, half) }
        if written != nil { keys[half] = made }
    }
    return keys
}

/// P2: the keys with the rule refuse when nobody can be asked.
func silentRow(_ folder: URL) -> Row {
    let row = Row("P2")
    guard let keys = readKeys(row, folder, .finger) else { return row }
    for half in Half.allCases {
        guard let stored = keys[half] else { continue }
        let context = silentContext()
        expectRefusal(row, half, stored, context, "nobody asked")
        context.invalidate()
    }
    return row
}

/// P10 collects facts; P12 is the control, where the keys must answer.
func answerRow(_ row: Row, _ folder: URL, _ rule: Rule) -> Row {
    let keys = makeKeys(row, folder, rule)
    row.check("both keys were made", keys.count == Half.allCases.count)
    for half in Half.allCases {
        guard let stored = keys[half] else { continue }
        let context = silentContext()
        switch useSilently(half, stored, context) {
        case .answered(let right):
            row.check("\(half.rawValue), nobody asked: the key answered, \(right ? "equal" : "not equal")", right)
        case .refused(let why):
            row.check("\(half.rawValue), nobody asked: the key refused, \(why)", false)
        case .notLoaded(let why):
            row.check("\(half.rawValue), nobody asked: did not load, \(why)", false)
        }
        context.invalidate()
    }
    return row
}

// MARK: - The rows with one touch

/// The three ways to ask once for both keys.
enum Way: String {
    /// P3: the question names the key exchange.
    case exchange
    /// P3b: the question names the decryption.
    case decrypt
    /// P3c: no question of its own; the first use of the first key asks.
    case firstKey = "first-key"

    var operation: LAAccessControlOperation? {
        switch self {
        case .exchange: return .useKeyKeyExchange
        case .decrypt: return .useKeyDecrypt
        case .firstKey: return nil
        }
    }
}

/// One touch, then both keys twice. From the first answer on, a second question is an error and not
/// a second window. Returns the keys that were loaded; `context` is still alive.
func useAfterOneTouch(
    _ row: Row, _ keys: StoredKeys, _ context: LAContext, _ way: Way, _ text: String
) -> [Half: LoadedKey] {
    var loaded: [Half: LoadedKey] = [:]
    if let operation = way.operation {
        guard let access = row.step("the access rule", { try accessControl(.finger) }) else { return loaded }
        let reply = ask(row, context, access, operation, text)
        row.check("the person was accepted", reply.granted)
        guard reply.granted else { return loaded }
        context.interactionNotAllowed = true
    }
    for half in Half.allCases {
        guard let stored = keys[half] else { continue }
        let result = row.step("load the \(half.rawValue) key") {
            try limited(context) { try load(half, stored, context) }
        }
        guard let key = result else { continue }
        loaded[half] = key
        row.check("\(half.rawValue) has the public key of the row P1", key.samePublicKey)
        for turn in 1...2 {
            let start = DispatchTime.now()
            let answer = row.step("\(half.rawValue) use \(turn)") { try limited(context) { try key.ask() } }
            // For P3c: only the first use of the first key may ask.
            context.interactionNotAllowed = true
            guard let right = answer else { continue }
            row.check(
                "\(half.rawValue) use \(turn), \(milliseconds(since: start)) ms: \(right ? "equal" : "not equal")",
                right)
        }
    }
    return loaded
}

/// P3, P3b or P3c, and in the same process P5 and P4: the answer is of no use afterwards.
func touchRows(_ name: String, _ folder: URL, _ way: Way) -> [Row] {
    let row = Row(name)
    let fresh = Row("P5")
    let dead = Row("P4")
    guard let keys = readKeys(row, folder, .finger) else { return [row] }
    let text = "run the test \(name): touch the sensor"
    let context = questionContext(text)
    defer { context.invalidate() }
    let loaded = useAfterOneTouch(row, keys, context, way, text)
    guard !row.red else {
        row.fact("P5 and P4 were not asked, because this row is red")
        return [row]
    }
    // P5: the accepted context is still alive; a new silent one must not profit from it.
    for half in Half.allCases {
        guard let stored = keys[half] else { continue }
        let silent = silentContext()
        expectRefusal(fresh, half, stored, silent, "new silent context")
        silent.invalidate()
    }
    // P4: the accepted context itself, after its end. First the keys that were loaded with it, then
    // the files again.
    context.invalidate()
    for half in Half.allCases {
        guard let key = loaded[half] else { continue }
        do {
            _ = try limited(context) { try key.ask() }
            dead.check("\(half.rawValue), loaded before the end of the context: the key ANSWERED", false)
        } catch {
            dead.check("\(half.rawValue), loaded before the end of the context: refused, \(facts(error))", true)
        }
    }
    // CryptoKit can end the program in the next step. This empty file tells `run.sh` that every row
    // before it was green, so that such an end does not block the later rows.
    if !fresh.red && !dead.red {
        _ = dead.step("the note for run.sh") {
            try Data().write(to: folder.appendingPathComponent("\(name.lowercased())-green"))
        }
    }
    for half in Half.allCases {
        guard let stored = keys[half] else { continue }
        expectRefusal(dead, half, stored, context, "loaded after the end of the context", mayNotLoad: true)
    }
    return [row, fresh, dead]
}

/// P9, P11, P13 and P14: one touch, then both keys twice.
func plainTouchRow(_ row: Row, _ folder: URL, _ way: Way, _ text: String) -> Row {
    guard let keys = readKeys(row, folder, .finger) else { return row }
    let context = questionContext(text)
    defer { context.invalidate() }
    _ = useAfterOneTouch(row, keys, context, way, text)
    return row
}

/// P11: P3 in a process that switched off the windows of the Keychain, as the real program does.
///
/// `SecKeychainSetUserInteractionAllowed` sets one variable of the Security framework in THIS
/// process (`Globals.h`, `mUI`, in the source that Apple publishes). It writes no file, reads and
/// changes no keychain, and ends with the process; it is set back below all the same, as Apple asks.
func noKeychainWindowsRow(_ folder: URL, _ way: Way) -> Row {
    let row = Row("P11")
    let off = SecKeychainSetUserInteractionAllowed(false)
    defer { _ = SecKeychainSetUserInteractionAllowed(true) }
    row.check("Keychain windows switched off for this process, status \(off)", off == errSecSuccess)
    return plainTouchRow(row, folder, way, "run the test P11: touch the sensor")
}

// MARK: - The rows without a yes

/// Shows one window that should not end with a yes, and returns the reply. Afterwards the same
/// context must open nothing and show nothing.
func refusedQuestion(_ row: Row, _ folder: URL, _ text: String) -> Reply? {
    guard let keys = readKeys(row, folder, .finger), let stored = keys[.kem],
        let access = row.step("the access rule", { try accessControl(.finger) })
    else { return nil }
    let context = questionContext(text)
    defer { context.invalidate() }
    let reply = ask(row, context, access, .useKeyKeyExchange, text)
    guard !reply.granted else { return reply }
    context.interactionNotAllowed = true
    expectRefusal(row, .kem, stored, context, "same context after the no", mayNotLoad: true)
    return reply
}

/// P6: the person presses Cancel.
func cancelRow(_ folder: URL) -> Row {
    let row = Row("P6")
    if let reply = refusedQuestion(row, folder, "run the test P6: press Cancel") {
        row.check(
            "the code is userCancel (\(LAError.Code.userCancel.rawValue))",
            reply.code == LAError.Code.userCancel.rawValue)
    }
    return row
}

/// P7: the person does nothing, and the program closes the window.
func waitRow(_ folder: URL) -> Row {
    let row = Row("P7")
    if let reply = refusedQuestion(row, folder, "run the test P7: do nothing") {
        row.check("the program stopped the question", reply.stopped)
        row.check(
            "the code is appCancel (\(LAError.Code.appCancel.rawValue))",
            reply.code == LAError.Code.appCancel.rawValue)
    }
    return row
}

/// P8: ONE touch with a finger that this Mac does not know, then Cancel. It is the only wrong touch
/// of the whole test, so the sensor never comes near its lock.
func unknownFingerRow(_ folder: URL) -> Row {
    let row = Row("P8")
    if let reply = refusedQuestion(
        row, folder, "run the test P8: ONE touch with an unknown finger, then Cancel")
    {
        row.check("the finger was not accepted", !reply.granted)
        if reply.stopped {
            row.fact("nobody pressed Cancel within 10 s: this row counts only if the person did touch the sensor")
        }
        row.check("the sensor is not locked", reply.code != LAError.Code.biometryLockout.rawValue)
    }
    return row
}

/// P15, optional: the lid is closed. It only collects the codes.
func closedLidRow() -> Row {
    let row = Row("P15", decides: false)
    let text = "run the test P15: press Cancel"
    let context = questionContext(text)
    defer { context.invalidate() }
    var cause: NSError?
    let ready = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &cause)
    row.fact("Touch ID can be used: \(ready ? "yes" : "no"), \(cause.map { facts($0) } ?? "no error")")
    guard let access = row.step("the access rule", { try accessControl(.finger) }) else { return row }
    let reply = ask(row, context, access, .useKeyKeyExchange, text)
    row.fact("accepted: \(reply.granted ? "yes" : "no"), stopped after 10 s: \(reply.stopped ? "yes" : "no")")
    return row
}

/// P16: the program is killed while the window is open. It kills itself, by its own process id, so
/// no other process can be hit.
func killedRow() -> Row {
    let row = Row("P16")
    let text = "run the test P16: do nothing"
    guard let access = row.step("the access rule", { try accessControl(.finger) }) else { return row }
    let context = questionContext(text)
    defer { context.invalidate() }
    DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(Limit.untilKill)) {
        say("P16: the program kills itself now, the window should close")
        kill(getpid(), SIGKILL)
    }
    _ = ask(row, context, access, .useKeyKeyExchange, text)
    row.check("the question was still open when the program was killed", false)
    return row
}

// MARK: - Start

func run(_ name: String, _ folder: URL, _ way: Way) -> [Row]? {
    switch name {
    case "p0": return [sensorRow()]
    case "p1":
        let row = Row("P1")
        row.check("both keys were made", makeKeys(row, folder, .finger).count == Half.allCases.count)
        return [row]
    case "p2": return [silentRow(folder)]
    case "p3": return touchRows("P3", folder, .exchange)
    case "p3b": return touchRows("P3b", folder, .decrypt)
    case "p3c": return touchRows("P3c", folder, .firstKey)
    case "p6": return [cancelRow(folder)]
    case "p7": return [waitRow(folder)]
    case "p8": return [unknownFingerRow(folder)]
    case "p9": return [plainTouchRow(Row("P9"), folder, way, "run the test P9: touch the sensor")]
    case "p10": return [answerRow(Row("P10", decides: false), folder, .fingerWithoutKeyUse)]
    case "p11": return [noKeychainWindowsRow(folder, way)]
    case "p12": return [answerRow(Row("P12"), folder, .plain)]
    case "p13en": return [plainTouchRow(Row("P13 English"), folder, way, "open your account")]
    case "p13es": return [plainTouchRow(Row("P13 Spanish"), folder, way, "abrir tu cuenta")]
    case "p14": return [plainTouchRow(Row("P14"), folder, way, "run the test P14: touch with the NEW finger")]
    case "p15": return [closedLidRow()]
    case "p16": return [killedRow()]
    default: return nil
    }
}

/// Arguments: the folder of the key files, the row, the way that the row P3 found.
@main
struct Probe {
    static func main() {
        signal(SIGALRM, SIG_DFL)
        alarm(Limit.process)
        let arguments = CommandLine.arguments
        guard arguments.count == 4, let way = Way(rawValue: arguments[3]) else {
            say("wrong arguments: use run.sh")
            exit(64)
        }
        say("program: \(programName)")
        let folder = URL(fileURLWithPath: arguments[1], isDirectory: true)
        guard let rows = run(arguments[2], folder, way) else {
            say("no such row: use run.sh")
            exit(64)
        }
        exit(rows.contains(where: { $0.red }) ? 1 : 0)
    }
}
