// The persistent-token extension (docs/cryptotokenkit.md): the manifest's keys in the system
// keychain. The app writes the token configuration; this answers `supports` and runs each
// operation through relay-ffi's KeychainExtension, which builds and signs the request, takes
// the local or relay route, and verifies and opens the response. Nothing is decided here.

import CryptoTokenKit
import Foundation
import Security
import UserNotifications
import notify
import os

private let log = Logger(subsystem: "pkcs11-relay.keychain", category: "extension")

final class TokenDriver: TKTokenDriver, TKTokenDriverDelegate {
    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        Token(tokenDriver: self, instanceID: configuration.instanceID)
    }
}

final class Token: TKToken, TKTokenDelegate {
    /// Made on first use and kept: it holds the repeat cache and the manifest floor.
    private let lock = NSLock()
    private var ext: KeychainExtension?

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        let s = TokenSession(token: self)
        log.notice("session \(s.number, privacy: .public) created")
        return s
    }

    /// CryptoTokenKit ends a session, as when its caller has gone. A local request the session
    /// is still waiting on is withdrawn, so the app runs nothing for it (device gate, check 4).
    /// Logged so the device gate shows whether, and when, iOS calls this.
    func token(_ token: TKToken, terminateSession session: TKTokenSession) {
        guard let s = session as? TokenSession else { return }
        log.notice("session \(s.number, privacy: .public) terminated; ending its wait")
        s.cancel.cancel()
    }

    func keychainExtension() throws -> KeychainExtension {
        lock.lock()
        defer { lock.unlock() }
        if let ext { return ext }
        do {
            let e = try KeychainExtension(
                settings: KeychainShare.settings(), store: KeychainShare.store(),
                liveness: DarwinLiveness(), clientKey: try ExtensionClientKey(),
                events: RequestEvents(), log: ExtensionLog())
            ext = e
            return e
        } catch {
            log.error("not available: \(error.localizedDescription, privacy: .public)")
            throw TKError(.communicationError)
        }
    }
}

final class TokenSession: TKTokenSession, TKTokenSessionDelegate {
    private var relayToken: Token? { token as? Token }
    /// Set when CryptoTokenKit ends this session; every operation run through it watches it.
    let cancel = KeychainCancel()
    /// For the log only.
    let number = TokenSession.counter.next()

    private static let counter = Counter()
    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        func next() -> Int {
            lock.lock()
            defer { lock.unlock() }
            n += 1
            return n
        }
    }

    func tokenSession(
        _ session: TKTokenSession, supports operation: TKTokenOperation, keyObjectID: Any,
        algorithm: TKTokenKeyAlgorithm
    ) -> Bool {
        guard let id = objectID(keyObjectID), let alg = keychainAlg(operation, algorithm),
              let ext = try? relayToken?.keychainExtension()
        else { return false }
        return ext.supports(objectId: id, alg: alg)
    }

    /// The approval in the app is the gate: no authentication here.
    func tokenSession(
        _ session: TKTokenSession, beginAuthFor operation: TKTokenOperation, constraint: Any
    ) throws -> TKTokenAuthOperation {
        TKTokenAuthOperation()
    }

    func tokenSession(
        _ session: TKTokenSession, sign dataToSign: Data, keyObjectID: Any,
        algorithm: TKTokenKeyAlgorithm
    ) throws -> Data {
        try run(.signData, keyObjectID, algorithm, dataToSign)
    }

    func tokenSession(
        _ session: TKTokenSession, decrypt ciphertext: Data, keyObjectID: Any,
        algorithm: TKTokenKeyAlgorithm
    ) throws -> Data {
        try run(.decryptData, keyObjectID, algorithm, ciphertext)
    }

    func tokenSession(
        _ session: TKTokenSession, performKeyExchange otherPartyPublicKeyData: Data,
        keyObjectID: Any, algorithm: TKTokenKeyAlgorithm,
        parameters: TKTokenKeyExchangeParameters
    ) throws -> Data {
        try run(.performKeyExchange, keyObjectID, algorithm, otherPartyPublicKeyData)
    }

    private func run(
        _ op: TKTokenOperation, _ keyObjectID: Any, _ algorithm: TKTokenKeyAlgorithm, _ data: Data
    ) throws -> Data {
        guard let id = objectID(keyObjectID), let alg = keychainAlg(op, algorithm) else {
            throw TKError(.canceledByUser)
        }
        guard let ext = try relayToken?.keychainExtension() else {
            throw TKError(.communicationError)
        }
        log.notice("session \(self.number, privacy: .public): operation started")
        defer { log.notice("session \(self.number, privacy: .public): operation ended") }
        do {
            return try ext.run(objectId: id, alg: alg, data: data, cancel: cancel)
        } catch let e as KeychainError {
            // docs/cryptotokenkit.md, "Errors".
            switch e {
            case .Unsupported, .Canceled: throw TKError(.canceledByUser)
            case .BadInput: throw TKError(.badParameter)
            case .Corrupted: throw TKError(.corruptedData)
            case .Communication, .NotAvailable: throw TKError(.communicationError)
            }
        }
    }

    /// The object id the app gave the key item: the manifest fingerprint, UTF-8.
    private func objectID(_ o: Any) -> String? {
        if let d = o as? Data { return String(data: d, encoding: .utf8) }
        return o as? String
    }
}

/// The keychain algorithm `algorithm` names for `operation`, if it's one relay-ffi knows.
func keychainAlg(_ operation: TKTokenOperation, _ algorithm: TKTokenKeyAlgorithm) -> KeychainAlg? {
    let table: [(TKTokenOperation, SecKeyAlgorithm, KeychainAlg)] = [
        (.signData, .ecdsaSignatureMessageX962SHA256, .ecdsaSignatureMessageX962Sha256),
        (.signData, .ecdsaSignatureMessageX962SHA384, .ecdsaSignatureMessageX962Sha384),
        (.signData, .ecdsaSignatureDigestX962, .ecdsaSignatureDigestX962),
        (.signData, .ecdsaSignatureDigestRFC4754, .ecdsaSignatureRfc4754),
        (.signData, .rsaSignatureMessagePKCS1v15SHA256, .rsaSignatureMessagePkcs1v15Sha256),
        (.signData, .rsaSignatureDigestPKCS1v15SHA256, .rsaSignatureDigestPkcs1v15Sha256),
        (.signData, .rsaSignatureDigestPKCS1v15Raw, .rsaSignatureDigestPkcs1v15Raw),
        (.decryptData, .rsaEncryptionOAEPSHA256, .rsaEncryptionOaepSha256),
        (.performKeyExchange, .ecdhKeyExchangeStandard, .ecdhKeyExchangeStandard),
    ]
    // Exact matches only: a conversion the system would do (`supportsAlgorithm`) could hand
    // us input in another form than the request expects.
    return table.first { $0.0 == operation && algorithm.isAlgorithm($0.1) }?.2
}

/// A request is in the store: on iOS and iPadOS a notification that opens the approval screen;
/// on the Mac the app posts it (a notification from the extension never opened the app), so
/// only tell the app.
final class RequestEvents: KeychainEvents, @unchecked Sendable {
    func requestCreated(requestId: String, keyLabel: String) {
        notify_post(KeychainShare.newRequest)
        #if os(iOS)
        let c = UNMutableNotificationContent()
        c.title = "Approve a keychain request"
        c.body = "An app asks to use \(keyLabel). Tap to review it."
        c.userInfo = ["keychain_request": requestId]
        c.categoryIdentifier = KeychainShare.category
        c.sound = .default
        c.interruptionLevel = .timeSensitive
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: requestId, content: c, trigger: nil)
        ) { err in
            if let err { log.error("notification: \(err.localizedDescription, privacy: .public)") }
        }
        #endif
    }
}

/// relay-ffi's log lines (never results, PINs or keys) to the unified log.
final class ExtensionLog: KeychainLog, @unchecked Sendable {
    func log(level: String, message: String) {
        switch level {
        case "error": os.Logger(subsystem: "pkcs11-relay.keychain", category: "client").error("\(message, privacy: .public)")
        case "warn": os.Logger(subsystem: "pkcs11-relay.keychain", category: "client").warning("\(message, privacy: .public)")
        default: os.Logger(subsystem: "pkcs11-relay.keychain", category: "client").info("\(message, privacy: .public)")
        }
    }
}
