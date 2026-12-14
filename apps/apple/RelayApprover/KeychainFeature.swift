// The keychain extension, the app's side (docs/cryptotokenkit.md; keychain plan step 7): turning
// it on and off, the token configuration, pairing the extension's own client key, watching the
// shared store for local requests, and posting answered ones to the relay's log. relay-ffi
// checks everything; this sequences calls and writes the configuration the system reads.

import CryptoKit
import CryptoTokenKit
import Foundation
import Security
import SwiftUI
import UserNotifications
import notify
#if os(macOS)
import AppKit
#endif

/// What the app keeps about the feature (Application Support, beside the setup file).
struct KeychainSettings: Codable, Equatable {
    var enabled = false
    var purpose = ""
    /// The pairing code of the extension's key, for an approver on another device to compare.
    var pairingCode: String?
}

@MainActor
final class KeychainFeature: ObservableObject {
    @Published private(set) var settings: KeychainSettings
    /// Local requests waiting for the person, checked like relayed ones.
    @Published private(set) var requests: [RequestView] = []
    /// Local requests refused by the checks (already answered with the signed denial).
    @Published private(set) var rejections: [RejectionInfo] = []
    /// How many keys the token holds, as the keychain reports them after the last write.
    @Published private(set) var published = 0
    /// What went wrong with the token or the store, for the Status tab.
    @Published private(set) var problem: String?
    /// The local history: audit posts dropped after 7 days, refusals by the relay.
    @Published private(set) var history: [String] = []
    /// Shown after a local approval on iOS, where there is no way back to the caller.
    @Published var returnHint = false

    private weak var approver: Approver?
    private var host = ""
    private var watch: Task<Void, Never>?
    private var notifyToken: Int32 = -1
    private var announced: Set<String> = []
    private var lastConfiguration: [String] = []
    /// The store changed (Darwin notification) or the app came to the front: poll now.
    private var wake = false

    init() {
        settings = Storage.loadKeychain()
    }

    /// `<device-id>-keychain`.
    var clientId: String { host + "-keychain" }

    // MARK: lifecycle

    /// The approver is connected: attach the shared items if the feature is on.
    func start(_ a: Approver, deviceId: String) {
        approver = a
        host = deviceId
        guard settings.enabled else { return }
        do {
            try attach(a, key: try ExtensionClientKey())
            startWatching()
        } catch {
            problem = "\(error.localizedDescription)"
        }
    }

    func stop() {
        watch?.cancel()
        watch = nil
        if notifyToken >= 0 { notify_cancel(notifyToken); notifyToken = -1 }
    }

    /// Turn it on: a new Enclave client key, published settings, and the pairing registration
    /// (one relay call, so iOS asks for local network access now). The pairing then shows in the
    /// inbox as this device's keychain, to approve with the YubiKey.
    func enable(purpose: String) async throws {
        guard let a = approver else { return }
        let key = try ExtensionClientKey.create()
        settings = KeychainSettings(enabled: true, purpose: purpose)
        do {
            try attach(a, key: key)
            let own = try await AppModel.background { try a.pairKeychain() }
            settings.pairingCode = own.code
            try Storage.saveKeychain(settings)
            startWatching()
        } catch {
            settings = KeychainSettings(enabled: false, purpose: purpose)
            try? a.detachKeychain()
            ExtensionClientKey.delete()
            removeConfiguration()
            throw error
        }
    }

    /// Turn it off: the token goes, the published items and the store are emptied, and the
    /// client key is deleted. The client stays granted until it is revoked on the Clients tab.
    func disable() {
        stop()
        try? approver?.detachKeychain()
        removeConfiguration()
        ExtensionClientKey.delete()
        KeychainShare.settings().removeAll()
        KeychainShare.store().removeAll()
        settings.enabled = false
        try? Storage.saveKeychain(settings)
        requests = []
        rejections = []
        published = 0
        problem = nil
    }

    private func attach(_ a: Approver, key: ExtensionClientKey) throws {
        let purpose = settings.purpose.isEmpty ? "Keychain on \(host)" : settings.purpose
        try a.attachKeychain(
            settings: KeychainShare.settings(), store: KeychainShare.store(),
            liveness: DarwinLiveness(), auditDir: Storage.auditQueueDir.path,
            clientKey: key, host: host, purpose: purpose)
        problem = nil
        publish()
    }

    // MARK: publishing

    /// Publish the manifest and key map for the extension again, and rewrite the token
    /// configuration when its keys changed. Call after the manifest or the key map changes.
    func publish() {
        guard settings.enabled, let a = approver else { return }
        do {
            try a.publishKeychain()
        } catch {
            problem = "Publishing for the extension: \(error)"
            return
        }
        let keys = a.keychainKeys()
        let signature = keys.map { "\($0.objectId):\($0.certificates.map { Data(SHA256.hash(data: $0)) })" }
        if signature != lastConfiguration || published != keys.count {
            writeConfiguration(keys)
            lastConfiguration = signature
        }
    }

    /// One configuration; a key item per manifest key, with its certificate when there is
    /// one, constraints always set (without them the keychain refuses every item), then a
    /// lookup, since a refused write reports no error (prototype).
    private func writeConfiguration(_ keys: [TokenKeyInfo]) {
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[KeychainShare.classID] else {
            problem = "The keychain extension isn't installed with this app"
            return
        }
        if keys.isEmpty {
            // Manifest invalid, or this client revoked: the token is emptied.
            driver.removeTokenConfiguration(for: KeychainShare.instanceID)
            published = 0
            return
        }
        let cfg = driver.tokenConfigurations[KeychainShare.instanceID]
            ?? driver.addTokenConfiguration(for: KeychainShare.instanceID)
        var items: [TKTokenKeychainItem] = []
        for k in keys {
            let objectID = Data(k.objectId.utf8)
            let cert = k.certificates.first.flatMap { SecCertificateCreateWithData(nil, $0 as CFData) }
            if let cert, let c = TKTokenKeychainCertificate(certificate: cert, objectID: objectID),
               let key = TKTokenKeychainKey(certificate: cert, objectID: objectID)
            {
                c.label = k.label
                items.append(c)
                configure(key, k)
                items.append(key)
                // The intermediates, for TLS client authentication.
                for (i, der) in k.certificates.dropFirst().enumerated() {
                    if let ic = SecCertificateCreateWithData(nil, der as CFData),
                       let item = TKTokenKeychainCertificate(
                           certificate: ic, objectID: Data("\(k.objectId)#\(i + 1)".utf8))
                    {
                        items.append(item)
                    }
                }
            } else if let key = TKTokenKeychainKey(certificate: nil, objectID: objectID) {
                key.keyType = (k.keyType == "rsa" ? kSecAttrKeyTypeRSA : kSecAttrKeyTypeECSECPrimeRandom) as String
                key.keySizeInBits = Int(k.keySizeBits)
                key.publicKeyData = k.publicKey
                key.publicKeyHash = Data(Insecure.SHA1.hash(data: k.publicKey))
                configure(key, k)
                items.append(key)
            }
        }
        cfg.keychainItems = items
        published = lookUpPublished()
        if published < keys.count {
            problem = "The keychain accepted \(published) of \(keys.count) keys"
        } else {
            problem = nil
        }
    }

    private func configure(_ key: TKTokenKeychainKey, _ k: TokenKeyInfo) {
        key.label = k.label
        let ec = k.keyType == "ec"
        key.canSign = k.role == "sign" || k.role == "auth"
        key.canDecrypt = k.role == "encrypt" && !ec
        key.canPerformKeyExchange = k.role == "encrypt" && ec
        var c: [NSNumber: Any] = [:]
        if key.canSign { c[NSNumber(value: TKTokenOperation.signData.rawValue)] = true }
        if key.canDecrypt { c[NSNumber(value: TKTokenOperation.decryptData.rawValue)] = true }
        if key.canPerformKeyExchange {
            c[NSNumber(value: TKTokenOperation.performKeyExchange.rawValue)] = true
        }
        key.constraints = c
    }

    /// How many of the token's keys the keychain returns.
    private func lookUpPublished() -> Int {
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: kSecAttrAccessGroupToken,
            kSecAttrTokenID as String: "\(KeychainShare.classID):\(KeychainShare.instanceID)",
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        #endif
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return 0 }
        return (out as? [[String: Any]])?.count ?? 0
    }

    private func removeConfiguration() {
        TKTokenDriver.Configuration.driverConfigurations[KeychainShare.classID]?
            .removeTokenConfiguration(for: KeychainShare.instanceID)
        lastConfiguration = []
        published = 0
    }

    // MARK: watching the store

    /// List the store at start, then on the extension's Darwin notification and every 10 s
    /// as a fallback (decisions, 2026-12-13); every 2 s while something is on screen.
    private func startWatching() {
        stop()
        notify_register_dispatch(KeychainShare.newRequest, &notifyToken, .main) { [weak self] _ in
            Task { @MainActor in self?.wake = true }
        }
        watch = Task { [weak self] in
            while !Task.isCancelled {
                await self?.poll()
                let busy = self?.requests.isEmpty == false
                for _ in 0..<(busy ? 8 : 40) {
                    if Task.isCancelled { return }
                    if self?.takeWake() == true { break }
                    try? await Task.sleep(for: .milliseconds(250))
                }
            }
        }
    }

    private func takeWake() -> Bool {
        defer { wake = false }
        return wake
    }

    /// Poll now (the app came to the front, or a notification was opened).
    func pollSoon() { wake = true }

    func poll() async {
        guard settings.enabled, let a = approver else { return }
        do {
            let inbox = try await AppModel.background { try a.pollKeychain() }
            requests = inbox.requests
            rejections += inbox.rejections
            if rejections.count > 20 { rejections.removeFirst(rejections.count - 20) }
            announce(inbox.requests)
        } catch {
            problem = "Reading local requests: \(error)"
        }
        await flushAudit()
        // The token follows the manifest and grants (a revocation empties it).
        publish()
    }

    /// On the Mac the app posts the notification that opens the approval (the extension's
    /// never opened the app, prototype P7); the extension has already posted it on iOS.
    private func announce(_ rs: [RequestView]) {
        #if os(macOS)
        for r in rs where !announced.contains(r.requestId) {
            let c = UNMutableNotificationContent()
            c.title = "Approve a keychain request"
            c.body = "An app asks to \(r.operation) with \(r.keyLabel). The calling app is unknown."
            c.userInfo = ["keychain_request": r.requestId]
            c.sound = .default
            c.interruptionLevel = .timeSensitive
            UNUserNotificationCenter.current().add(
                UNNotificationRequest(identifier: r.requestId, content: c, trigger: nil))
        }
        #endif
        announced.formUnion(rs.map(\.requestId))
    }

    /// An answer was given: drop it from the list, post the log entries, and on the Mac hide
    /// so the calling app is in front again.
    func answered(_ r: RequestView) {
        requests.removeAll { $0.requestId == r.requestId }
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [r.requestId])
        #if os(macOS)
        NSApp.hide(nil)
        #else
        returnHint = true
        #endif
        Task { await flushAudit() }
    }

    func flushAudit() async {
        guard let a = approver else { return }
        guard let r = try? await AppModel.background({ try a.flushAudit() }) else { return }
        for line in r.dropped { history.append("Not logged by the relay, dropped: \(line)") }
        for line in r.refused where !history.contains("Refused by the relay's log: \(line)") {
            history.append("Refused by the relay's log: \(line)")
        }
    }
}
