// What the approver app and its keychain extension share (docs/cryptotokenkit.md): items in a
// keychain access group both binaries hold, Darwin notification state, and the extension's
// client key. Compiled into both. Swift only moves bytes here; every rule is in relay-ffi.

import CryptoKit
import Foundation
import Security
import notify

enum KeychainShare {
    /// `$(AppIdentifierPrefix)$(BUNDLE_ID_PREFIX).relay-approver.shared`, from Info.plist.
    static var accessGroup: String {
        Bundle.main.object(forInfoDictionaryKey: "RelayKeychainGroup") as? String ?? ""
    }
    /// The extension's `com.apple.ctk.class-id`, from Info.plist.
    static var classID: String {
        Bundle.main.object(forInfoDictionaryKey: "RelayTokenClassID") as? String ?? ""
    }
    /// One token configuration per device.
    static let instanceID = "relay"
    /// The shared store (`<req_id>.request`, `<req_id>.response`).
    static let storeService = "pkcs11-relay.keychain.store"
    /// What the app publishes for the extension (relay_client::token::item).
    static let settingsService = "pkcs11-relay.keychain.settings"
    /// The extension's client key blobs.
    static let clientKeyService = "pkcs11-relay.keychain.client-key"
    /// Posted by the extension after it creates a request; the Mac app watches it.
    static let newRequest = "pkcs11-relay.keychain.new"
    /// The notification category of a local request (iOS, posted by the extension).
    static let category = "pkcs11-relay.keychain.request"

    static func store() -> SharedKeychainItems { SharedKeychainItems(service: storeService) }
    static func settings() -> SharedKeychainItems { SharedKeychainItems(service: settingsService) }
}

/// Generic-password items in the shared access group, after first unlock, this device only:
/// background callers work while the device is locked, and nothing goes into backups.
final class SharedKeychainItems: SharedItems, @unchecked Sendable {
    let service: String

    init(service: String) { self.service = service }

    private func base(_ name: String? = nil) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessGroup as String: KeychainShare.accessGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
        if let name { q[kSecAttrAccount as String] = name }
        return q
    }

    private func fail(_ what: String, _ s: OSStatus) -> PlatformError {
        let msg = SecCopyErrorMessageString(s, nil) as String? ?? ""
        return PlatformError.Failed(message: "keychain \(what): \(s) \(msg)")
    }

    func create(name: String, value: Data) throws -> Bool {
        var q = base(name)
        q[kSecValueData as String] = value
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let s = SecItemAdd(q as CFDictionary, nil)
        if s == errSecDuplicateItem { return false }
        guard s == errSecSuccess else { throw fail("add \(name)", s) }
        return true
    }

    func read(name: String) throws -> Data? {
        var q = base(name)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return nil }
        guard s == errSecSuccess else { throw fail("read \(name)", s) }
        return out as? Data
    }

    func write(name: String, value: Data) throws {
        let s = SecItemUpdate(
            base(name) as CFDictionary, [kSecValueData as String: value] as CFDictionary)
        if s == errSecItemNotFound {
            if try create(name: name, value: value) { return }
            // Added by someone else between the two calls: replace it.
            try write(name: name, value: value)
            return
        }
        guard s == errSecSuccess else { throw fail("update \(name)", s) }
    }

    func delete(name: String) throws -> Bool {
        let s = SecItemDelete(base(name) as CFDictionary)
        if s == errSecItemNotFound { return false }
        guard s == errSecSuccess else { throw fail("delete \(name)", s) }
        return true
    }

    func list() throws -> [String] {
        var q = base()
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        q[kSecReturnAttributes as String] = true
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return [] }
        guard s == errSecSuccess else { throw fail("list", s) }
        return ((out as? [[String: Any]]) ?? []).compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// Remove every item of this service.
    func removeAll() {
        SecItemDelete(base() as CFDictionary)
    }
}

/// Darwin notification state: the extension sets the time under a keyed name while it waits,
/// the app reads it (relay_core::store, "Liveness"). A registration kept by the setting process
/// ends with it.
final class DarwinLiveness: LivenessState, @unchecked Sendable {
    private let lock = NSLock()
    private var held: [String: Int32] = [:]

    func set(name: String, value: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        var token = held[name] ?? -1
        if token < 0 {
            guard notify_register_check(name, &token) == NOTIFY_STATUS_OK else {
                throw PlatformError.Failed(message: "notify_register_check failed")
            }
            held[name] = token
        }
        guard notify_set_state(token, value) == NOTIFY_STATUS_OK else {
            throw PlatformError.Failed(message: "notify_set_state failed")
        }
    }

    func get(name: String) -> UInt64? {
        var token: Int32 = -1
        guard notify_register_check(name, &token) == NOTIFY_STATUS_OK else { return nil }
        defer { notify_cancel(token) }
        var state: UInt64 = 0
        guard notify_get_state(token, &state) == NOTIFY_STATUS_OK else { return nil }
        return state
    }

    func release(name: String) {
        lock.lock()
        defer { lock.unlock() }
        if let t = held.removeValue(forKey: name) { notify_cancel(t) }
    }
}

enum ClientKeyError: Error, LocalizedError {
    case noEnclave
    case missing
    case outdated
    case accessControl
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .noEnclave: return "This device has no Secure Enclave: the keychain can't be turned on"
        case .missing: return "The keychain's client key is missing: turn the keychain off and on"
        case .outdated:
            return "The keychain's client key predates P-384 keys: turn the keychain off and on"
        case .accessControl: return "Could not create the key's access control"
        case .keychain(let s): return "Keychain error \(s)"
        }
    }
}

/// The extension's client identity: Secure Enclave P-384 and ML-DSA-87 keys, usable after
/// the first unlock without a biometric (approval is the gate). The app makes them; their
/// wrapped blobs sit in the shared group so the extension signs with them too. No software
/// fallback on devices, and no P-256 fallback: without an Enclave that makes P-384 keys the
/// feature is off.
final class ExtensionClientKey: DeviceKey, @unchecked Sendable {
    /// v 2: P-384. A v 1 item (P-256, before 2026-12-13) is refused as outdated.
    private struct Stored: Codable {
        var v: Int
        var p384: Data
        var mldsa87: Data
    }

    private static let account = "client-key"
    private let stored: Stored
    private let point: Data
    private let mldsaRaw: Data

    private static var items: SharedKeychainItems {
        SharedKeychainItems(service: KeychainShare.clientKeyService)
    }

    /// Load the key the app made.
    init() throws {
        guard let data = try Self.items.read(name: Self.account) else { throw ClientKeyError.missing }
        guard let s = try? JSONDecoder().decode(Stored.self, from: data), s.v == 2 else {
            throw ClientKeyError.outdated
        }
        stored = s
        (point, mldsaRaw) = try Self.publicKeys(s)
    }

    /// Make a new key, replacing any old one. The app only.
    static func create() throws -> ExtensionClientKey {
        #if targetEnvironment(simulator)
        // The simulator has no Secure Enclave: software keys, for development only.
        let s = Stored(
            v: 2, p384: P384.Signing.PrivateKey().rawRepresentation,
            mldsa87: try MLDSA87.PrivateKey().integrityCheckedRepresentation)
        #else
        guard SecureEnclave.isAvailable else { throw ClientKeyError.noEnclave }
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil)
        else { throw ClientKeyError.accessControl }
        let s = Stored(
            v: 2,
            p384: try EnclaveP384.create(ac),
            mldsa87: try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac).dataRepresentation)
        #endif
        _ = try? items.delete(name: account)
        guard try items.create(name: account, value: try JSONEncoder().encode(s)) else {
            throw ClientKeyError.keychain(errSecDuplicateItem)
        }
        return try ExtensionClientKey()
    }

    static func delete() {
        _ = try? items.delete(name: account)
    }

    func classicalPublicKey() -> Data { point }
    func mldsa87PublicKey() -> Data { mldsaRaw }

    /// Raw P-384 r || s over SHA-384, then the ML-DSA-87 signature (wire-format §1.4).
    func sign(message: Data) throws -> Data {
        do {
            #if targetEnvironment(simulator)
            var sig = try P384.Signing.PrivateKey(rawRepresentation: stored.p384)
                .signature(for: message).rawRepresentation
            sig.append(try MLDSA87.PrivateKey(integrityCheckedRepresentation: stored.mldsa87)
                .signature(for: message))
            return sig
            #else
            var sig = try EnclaveP384.sign(stored.p384, message, nil)
            sig.append(try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: stored.mldsa87)
                .signature(for: message))
            return sig
            #endif
        } catch {
            throw PlatformError.Failed(message: error.localizedDescription)
        }
    }

    private static func publicKeys(_ s: Stored) throws -> (Data, Data) {
        #if targetEnvironment(simulator)
        return (
            try P384.Signing.PrivateKey(rawRepresentation: s.p384).publicKey.x963Representation,
            try MLDSA87.PrivateKey(integrityCheckedRepresentation: s.mldsa87).publicKey.rawRepresentation
        )
        #else
        return (
            try EnclaveP384.publicPoint(s.p384, nil),
            try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: s.mldsa87).publicKey.rawRepresentation
        )
        #endif
    }
}
