// The three dual Secure Enclave keys behind relay-ffi's `DeviceKey` trait (docs/pqc-plan.md).
//
// - device key: `.privateKeyUsage` + `.biometryCurrentSet`. Signs responses, denials and the
//   key bindings, so every signature needs a fresh Face ID / Touch ID. The approval flow
//   evaluates one LAContext and hands it here, so one biometric covers the whole approval, both
//   halves included (prototype P14).
// - auth key: `.privateKeyUsage` only. Signs routine relay calls (polling), never responses.
// - admin key: `.privateKeyUsage` + `.biometryCurrentSet`. Signs the Clients and Approvers calls
//   (wire-format §8.5). One LAContext covers a screen session of at most an hour.
//
// Each key is a pair that signs the same bytes (wire-format §1.4):
// - classical: P-384, a Security.framework SecKey in the Enclave (CryptoKit has no
//   SecureEnclave.P384). Apple documents only P-256 there; prototypes P13 and P14 showed P-384
//   works. Its blob is the key's undocumented "toid" attribute. If the Enclave refuses P-384,
//   P-256 through CryptoKit (decisions, 2026-12-07, "Two dual shapes").
// - ML-DSA-87 through CryptoKit.
// `sign` returns the raw classical r || s (96 bytes over SHA-384, or 64 over SHA-256) followed by
// the 4 627-byte ML-DSA-87 signature. Rust checks every signature before it is used.
//
// Both blobs sit in one data-protection keychain item per key, as JSON. Never hand the Enclave
// a blob that was altered: one flipped byte in a P-384 blob panicked the Secure Enclave
// Processor and the whole Mac (2026-12-07). Only blobs this Enclave made reach it.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum EnclaveKeyError: Error, LocalizedError {
    case keychain(OSStatus)
    case accessControl
    case noBiometricContext
    case outdated
    case enclave(String)

    var errorDescription: String? {
        switch self {
        case .keychain(let s): return "Keychain error \(s)"
        case .accessControl: return "Could not create the key's access control"
        case .noBiometricContext: return "Face ID is needed first"
        case .outdated:
            return "This device's keys predate post-quantum keys: reset the app and enroll again"
        case .enclave(let s): return "Secure Enclave: \(s)"
        }
    }
}

final class EnclaveKey: DeviceKey, @unchecked Sendable {
    enum Kind: String {
        case device = "device-key"
        case auth = "relay-auth-key"
        case admin = "admin-auth-key"

        var needsBiometric: Bool { self != .auth }
    }

    enum Classical: String, Codable {
        case p384, p256
    }

    /// The keychain item: both halves of one dual key.
    private struct Stored: Codable {
        var v: Int
        var classical: Classical
        var classicalBlob: Data
        var mldsa87Blob: Data

        enum CodingKeys: String, CodingKey {
            case v, classical
            case classicalBlob = "classical_blob"
            case mldsa87Blob = "mldsa87_blob"
        }
    }

    let kind: Kind
    private let lock = NSLock()
    private var context: LAContext?
    private let stored: Stored
    private let classicalPoint: Data
    private let mldsa87Raw: Data

    /// Load the key from the keychain, or create it in the Secure Enclave.
    init(_ kind: Kind) throws {
        self.kind = kind
        if let data = try Keychain.read(account: kind.rawValue) {
            // Before dual keys the item was a bare P-256 blob, which isn't JSON.
            guard let s = try? JSONDecoder().decode(Stored.self, from: data), s.v == 1 else {
                throw EnclaveKeyError.outdated
            }
            stored = s
        } else {
            stored = try Self.create(kind)
            try Keychain.write(account: kind.rawValue, data: try JSONEncoder().encode(stored))
        }
        (classicalPoint, mldsa87Raw) = try Self.publicKeys(stored)
    }

    /// The evaluated biometric context for the next signatures (device and admin keys).
    func use(_ context: LAContext?) {
        lock.lock()
        self.context = context
        lock.unlock()
    }

    func classicalPublicKey() -> Data { classicalPoint }
    func mldsa87PublicKey() -> Data { mldsa87Raw }

    func sign(message: Data) throws -> Data {
        lock.lock()
        let ctx = context
        lock.unlock()
        do {
            #if targetEnvironment(simulator)
            return try Self.softwareSign(stored, message)
            #else
            if kind.needsBiometric && ctx == nil { throw EnclaveKeyError.noBiometricContext }
            var sig = try Self.classicalSign(stored, message, ctx)
            let m = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: stored.mldsa87Blob, authenticationContext: ctx)
            sig.append(try m.signature(for: message))
            return sig
            #endif
        } catch {
            throw PlatformError.Failed(message: error.localizedDescription)
        }
    }

    /// Delete every key (re-enrollment from scratch).
    static func reset() {
        Keychain.delete(account: Kind.device.rawValue)
        Keychain.delete(account: Kind.auth.rawValue)
        Keychain.delete(account: Kind.admin.rawValue)
    }

    // MARK: creating

    private static func create(_ kind: Kind) throws -> Stored {
        #if targetEnvironment(simulator)
        // The simulator has no Secure Enclave: software keys, for development only.
        return Stored(
            v: 1, classical: .p384,
            classicalBlob: P384.Signing.PrivateKey().rawRepresentation,
            mldsa87Blob: try MLDSA87.PrivateKey().integrityCheckedRepresentation)
        #else
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if kind.needsBiometric { flags.insert(.biometryCurrentSet) }
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)
        else { throw EnclaveKeyError.accessControl }
        // Creating a key needs no biometric, even with .biometryCurrentSet.
        let mldsa87 = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac).dataRepresentation
        let classical: Classical
        let blob: Data
        if let p384 = try? p384Create(ac) {
            (classical, blob) = (.p384, p384)
        } else {
            (classical, blob) = (.p256, try SecureEnclave.P256.Signing.PrivateKey(
                compactRepresentable: false, accessControl: ac
            ).dataRepresentation)
        }
        return Stored(v: 1, classical: classical, classicalBlob: blob, mldsa87Blob: mldsa87)
        #endif
    }

    /// A new Enclave P-384 key's "toid" blob, or an error if the Enclave refuses P-384.
    private static func p384Create(_ ac: SecAccessControl) throws -> Data {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
                kSecAttrAccessControl as String: ac,
            ] as [String: Any],
        ]
        var e: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &e) else {
            throw cfError(e)
        }
        guard let blob = (SecKeyCopyAttributes(key) as? [String: Any])?["toid"] as? Data else {
            throw EnclaveKeyError.enclave("the P-384 key has no wrapped blob")
        }
        return blob
    }

    // MARK: using

    /// The Enclave P-384 key behind a blob this Enclave made.
    private static func p384Key(_ blob: Data, _ ctx: LAContext?) throws -> SecKey {
        var attrs: [String: Any] = [
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            "toid": blob,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        if let ctx { attrs[kSecUseAuthenticationContext as String] = ctx }
        var e: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data() as CFData, attrs as CFDictionary, &e) else {
            throw cfError(e)
        }
        return key
    }

    /// The classical half's raw r || s.
    private static func classicalSign(_ s: Stored, _ message: Data, _ ctx: LAContext?) throws -> Data {
        switch s.classical {
        case .p384:
            let key = try p384Key(s.classicalBlob, ctx)
            var e: Unmanaged<CFError>?
            guard let der = SecKeyCreateSignature(
                key, .ecdsaSignatureMessageX962SHA384, message as CFData, &e) as Data?
            else { throw cfError(e) }
            return try P384.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        case .p256:
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: s.classicalBlob, authenticationContext: ctx)
            return try key.signature(for: message).rawRepresentation
        }
    }

    /// The uncompressed classical point and the raw ML-DSA-87 key. Reading public keys needs no
    /// authentication.
    private static func publicKeys(_ s: Stored) throws -> (Data, Data) {
        #if targetEnvironment(simulator)
        let point: Data
        switch s.classical {
        case .p384:
            point = try P384.Signing.PrivateKey(rawRepresentation: s.classicalBlob)
                .publicKey.x963Representation
        case .p256:
            point = try P256.Signing.PrivateKey(rawRepresentation: s.classicalBlob)
                .publicKey.x963Representation
        }
        let m = try MLDSA87.PrivateKey(integrityCheckedRepresentation: s.mldsa87Blob)
        return (point, m.publicKey.rawRepresentation)
        #else
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        let point: Data
        switch s.classical {
        case .p384:
            guard let pub = SecKeyCopyPublicKey(try p384Key(s.classicalBlob, ctx)) else {
                throw EnclaveKeyError.enclave("the P-384 key has no public key")
            }
            var e: Unmanaged<CFError>?
            guard let x963 = SecKeyCopyExternalRepresentation(pub, &e) as Data? else {
                throw cfError(e)
            }
            point = x963
        case .p256:
            point = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: s.classicalBlob, authenticationContext: ctx
            ).publicKey.x963Representation
        }
        let m = try SecureEnclave.MLDSA87.PrivateKey(
            dataRepresentation: s.mldsa87Blob, authenticationContext: ctx)
        return (point, m.publicKey.rawRepresentation)
        #endif
    }

    #if targetEnvironment(simulator)
    private static func softwareSign(_ s: Stored, _ message: Data) throws -> Data {
        var sig: Data
        switch s.classical {
        case .p384:
            sig = try P384.Signing.PrivateKey(rawRepresentation: s.classicalBlob)
                .signature(for: message).rawRepresentation
        case .p256:
            sig = try P256.Signing.PrivateKey(rawRepresentation: s.classicalBlob)
                .signature(for: message).rawRepresentation
        }
        sig.append(try MLDSA87.PrivateKey(integrityCheckedRepresentation: s.mldsa87Blob)
            .signature(for: message))
        return sig
    }
    #endif

    private static func cfError(_ e: Unmanaged<CFError>?) -> EnclaveKeyError {
        guard let e = e?.takeRetainedValue() else { return .enclave("unknown error") }
        return .enclave(CFErrorCopyDescription(e) as String)
    }
}

/// Ask for Face ID / Touch ID once; the returned context authorizes the device key's
/// signatures for this approval.
func evaluateBiometrics(reason: String) async throws -> LAContext? {
    #if targetEnvironment(simulator)
    return nil
    #else
    let ctx = LAContext()
    try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
    return ctx
    #endif
}

/// The key blobs (Secure Enclave-encrypted on devices) in the data-protection keychain,
/// this device only.
enum Keychain {
    private static let service = "relay-approver"

    static func read(account: String) throws -> Data? {
        var out: AnyObject?
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnData as String: true,
        ]
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return nil }
        guard s == errSecSuccess else { throw EnclaveKeyError.keychain(s) }
        return out as? Data
    }

    static func write(account: String, data: Data) throws {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else { throw EnclaveKeyError.keychain(s) }
    }

    static func delete(account: String) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        SecItemDelete(q as CFDictionary)
    }
}
