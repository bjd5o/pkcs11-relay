// Prototypes 0(a) and 0(b) of docs/pqc-plan.md: dual Secure Enclave keys (P-256 + ML-DSA-87)
// through CryptoKit, as the approver app and the keychain extension would hold them.
//
// - P11 (0(a)): the approver's device-key shape. Both keys carry .privateKeyUsage +
//   .biometryCurrentSet and WhenUnlockedThisDeviceOnly. One evaluated LAContext should sign
//   with both, after a single Face ID.
// - P12 (0(b)): the keychain extension's client-key shape. Both keys carry .privateKeyUsage only
//   and AfterFirstUnlockThisDeviceOnly. The app makes them; their wrapped blobs sit in
//   generic-password items in the shared keychain group; the extension signs with them, also
//   while the device is locked.
//
// Signatures are checked with CryptoKit here. The Mac probe (prototypes/pqc/enclave-shim)
// already showed that RustCrypto verifies CryptoKit's Secure Enclave signatures.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum DualKeys {
    enum Shape: String {
        case biometric = "dual-bio"    // P11
        case extensionKey = "dual-ext" // P12

        var accessibility: CFString {
            self == .biometric ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        var flags: SecAccessControlCreateFlags {
            self == .biometric ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
        }
    }

    static func fail(_ s: String) -> Error {
        NSError(domain: "ctk-proto", code: 3, userInfo: [NSLocalizedDescriptionKey: s])
    }

    // MARK: Blob storage: generic-password items in the shared keychain group

    private static func query(_ account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "ctk-proto.dual",
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: Proto.keychainGroup,
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        #endif
        return q
    }

    private static func writeBlob(_ account: String, _ data: Data, _ shape: Shape) throws {
        SecItemDelete(query(account) as CFDictionary)
        var q = query(account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = shape.accessibility
        let st = SecItemAdd(q as CFDictionary, nil)
        guard st == errSecSuccess else { throw fail("storing \(account): status \(st)") }
    }

    private static func readBlob(_ account: String) throws -> Data {
        var q = query(account)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess, let d = out as? Data else {
            throw fail("reading \(account): status \(st) \(SecCopyErrorMessageString(st, nil) as String? ?? "")")
        }
        return d
    }

    // MARK: Make, sign, verify

    /// Make both Enclave keys for `shape` and store their wrapped blobs.
    static func make(_ shape: Shape) throws -> String {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw fail("needs iOS/macOS 26") }
        guard SecureEnclave.isAvailable else { throw fail("no Secure Enclave") }
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, shape.accessibility, shape.flags, &err) else {
            throw err!.takeRetainedValue() as Error
        }
        let p = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
        let m = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac)
        try writeBlob("\(shape.rawValue).p256", p.dataRepresentation, shape)
        try writeBlob("\(shape.rawValue).mldsa87", m.dataRepresentation, shape)
        return "made: blobs \(p.dataRepresentation.count)+\(m.dataRepresentation.count) B"
    }

    /// Sign one message with both keys (with `context` when given) and verify both signatures.
    static func signBoth(_ shape: Shape, context: LAContext?) throws -> String {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw fail("needs iOS/macOS 26") }
        let pBlob = try readBlob("\(shape.rawValue).p256")
        let mBlob = try readBlob("\(shape.rawValue).mldsa87")
        let msg = Data("ctk-proto dual \(shape.rawValue) \(Date())".utf8)
        let p = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: pBlob, authenticationContext: context)
        let m = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: mBlob, authenticationContext: context)
        let t0 = Date()
        let pSig = try p.signature(for: msg)
        let t1 = Date()
        let mSig = try m.signature(for: msg)
        let t2 = Date()
        guard p.publicKey.isValidSignature(pSig, for: msg) else { throw fail("P-256 signature does not verify") }
        guard m.publicKey.isValidSignature(mSig, for: msg) else { throw fail("ML-DSA-87 signature does not verify") }
        return String(format: "ok: both signed and verified; sig %d+%d B; sign %.0f ms + %.0f ms",
                      pSig.rawRepresentation.count, mSig.count,
                      t1.timeIntervalSince(t0) * 1000, t2.timeIntervalSince(t1) * 1000)
    }

    /// P11: one Face ID, then both device-key signatures with that context. Then check that a
    /// context which hasn't been evaluated is refused (no silent signing without a biometric).
    static func biometricRun() async -> [String] {
        var lines: [String] = []
        do {
            lines.append("P11 keys " + (try make(.biometric)))
            let ctx = LAContext()
            try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                         localizedReason: "P11: sign with both Enclave keys")
            lines.append("P11 one Face ID, " + (try signBoth(.biometric, context: ctx)))
            lines.append("P11 same context again, " + (try signBoth(.biometric, context: ctx)))
            ctx.invalidate()
        } catch {
            lines.append("P11 FAILED: \(error.localizedDescription)")
        }
        do {
            let cold = LAContext()
            cold.interactionNotAllowed = true
            lines.append("P11 unevaluated context SIGNED (unexpected): " + (try signBoth(.biometric, context: cold)))
        } catch {
            lines.append("P11 unevaluated context refused, as expected: \(error.localizedDescription)")
        }
        return lines
    }
}
