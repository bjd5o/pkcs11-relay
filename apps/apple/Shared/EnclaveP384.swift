// Secure Enclave P-384 through Security.framework (CryptoKit has no SecureEnclave.P384), shared
// by the app's device keys (EnclaveKey) and the keychain extension's client key. Apple documents
// only P-256 in the Enclave; prototypes P13 and P14 showed P-384 works. A key's blob is its
// undocumented "toid" attribute.
//
// Never hand the Enclave a blob that was altered: one flipped byte in a P-384 blob panicked the
// Secure Enclave Processor and the whole Mac (2026-12-07). Only blobs this Enclave made, read
// back from the keychain items they were stored in, reach `key`.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum EnclaveP384 {
    struct Failure: Error, LocalizedError {
        let message: String
        var errorDescription: String? { "Secure Enclave: \(message)" }
    }

    /// A new Enclave P-384 key's blob, or an error if the Enclave refuses P-384.
    static func create(_ ac: SecAccessControl) throws -> Data {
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
            throw failure(e)
        }
        guard let blob = (SecKeyCopyAttributes(key) as? [String: Any])?["toid"] as? Data else {
            throw Failure(message: "the P-384 key has no wrapped blob")
        }
        return blob
    }

    /// The Enclave P-384 key behind a blob this Enclave made.
    static func key(_ blob: Data, _ ctx: LAContext?) throws -> SecKey {
        var attrs: [String: Any] = [
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            "toid": blob,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        if let ctx { attrs[kSecUseAuthenticationContext as String] = ctx }
        var e: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data() as CFData, attrs as CFDictionary, &e) else {
            throw failure(e)
        }
        return key
    }

    /// Raw r || s (96 bytes) over SHA-384 of the message.
    static func sign(_ blob: Data, _ message: Data, _ ctx: LAContext?) throws -> Data {
        var e: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(
            try key(blob, ctx), .ecdsaSignatureMessageX962SHA384, message as CFData, &e) as Data?
        else { throw failure(e) }
        return try P384.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
    }

    /// The uncompressed public point.
    static func publicPoint(_ blob: Data, _ ctx: LAContext?) throws -> Data {
        guard let pub = SecKeyCopyPublicKey(try key(blob, ctx)) else {
            throw Failure(message: "the P-384 key has no public key")
        }
        var e: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(pub, &e) as Data? else {
            throw failure(e)
        }
        return x963
    }

    private static func failure(_ e: Unmanaged<CFError>?) -> Failure {
        guard let e = e?.takeRetainedValue() else { return Failure(message: "unknown error") }
        return Failure(message: CFErrorCopyDescription(e) as String)
    }
}
