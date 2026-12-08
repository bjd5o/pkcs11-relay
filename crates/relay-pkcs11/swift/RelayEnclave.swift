// The provider's Secure Enclave client key (docs/pqc-plan.md, "The provider's client key").
// C-callable functions over CryptoKit and Security.framework, linked into the macOS dylib and
// the iPadOS static library by build.rs. Rust calls them only from `ffi::enclave`.
//
// Keys are held as wrapped blobs, useless on another device. Every key has .privateKeyUsage
// and AfterFirstUnlockThisDeviceOnly, and no biometry: headless clients can't answer a prompt.
//
// kind 0: P-256 (CryptoKit). Public key: 65-byte uncompressed point. Signature: 64-byte r||s,
//         ECDSA over SHA-256.
// kind 1: ML-DSA-87 (CryptoKit). Public key: 2 592 bytes raw. Signature: 4 627 bytes, pure,
//         empty context.
// kind 2: P-384 (Security.framework SecKey; CryptoKit has no SecureEnclave.P384). Apple
//         documents P-256 only, but prototypes P13/P14 showed P-384 works. The blob is the key's
//         undocumented "toid" attribute, reloaded with SecKeyCreateWithData. Public key: 97-byte
//         uncompressed point. Signature: 96-byte r||s, ECDSA over SHA-384.
//
// Every function but relay_se_available returns 0 on success and writes its result to
// out[0..<cap], setting *outLen; on failure it returns 1 and writes a UTF-8 message instead.
// No function keeps state between calls.

import CryptoKit
import Foundation
import Security

private struct ShimError: Error, CustomStringConvertible {
    let description: String
    init(_ s: String) { description = s }
}

private func cfError(_ e: Unmanaged<CFError>?, _ what: String) -> ShimError {
    guard let e = e?.takeRetainedValue() else { return ShimError("\(what): unknown error") }
    return ShimError("\(what): \(CFErrorCopyDescription(e) as String)")
}

private func put(_ d: Data, _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                 _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    guard d.count <= cap else {
        return fail("result of \(d.count) bytes does not fit in \(cap)", out, cap, outLen)
    }
    d.copyBytes(to: out, count: d.count)
    outLen.pointee = d.count
    return 0
}

private func fail(_ msg: String, _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                  _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    let d = Data(msg.utf8.prefix(cap))
    d.copyBytes(to: out, count: d.count)
    outLen.pointee = d.count
    return 1
}

private func run(_ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                 _ outLen: UnsafeMutablePointer<Int>, _ body: () throws -> Data) -> Int32 {
    do { return try put(body(), out, cap, outLen) } catch {
        return fail("\(error)", out, cap, outLen)
    }
}

private func accessControl() throws -> SecAccessControl {
    var e: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &e)
    else { throw cfError(e, "access control") }
    return ac
}

// MARK: P-384 through SecKey

private func p384Create() throws -> Data {
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 384,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: [
            kSecAttrIsPermanent as String: false,
            kSecAttrAccessControl as String: try accessControl(),
        ] as [String: Any],
    ]
    var e: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &e) else {
        throw cfError(e, "creating the P-384 key")
    }
    let a = SecKeyCopyAttributes(key) as? [String: Any] ?? [:]
    guard (a[kSecAttrKeySizeInBits as String] as? Int) == 384,
          let blob = a["toid"] as? Data
    else { throw ShimError("the Secure Enclave did not return a P-384 key blob") }
    return blob
}

private func p384Load(_ blob: Data) throws -> SecKey {
    let attrs: [String: Any] = [
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        "toid": blob,
        kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
    var e: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(Data() as CFData, attrs as CFDictionary, &e) else {
        throw cfError(e, "loading the P-384 key")
    }
    guard (SecKeyCopyAttributes(key) as? [String: Any])?[kSecAttrKeySizeInBits as String]
            as? Int == 384
    else { throw ShimError("the blob is not a P-384 key") }
    return key
}

private func p384PublicKey(_ blob: Data) throws -> Data {
    var e: Unmanaged<CFError>?
    guard let pub = SecKeyCopyPublicKey(try p384Load(blob)),
          let d = SecKeyCopyExternalRepresentation(pub, &e) as Data?
    else { throw cfError(e, "the P-384 public key") }
    guard d.count == 97 else { throw ShimError("P-384 public key of \(d.count) bytes") }
    return d
}

private func p384Sign(_ blob: Data, _ msg: Data) throws -> Data {
    var e: Unmanaged<CFError>?
    guard let der = SecKeyCreateSignature(
        try p384Load(blob), .ecdsaSignatureMessageX962SHA384, msg as CFData, &e) as Data?
    else { throw cfError(e, "P-384 signing") }
    return try P384.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
}

// MARK: Exported functions

/// 1 if this device has a Secure Enclave, else 0.
@_cdecl("relay_se_available")
public func relaySeAvailable() -> Int32 { SecureEnclave.isAvailable ? 1 : 0 }

/// Make a new key of `kind`; the result is its wrapped blob.
@_cdecl("relay_se_create")
public func relaySeCreate(_ kind: Int32, _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                          _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    run(out, cap, outLen) {
        switch kind {
        case 0: return try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl())
            .dataRepresentation
        case 1: return try SecureEnclave.MLDSA87.PrivateKey(accessControl: accessControl())
            .dataRepresentation
        case 2: return try p384Create()
        default: throw ShimError("unknown key kind \(kind)")
        }
    }
}

/// The public key of the blob's key: loading it is also the check that the Enclave accepts it.
@_cdecl("relay_se_public_key")
public func relaySePublicKey(_ kind: Int32, _ blob: UnsafePointer<UInt8>, _ blobLen: Int,
                             _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                             _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    let b = Data(bytes: blob, count: blobLen)
    return run(out, cap, outLen) {
        switch kind {
        case 0: return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: b)
            .publicKey.x963Representation
        case 1: return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: b)
            .publicKey.rawRepresentation
        case 2: return try p384PublicKey(b)
        default: throw ShimError("unknown key kind \(kind)")
        }
    }
}

/// Sign `msg` with the blob's key.
@_cdecl("relay_se_sign")
public func relaySeSign(_ kind: Int32, _ blob: UnsafePointer<UInt8>, _ blobLen: Int,
                        _ msg: UnsafePointer<UInt8>, _ msgLen: Int,
                        _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                        _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    let b = Data(bytes: blob, count: blobLen)
    let m = Data(bytes: msg, count: msgLen)
    return run(out, cap, outLen) {
        switch kind {
        case 0: return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: b)
            .signature(for: m).rawRepresentation
        case 1: return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: b)
            .signature(for: m)
        case 2: return try p384Sign(b, m)
        default: throw ShimError("unknown key kind \(kind)")
        }
    }
}
