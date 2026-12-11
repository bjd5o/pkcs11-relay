// Prototype 0(d) of docs/pqc-plan.md: the C-callable CryptoKit shim the provider would link.
// Secure Enclave P-256 and ML-DSA-87 keys as opaque wrapped blobs (dataRepresentation), with
// .privateKeyUsage only and accessibility AfterFirstUnlockThisDeviceOnly, as the plan specifies.
//
// Every function returns 0 on success and writes its result to out[0..<cap], setting *outLen.
// On failure it returns 1 and writes a UTF-8 error message to out instead.
// kind: 0 = P-256 (public key: 65-byte uncompressed point; signature: 64-byte r||s over
// SHA-256), 1 = ML-DSA-87 (public key: 2592 bytes raw; signature: 4627 bytes, pure, empty context).

import CryptoKit
import Foundation
import Security

private func put(_ d: Data, _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                 _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    guard d.count <= cap else { return fail("buffer too small: need \(d.count)", out, cap, outLen) }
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

private func run(_ out: UnsafeMutablePointer<UInt8>, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>,
                 _ body: () throws -> Data) -> Int32 {
    do { return put(try body(), out, cap, outLen) } catch {
        return fail("\(error)", out, cap, outLen)
    }
}

private func accessControl() throws -> SecAccessControl {
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &err)
    else { throw err!.takeRetainedValue() as Error }
    return ac
}

@_cdecl("pqc_se_available")
public func pqcSeAvailable() -> Int32 { SecureEnclave.isAvailable ? 1 : 0 }

@_cdecl("pqc_se_create")
public func pqcSeCreate(_ kind: Int32, _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                        _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    run(out, cap, outLen) {
        switch kind {
        case 0: return try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl()).dataRepresentation
        case 1: return try SecureEnclave.MLDSA87.PrivateKey(accessControl: accessControl()).dataRepresentation
        default: throw NSError(domain: "shim", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad kind"])
        }
    }
}

@_cdecl("pqc_se_public_key")
public func pqcSePublicKey(_ kind: Int32, _ blob: UnsafePointer<UInt8>, _ blobLen: Int,
                           _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                           _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    let b = Data(bytes: blob, count: blobLen)
    return run(out, cap, outLen) {
        switch kind {
        case 0: return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: b).publicKey.x963Representation
        case 1: return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: b).publicKey.rawRepresentation
        default: throw NSError(domain: "shim", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad kind"])
        }
    }
}

@_cdecl("pqc_se_sign")
public func pqcSeSign(_ kind: Int32, _ blob: UnsafePointer<UInt8>, _ blobLen: Int,
                      _ msg: UnsafePointer<UInt8>, _ msgLen: Int,
                      _ out: UnsafeMutablePointer<UInt8>, _ cap: Int,
                      _ outLen: UnsafeMutablePointer<Int>) -> Int32 {
    let b = Data(bytes: blob, count: blobLen)
    let m = Data(bytes: msg, count: msgLen)
    return run(out, cap, outLen) {
        switch kind {
        case 0: return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: b).signature(for: m).rawRepresentation
        case 1: return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: b).signature(for: m)
        default: throw NSError(domain: "shim", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad kind"])
        }
    }
}
