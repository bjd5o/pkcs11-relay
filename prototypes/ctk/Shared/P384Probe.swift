// P13: does the Secure Enclave really hold a P-384 key? Apple documents P-256 only; a 2021
// forum thread (developer.apple.com/forums/thread/694855) reports that SecKeyCreateRandomKey
// with kSecAttrTokenIDSecureEnclave and 384 bits succeeds and signs, and DTS says "the official
// word is that the SE only supports P-256 keys". This probe checks what actually comes back.
//
// For each case it makes a non-permanent key and records:
// - whether creation succeeds, and the key's reported token, type and size;
// - the public key's length (97 bytes = P-384 uncompressed, 65 = P-256);
// - whether the private key exports (a Secure Enclave key never does; a software key does);
// - an ECDSA signature, verified by Security and, separately, by CryptoKit's software verifier
//   for the expected curve (so a P-256 key can't pass as P-384);
// - ECDH with a CryptoKit software key, compared with CryptoKit's own result;
// - for Enclave keys, the wrapped blob: the key's "toid" (token object id) attribute, which is
//   what CryptoKit's SecureEnclave.P256 dataRepresentation holds. CryptoKit has no
//   SecureEnclave.P384, so the provider would have to save and reload this blob itself. The probe
//   rebuilds a key from the blob alone, signs with it and verifies against the original public
//   key. "toid" is an undocumented attribute name;
// - the median time of 20 signatures (Enclave operations take milliseconds, software ones far
//   less).
//
// Cases: Enclave P-256 (the known-good control), Enclave P-384 bare (the forum's shape), Enclave
// P-384 with .privateKeyUsage (how we'd make it), and software P-384 (the exportable control).
// Shared by the CTKProto app (P13 button) and the Mac command line
// (prototypes/pqc/se-p384/run.sh).

import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum P384Probe {
    struct Case {
        let name: String
        let bits: Int
        let enclave: Bool
        let accessControl: Bool
    }

    static let cases = [
        Case(name: "enclave P-256 +privateKeyUsage (control)", bits: 256, enclave: true, accessControl: true),
        Case(name: "enclave P-384 bare (forum shape)", bits: 384, enclave: true, accessControl: false),
        Case(name: "enclave P-384 +privateKeyUsage", bits: 384, enclave: true, accessControl: true),
        Case(name: "software P-384 (control)", bits: 384, enclave: false, accessControl: false),
    ]

    static func run(_ log: (String) -> Void) {
        log("P13 start: \(osDescription())")
        for c in cases {
            log("P13 [\(c.name)]")
            for line in probe(c) { log("P13   \(line)") }
        }
        log("P13 done")
    }

    private static func osDescription() -> String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        var sys = utsname()
        uname(&sys)
        let machine = withUnsafeBytes(of: &sys.machine) { raw in
            String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        return "OS \(v.majorVersion).\(v.minorVersion).\(v.patchVersion), \(machine)"
    }

    private static func errString(_ e: Unmanaged<CFError>?) -> String {
        guard let e = e?.takeRetainedValue() else { return "unknown error" }
        return "\(CFErrorGetDomain(e) as String) \(CFErrorGetCode(e)): \(CFErrorCopyDescription(e) as String)"
    }

    private static func probe(_ c: Case) -> [String] {
        var out: [String] = []
        var priv: [String: Any] = [kSecAttrIsPermanent as String: false]
        if c.accessControl {
            var e: Unmanaged<CFError>?
            guard let ac = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &e)
            else { return ["access control FAILED: \(errString(e))"] }
            priv[kSecAttrAccessControl as String] = ac
        }
        var attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: c.bits,
            kSecPrivateKeyAttrs as String: priv,
        ]
        if c.enclave { attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave }

        var e: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &e) else {
            return ["create FAILED: \(errString(e))"]
        }
        out.append("create ok")

        // What the key says about itself.
        let a = SecKeyCopyAttributes(key) as? [String: Any] ?? [:]
        let token = a[kSecAttrTokenID as String].map { "\($0)" } ?? "none"
        let size = a[kSecAttrKeySizeInBits as String].map { "\($0)" } ?? "?"
        let eff = a[kSecAttrEffectiveKeySize as String].map { "\($0)" } ?? "?"
        out.append("attributes: token=\(token) sizeInBits=\(size) effectiveSize=\(eff)")

        // Public key length decides the curve.
        guard let pub = SecKeyCopyPublicKey(key),
              let pubData = SecKeyCopyExternalRepresentation(pub, &e) as Data?
        else { return out + ["public key FAILED: \(errString(e))"] }
        let curve = pubData.count == 97 ? "P-384" : pubData.count == 65 ? "P-256" : "unknown"
        out.append("public key: \(pubData.count) bytes (\(curve))")

        // A Secure Enclave private key never leaves; a software one does.
        if let privData = SecKeyCopyExternalRepresentation(key, &e) as Data? {
            out.append("private export: SUCCEEDED, \(privData.count) bytes (not in the Enclave)")
        } else {
            out.append("private export: refused (\(errString(e)))")
        }

        // Sign, then verify twice.
        let alg: SecKeyAlgorithm = c.bits == 384
            ? .ecdsaSignatureMessageX962SHA384 : .ecdsaSignatureMessageX962SHA256
        let msg = Data("relay-pkcs11 P13 probe".utf8)
        guard SecKeyIsAlgorithmSupported(key, .sign, alg) else {
            return out + ["sign: algorithm not supported"]
        }
        guard let sig = SecKeyCreateSignature(key, alg, msg as CFData, &e) as Data? else {
            return out + ["sign FAILED: \(errString(e))"]
        }
        let secOK = SecKeyVerifySignature(pub, alg, msg as CFData, sig as CFData, &e)
        var ckOK = false
        if c.bits == 384,
           let k = try? P384.Signing.PublicKey(x963Representation: pubData),
           let s = try? P384.Signing.ECDSASignature(derRepresentation: sig) {
            ckOK = k.isValidSignature(s, for: msg)
        } else if c.bits == 256,
                  let k = try? P256.Signing.PublicKey(x963Representation: pubData),
                  let s = try? P256.Signing.ECDSASignature(derRepresentation: sig) {
            ckOK = k.isValidSignature(s, for: msg)
        }
        out.append("sign ok: \(sig.count)-byte DER; Security verifies=\(secOK), CryptoKit P-\(c.bits) verifies=\(ckOK)")

        // ECDH with a software peer, checked against CryptoKit.
        out.append(ecdh(key, bits: c.bits, pubData: pubData))

        if c.enclave { out.append(blobRoundTrip(key, pub: pub, alg: alg)) }

        // Timing.
        var times: [Double] = []
        for _ in 0..<20 {
            let t = DispatchTime.now().uptimeNanoseconds
            _ = SecKeyCreateSignature(key, alg, msg as CFData, nil)
            times.append(Double(DispatchTime.now().uptimeNanoseconds - t) / 1e6)
        }
        times.sort()
        out.append(String(format: "sign time: median %.2f ms (min %.2f, max %.2f)",
                          times[10], times[0], times[19]))
        return out
    }

    private static func blobRoundTrip(_ key: SecKey, pub: SecKey, alg: SecKeyAlgorithm) -> String {
        let a = SecKeyCopyAttributes(key) as? [String: Any] ?? [:]
        guard let blob = a["toid"] as? Data else { return "blob: no toid attribute" }
        let attrs: [String: Any] = [
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            "toid": blob,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        var e: Unmanaged<CFError>?
        guard let again = SecKeyCreateWithData(Data() as CFData, attrs as CFDictionary, &e) else {
            return "blob: \(blob.count) bytes; reload FAILED: \(errString(e))"
        }
        let msg = Data("relay-pkcs11 P13 blob".utf8)
        guard let sig = SecKeyCreateSignature(again, alg, msg as CFData, &e) as Data? else {
            return "blob: \(blob.count) bytes; reloaded, sign FAILED: \(errString(e))"
        }
        let ok = SecKeyVerifySignature(pub, alg, msg as CFData, sig as CFData, &e)
        return "blob: \(blob.count) bytes; reloaded key signs, verifies with the original public key=\(ok)"
    }

    // MARK: P14: P-384 + ML-DSA-87 behind one Face ID

    /// P14: P11 with the classical half on P-384. Both Enclave keys carry .privateKeyUsage +
    /// .biometryCurrentSet and WhenUnlockedThisDeviceOnly, as the approver's device key would.
    /// The P-384 key is a SecKey reloaded from its "toid" blob with kSecUseAuthenticationContext;
    /// the ML-DSA-87 key is CryptoKit's, reloaded from its dataRepresentation. One evaluated
    /// LAContext should sign with both, twice. An unevaluated context must be refused by each key
    /// on its own. Blobs stay in memory; nothing is written to the keychain.
    static func biometricRun() async -> [String] {
        var lines: [String] = []
        guard #available(iOS 26.0, macOS 26.0, *) else { return ["P14 needs iOS/macOS 26"] }
        var e: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &e)
        else { return ["P14 access control FAILED: \(errString(e))"] }

        // Make both keys. Creating a biometric key needs no Face ID.
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
                kSecAttrAccessControl as String: ac,
            ] as [String: Any],
        ]
        guard let made = SecKeyCreateRandomKey(attrs as CFDictionary, &e),
              let pub = SecKeyCopyPublicKey(made),
              let pBlob = (SecKeyCopyAttributes(made) as? [String: Any])?["toid"] as? Data
        else { return ["P14 P-384 key FAILED: \(errString(e))"] }
        let mBlob: Data
        do {
            mBlob = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac).dataRepresentation
        } catch {
            return ["P14 ML-DSA-87 key FAILED: \(error.localizedDescription)"]
        }
        lines.append("P14 keys made: blobs \(pBlob.count)+\(mBlob.count) B")

        func p384Sign(_ ctx: LAContext) throws -> (Int, Double) {
            var attrs: [String: Any] = [
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                "toid": pBlob,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            ]
            attrs[kSecUseAuthenticationContext as String] = ctx
            var e: Unmanaged<CFError>?
            guard let key = SecKeyCreateWithData(Data() as CFData, attrs as CFDictionary, &e) else {
                throw e!.takeRetainedValue() as Error
            }
            let msg = Data("relay-pkcs11 P14 \(Date())".utf8)
            let t = Date()
            guard let sig = SecKeyCreateSignature(
                key, .ecdsaSignatureMessageX962SHA384, msg as CFData, &e) as Data?
            else { throw e!.takeRetainedValue() as Error }
            let ms = Date().timeIntervalSince(t) * 1000
            guard let k = try? P384.Signing.PublicKey(
                      x963Representation: SecKeyCopyExternalRepresentation(pub, nil)! as Data),
                  let s = try? P384.Signing.ECDSASignature(derRepresentation: sig),
                  k.isValidSignature(s, for: msg)
            else { throw NSError(domain: "P14", code: 1, userInfo: [NSLocalizedDescriptionKey: "P-384 signature does not verify"]) }
            return (sig.count, ms)
        }
        func mldsaSign(_ ctx: LAContext) throws -> (Int, Double) {
            let key = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: mBlob, authenticationContext: ctx)
            let msg = Data("relay-pkcs11 P14 \(Date())".utf8)
            let t = Date()
            let sig = try key.signature(for: msg)
            let ms = Date().timeIntervalSince(t) * 1000
            guard key.publicKey.isValidSignature(sig, for: msg) else {
                throw NSError(domain: "P14", code: 2, userInfo: [NSLocalizedDescriptionKey: "ML-DSA-87 signature does not verify"])
            }
            return (sig.count, ms)
        }
        func both(_ ctx: LAContext) throws -> String {
            let (pl, pt) = try p384Sign(ctx)
            let (ml, mt) = try mldsaSign(ctx)
            return String(format: "ok: both signed and verified; sig %d+%d B; sign %.0f ms + %.0f ms",
                          pl, ml, pt, mt)
        }

        // One Face ID, then both keys twice through that context.
        let ctx = LAContext()
        do {
            try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                         localizedReason: "P14: sign with Enclave P-384 and ML-DSA-87")
            lines.append("P14 one Face ID, " + (try both(ctx)))
            lines.append("P14 same context again, " + (try both(ctx)))
        } catch {
            lines.append("P14 FAILED: \(error.localizedDescription)")
        }
        ctx.invalidate()

        // An unevaluated context must be refused by each key on its own.
        for (name, f) in [("P-384", p384Sign), ("ML-DSA-87", mldsaSign)] {
            let cold = LAContext()
            cold.interactionNotAllowed = true
            do {
                _ = try f(cold)
                lines.append("P14 \(name) unevaluated context SIGNED (unexpected)")
            } catch {
                lines.append("P14 \(name) unevaluated context refused, as expected: \(error.localizedDescription)")
            }
        }
        return lines
    }

    private static func ecdh(_ key: SecKey, bits: Int, pubData: Data) -> String {
        var e: Unmanaged<CFError>?
        let alg = SecKeyAlgorithm.ecdhKeyExchangeStandard
        guard SecKeyIsAlgorithmSupported(key, .keyExchange, alg) else {
            return "ecdh: algorithm not supported"
        }
        let peerPub: Data
        let expected: Data?
        if bits == 384 {
            let peer = P384.KeyAgreement.PrivateKey()
            peerPub = peer.publicKey.x963Representation
            expected = (try? P384.KeyAgreement.PublicKey(x963Representation: pubData))
                .flatMap { try? peer.sharedSecretFromKeyAgreement(with: $0) }
                .map { $0.withUnsafeBytes { Data($0) } }
        } else {
            let peer = P256.KeyAgreement.PrivateKey()
            peerPub = peer.publicKey.x963Representation
            expected = (try? P256.KeyAgreement.PublicKey(x963Representation: pubData))
                .flatMap { try? peer.sharedSecretFromKeyAgreement(with: $0) }
                .map { $0.withUnsafeBytes { Data($0) } }
        }
        let peerAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: bits,
        ]
        guard let peerKey = SecKeyCreateWithData(peerPub as CFData, peerAttrs as CFDictionary, &e)
        else { return "ecdh: peer key FAILED: \(errString(e))" }
        guard let secret = SecKeyCopyKeyExchangeResult(
            key, alg, peerKey, [:] as CFDictionary, &e) as Data?
        else { return "ecdh FAILED: \(errString(e))" }
        return "ecdh ok: \(secret.count)-byte secret, matches CryptoKit=\(secret == expected)"
    }
}
