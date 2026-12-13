// A stand-in third-party app for the keychain extension's device gate
// (docs/keychain-extension-plan.md, Gate): it finds the relay token's keys through the keychain,
// as any app would, runs one operation, and checks the result itself. It never sees the card,
// the relay or the approver app. Results stay on screen; only whether they check out is shown.

import CryptoKit
import Security
import SwiftUI
#if os(iOS)
import UIKit
#endif

@main
struct KeychainCallerApp: App {
    @StateObject private var m = CallerModel()
    var body: some Scene { WindowGroup { CallerView().environmentObject(m) } }
}

struct TokenKey: Identifiable, Hashable {
    let id: String
    let label: String
    let ref: SecKey
}

enum Op: String, CaseIterable, Identifiable {
    case ecdsaMessage = "ECDSA, message, SHA-256"
    case ecdsaDigest = "ECDSA, digest, SHA-256 (hash first)"
    case rsaSign = "RSA PKCS#1 v1.5, message, SHA-256"
    case rsaDecrypt = "RSA-OAEP SHA-256 decrypt"
    case ecdh = "ECDH key exchange"
    var id: String { rawValue }
}

@MainActor
final class CallerModel: ObservableObject {
    @Published var keys: [TokenKey] = []
    @Published var selected: String?
    @Published var op: Op = .ecdsaMessage
    @Published var delay: Double = 20
    @Published var lines: [String] = []

    func say(_ s: String) {
        lines.append("\(Date().formatted(date: .omitted, time: .standard)) \(s)")
        NSLog("keychain-caller %@", s)
    }

    /// The relay token's keys, by label. Only that token: never another token's or a card's.
    func load() {
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: kSecAttrAccessGroupToken,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        #endif
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        let items = ((out as? [[String: Any]]) ?? []).filter {
            ($0[kSecAttrTokenID as String] as? String)?.contains(".relay-approver.keychain") == true
        }
        say("token keys: status \(st), \(items.count) found")
        var found: [TokenKey] = []
        for a in items {
            let tid = a[kSecAttrTokenID as String] as? String ?? ""
            let label = a[kSecAttrLabel as String] as? String ?? "(no label)"
            if let ref = reference(tokenID: tid, label: label) {
                found.append(TokenKey(id: "\(tid)/\(label)", label: label, ref: ref))
            }
        }
        keys = found.sorted { $0.label < $1.label }
        if selected == nil || !keys.contains(where: { $0.id == selected }) {
            selected = keys.first?.id
        }
    }

    private func reference(tokenID: String, label: String) -> SecKey? {
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: kSecAttrAccessGroupToken,
            kSecAttrTokenID as String: tokenID,
            kSecAttrLabel as String: label,
            kSecReturnRef as String: true,
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        #endif
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess, let ref = out, CFGetTypeID(ref) == SecKeyGetTypeID() else {
            say("\(label): no reference (status \(st))")
            return nil
        }
        return (ref as! SecKey)
    }

    /// Run the operation after `after` seconds, so the phone can be locked or this app
    /// killed meanwhile (gate 4 and 5). On iOS a background task keeps the call going.
    func run(after: Double) {
        guard let k = keys.first(where: { $0.id == selected }) else { say("no key selected"); return }
        let op = self.op
        #if os(iOS)
        var task = UIBackgroundTaskIdentifier.invalid
        task = UIApplication.shared.beginBackgroundTask(withName: "keychain-caller") {
            UIApplication.shared.endBackgroundTask(task)
        }
        #endif
        say("\(op.rawValue) with \(k.label) in \(Int(after)) s")
        DispatchQueue.global().asyncAfter(deadline: .now() + after) {
            let line = Self.perform(op, k.ref)
            Task { @MainActor in
                self.say("\(k.label): \(line)")
                #if os(iOS)
                UIApplication.shared.endBackgroundTask(task)
                #endif
            }
        }
    }

    nonisolated static func perform(_ op: Op, _ key: SecKey) -> String {
        let t0 = Date()
        func took() -> String { String(format: "%.1f s", Date().timeIntervalSince(t0)) }
        func failed(_ e: Unmanaged<CFError>?) -> String {
            "failed after \(took()): \(e.map { "\($0.takeRetainedValue())" } ?? "no error")"
        }
        guard let pub = SecKeyCopyPublicKey(key) else { return "no public key" }
        var e: Unmanaged<CFError>?
        switch op {
        case .ecdsaMessage, .ecdsaDigest, .rsaSign:
            let message = Data("keychain gate \(Date())".utf8)
            let (alg, input): (SecKeyAlgorithm, Data) = switch op {
            case .ecdsaMessage: (.ecdsaSignatureMessageX962SHA256, message)
            case .ecdsaDigest: (.ecdsaSignatureDigestX962SHA256, Data(SHA256.hash(data: message)))
            default: (.rsaSignatureMessagePKCS1v15SHA256, message)
            }
            guard let sig = SecKeyCreateSignature(key, alg, input as CFData, &e) as Data? else {
                return "sign \(failed(e))"
            }
            let ok = SecKeyVerifySignature(pub, alg, input as CFData, sig as CFData, nil)
            return "sign returned after \(took()), \(sig.count) B, verifies: \(ok)"
        case .rsaDecrypt:
            // A fresh secret, sealed to the token key's public key, then decrypted by the token.
            let secret = Data(SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) })
            guard let sealed = SecKeyCreateEncryptedData(
                pub, .rsaEncryptionOAEPSHA256, secret as CFData, &e) as Data?
            else { return "encrypt to the public key \(failed(e))" }
            guard let plain = SecKeyCreateDecryptedData(
                key, .rsaEncryptionOAEPSHA256, sealed as CFData, &e) as Data?
            else { return "decrypt \(failed(e))" }
            return "decrypt returned after \(took()), plaintext matches: \(plain == secret)"
        case .ecdh:
            let mine = P256.KeyAgreement.PrivateKey()
            guard let peer = SecKeyCreateWithData(
                mine.publicKey.x963Representation as CFData,
                [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                 kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary, &e)
            else { return "peer key \(failed(e))" }
            guard let shared = SecKeyCopyKeyExchangeResult(
                key, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, &e) as Data?
            else { return "key exchange \(failed(e))" }
            let theirs = SecKeyCopyExternalRepresentation(pub, nil) as Data? ?? Data()
            let expect = (try? mine.sharedSecretFromKeyAgreement(
                with: P256.KeyAgreement.PublicKey(x963Representation: theirs)))
                .map { $0.withUnsafeBytes { Data($0) } }
            return "key exchange returned after \(took()), matches: \(expect == shared)"
        }
    }
}

struct CallerView: View {
    @EnvironmentObject var m: CallerModel
    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button("Find token keys") { m.load() }
                    Picker("Key", selection: $m.selected) {
                        ForEach(m.keys) { Text($0.label).tag(Optional($0.id)) }
                    }
                    Picker("Operation", selection: $m.op) {
                        ForEach(Op.allCases) { Text($0.rawValue).tag($0) }
                    }
                    Button("Run now") { m.run(after: 0) }
                    Stepper("Delay \(Int(m.delay)) s", value: $m.delay, in: 5...120, step: 5)
                    Button("Run after the delay") { m.run(after: m.delay) }
                } footer: {
                    Text("A test caller for the relay's keychain token. Each call is approved in Relay Approver.")
                }
                Section("Results") {
                    ForEach(Array(m.lines.enumerated().reversed()), id: \.offset) {
                        Text($0.element).font(.caption.monospaced())
                    }
                }
            }
            .navigationTitle("Keychain Caller")
        }
    }
}
