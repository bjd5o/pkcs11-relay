import Security
import SwiftUI

/// The keychain extension's setting (spec: approver "Keychain extension"): off by default; on,
/// any app on this device can ask to use the manifest's keys through the system keychain, and
/// each request still needs your approval here.
struct KeychainSection: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var keychain: KeychainFeature
    @State private var purpose = ""
    @State private var confirmOff = false

    var body: some View {
        Section {
            if keychain.settings.enabled {
                LabeledContent("Client", value: keychain.clientId)
                LabeledContent("Keys in the keychain", value: "\(keychain.published)")
                if let p = keychain.problem {
                    Text(p).foregroundStyle(.red)
                }
                if !paired {
                    Text("Approve the pairing for “This device's keychain” on the Requests tab to choose its keys, or on another device with a YubiKey.")
                        .foregroundStyle(.secondary)
                    if let code = keychain.settings.pairingCode {
                        LabeledContent("Pairing code") {
                            Text(code).font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        .accessibilityIdentifier("keychain-pairing-code")
                    }
                }
                #if RELAY_TEST_CARD
                TokenSignCheck()
                #endif
                ForEach(keychain.history, id: \.self) { line in
                    Text(line).font(.caption).foregroundStyle(.secondary)
                }
                Button("Turn off", role: .destructive) { confirmOff = true }
                    .confirmationDialog(
                        "Turn the keychain off?", isPresented: $confirmOff, titleVisibility: .visible
                    ) {
                        Button("Turn off", role: .destructive) { keychain.disable() }
                    } message: {
                        Text("Apps lose the keys, and the extension's key is deleted. Its grant stays until you revoke \(keychain.clientId) on the Clients tab, which needs the YubiKey.")
                    }
            } else {
                TextField("Purpose shown with each request", text: $purpose)
                    .accessibilityIdentifier("keychain-purpose")
                Button("Turn on") {
                    let p = purpose
                    Task {
                        do { try await keychain.enable(purpose: p) } catch {
                            model.error = "\(error)"
                        }
                    }
                }
                .accessibilityIdentifier("keychain-on")
                .disabled(model.approver == nil)
            }
        } header: {
            Text("Keychain")
        } footer: {
            Text(keychain.settings.enabled
                ? "Apps on this device can ask to use your keys through the keychain. Every request comes here for approval, and the app that asks can't be identified."
                : "Off. When on, any app on this device can ask to use the manifest's keys through the system keychain; each request still needs your approval and the YubiKey. Pairing needs the relay's allowed network.")
        }
    }

    /// Whether this device holds a grant for its keychain client.
    private var paired: Bool {
        model.clients.contains { $0.clientId == keychain.clientId && $0.state != "revoked_in_manifest" }
            || model.approver?.clients().contains { $0.clientId == keychain.clientId } == true
    }
}

#if RELAY_TEST_CARD
/// Simulator end-to-end test only: sign with the token's `sign-ec` key through the system
/// keychain, as any app would (a UI-test runner can't hold the `com.apple.token` group). The
/// call blocks until the request is answered in this app, so it runs off the main thread.
private struct TokenSignCheck: View {
    @State private var result = ""

    var body: some View {
        Button("Sign with the keychain (test)") {
            result = "waiting"
            Task.detached {
                let r = Self.signAndVerify()
                await MainActor.run { result = r }
            }
        }
        .accessibilityIdentifier("keychain-test-sign")
        if !result.isEmpty {
            Text(result).accessibilityIdentifier("keychain-test-result")
        }
    }

    /// Off the main actor: the call waits for the approval, and for the system's token access
    /// prompt the first time this app uses the token.
    nonisolated private static func signAndVerify() -> String {
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: kSecAttrAccessGroupToken,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrLabel as String: "sign-ec",
            // This app's token only: another build's token may hold the same labels.
            kSecAttrTokenID as String: "\(KeychainShare.classID):\(KeychainShare.instanceID)",
            kSecReturnRef as String: true,
        ]
        var out: CFTypeRef?
        var st = errSecItemNotFound
        for _ in 0..<30 {
            st = SecItemCopyMatching(q as CFDictionary, &out)
            if st == errSecSuccess { break }
            Thread.sleep(forTimeInterval: 1)
        }
        guard st == errSecSuccess, let out else { return "no token key (status \(st))" }
        let key = out as! SecKey
        let message = Data("keychain local route from the simulator".utf8)
        var e: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, message as CFData, &e) as Data?
        else {
            return "sign failed: \(e.map { "\($0.takeRetainedValue())" } ?? "no error")"
        }
        guard let pub = SecKeyCopyPublicKey(key) else { return "no public key" }
        return SecKeyVerifySignature(
            pub, .ecdsaSignatureMessageX962SHA256, message as CFData, sig as CFData, nil)
            ? "verified" : "signature does not verify"
    }
}
#endif
