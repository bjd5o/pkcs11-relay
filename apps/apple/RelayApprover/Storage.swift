// What the app keeps on disk: the setup file and relay-ffi's SavedState, as JSON in
// Application Support with complete file protection. Nothing secret: no PIN, no results, no
// private keys (those stay in the Secure Enclave).

import Foundation

/// The setup the person confirmed, built from a checked setup link (relay-ffi
/// `setupFromLink`). Everything here is public: pins, the signer's public key, the link.
struct SetupFile: Codable, Equatable {
    var relay_url: String
    var relay_ca_pem: String?
    var manifest_url: String
    var manifest_signer: String
    var signer_fingerprint: String?
    var device_id: String
    var attestation_window_secs: UInt64
    /// Sent with the first registration; the relay admits a new device only with it.
    var setup_link: String?
    /// Testing only: roots that replace Yubico's attestation root.
    var attestation_roots_pem: String?

    init(preview p: SetupPreview, windowSecs: UInt64, rootsPem: String?) {
        relay_url = p.relayUrl
        relay_ca_pem = p.relayCaPem
        manifest_url = p.manifestUrl
        manifest_signer = p.manifestSigner
        signer_fingerprint = p.signerFingerprint
        device_id = p.deviceId
        attestation_window_secs = windowSecs
        setup_link = p.link
        attestation_roots_pem = rootsPem
    }

    var config: ApproverConfig {
        ApproverConfig(
            relayUrl: relay_url, relayCaPem: relay_ca_pem, manifestUrl: manifest_url,
            manifestSigner: manifest_signer, deviceId: device_id,
            attestationWindowSecs: attestation_window_secs, skewSecs: 60,
            attestationRootsPem: attestation_roots_pem, setupLink: setup_link)
    }
}

private struct StoredGrant: Codable {
    var grant: Data
    var accepted: Bool
}

private struct StoredKey: Codable {
    var fingerprint: String
    var slot: UInt8
}

private struct StoredState: Codable {
    var manifest: Data?
    var manifestSignature: Data?
    var attestation: Data?
    var authBinding: Data?
    var adminBinding: Data?
    var grants: [StoredGrant]
    var revocations: [Data]
    var keys: [StoredKey]

    init(_ s: SavedState) {
        manifest = s.manifest
        manifestSignature = s.manifestSignature
        attestation = s.attestation
        authBinding = s.authBinding
        adminBinding = s.adminBinding
        grants = s.grants.map { StoredGrant(grant: $0.grant, accepted: $0.accepted) }
        revocations = s.revocations
        keys = s.keys.map { StoredKey(fingerprint: $0.fingerprint, slot: $0.slot) }
    }

    var saved: SavedState {
        SavedState(
            manifest: manifest, manifestSignature: manifestSignature, attestation: attestation,
            authBinding: authBinding, adminBinding: adminBinding,
            grants: grants.map { SavedGrant(grant: $0.grant, accepted: $0.accepted) },
            revocations: revocations,
            keys: keys.map { SavedKey(fingerprint: $0.fingerprint, slot: $0.slot) })
    }
}

enum Storage {
    private static var dir: URL {
        let d = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("RelayApprover", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    private static func write(_ data: Data, _ name: String) throws {
        #if os(iOS)
        try data.write(to: dir.appendingPathComponent(name), options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: dir.appendingPathComponent(name), options: [.atomic])
        #endif
    }

    private static func read(_ name: String) -> Data? {
        try? Data(contentsOf: dir.appendingPathComponent(name))
    }

    static func loadSetup() -> SetupFile? {
        read("setup.json").flatMap { try? JSONDecoder().decode(SetupFile.self, from: $0) }
    }

    static func saveSetup(_ s: SetupFile) throws {
        try write(JSONEncoder().encode(s), "setup.json")
    }

    static func loadState() -> SavedState {
        read("state.json").flatMap { try? JSONDecoder().decode(StoredState.self, from: $0) }?.saved
            ?? SavedState(
                manifest: nil, manifestSignature: nil, attestation: nil, authBinding: nil,
                adminBinding: nil, grants: [], revocations: [], keys: [])
    }

    static func saveState(_ s: SavedState) throws {
        try write(JSONEncoder().encode(StoredState(s)), "state.json")
    }

    static func loadKeychain() -> KeychainSettings {
        read("keychain.json").flatMap { try? JSONDecoder().decode(KeychainSettings.self, from: $0) }
            ?? KeychainSettings()
    }

    static func saveKeychain(_ k: KeychainSettings) throws {
        try write(JSONEncoder().encode(k), "keychain.json")
    }

    /// Local answers not yet in the relay's log (relay-ffi's audit queue). Not complete file
    /// protection: the queue is written after an approval, which may finish while locked.
    static var auditQueueDir: URL {
        dir.appendingPathComponent("audit-queue", isDirectory: true)
    }

    /// Forget everything (the keys are deleted separately).
    static func reset() {
        try? FileManager.default.removeItem(at: dir)
    }
}
