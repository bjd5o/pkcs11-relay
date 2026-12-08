// Smoke tests of the Rust bindings compiled for this platform (simulator or Mac).

import CryptoKit
import XCTest
@testable import RelayApprover

final class BindingTests: XCTestCase {
    func testSignerFingerprintRejectsJunk() {
        XCTAssertThrowsError(try manifestSignerFingerprint(armored: "not a key"))
    }

    func testApproverRejectsANonDualDeviceKey() {
        let config = ApproverConfig(
            relayUrl: "https://127.0.0.1:9", relayCaPem: nil, manifestUrl: "https://127.0.0.1:9/v1/manifest",
            manifestSigner: "x", deviceId: "t", attestationWindowSecs: 60, skewSecs: 60,
            attestationRootsPem: nil, setupLink: nil)
        // A valid P-384 point with junk where the ML-DSA-87 key should be.
        let point = P384.Signing.PrivateKey().publicKey.x963Representation
        let bad = FixedKey(point: point, mldsa87: Data([0x00]))
        XCTAssertThrowsError(
            try Approver(
                config: config, deviceKey: bad, authKey: bad, adminKey: bad,
                saved: SavedState(
                    manifest: nil, manifestSignature: nil, attestation: nil, authBinding: nil,
                    adminBinding: nil, grants: [], revocations: [], keys: [])))
    }

    /// The CryptoKit signature formats are what Rust expects: raw r || s (96 bytes over SHA-384
    /// for P-384) and the 4 627-byte pure ML-DSA-87 signature, keys as an X9.63 point and the
    /// 2 592-byte raw ML-DSA-87 key.
    func testCryptoKitDualFormats() throws {
        let msg = Data("hello".utf8)
        let p = P384.Signing.PrivateKey()
        let sig = try p.signature(for: msg).rawRepresentation
        XCTAssertEqual(sig.count, 96)
        XCTAssertEqual(p.publicKey.x963Representation.count, 97)
        XCTAssertTrue(p.publicKey.isValidSignature(
            try P384.Signing.ECDSASignature(rawRepresentation: sig), for: msg))
        let m = try MLDSA87.PrivateKey()
        XCTAssertEqual(try m.signature(for: msg).count, 4627)
        XCTAssertEqual(m.publicKey.rawRepresentation.count, 2592)
    }

    /// The simulator's software dual key has the shapes relay-ffi checks and reloads from the
    /// keychain. (Resets the simulator app's keys.)
    func testSimulatorDualKeyIsAccepted() throws {
        #if targetEnvironment(simulator)
        EnclaveKey.reset()
        defer { EnclaveKey.reset() }
        let key = try EnclaveKey(.auth)
        XCTAssertEqual(key.classicalPublicKey().count, 97)
        XCTAssertEqual(try key.sign(message: Data("hello".utf8)).count, 96 + 4627)
        // Reloading gives the same key.
        XCTAssertEqual(try EnclaveKey(.auth).mldsa87PublicKey(), key.mldsa87PublicKey())
        #else
        throw XCTSkip("simulator only: on a device this would make Enclave keys")
        #endif
    }
}

private final class FixedKey: DeviceKey, @unchecked Sendable {
    let point: Data
    let mldsa87: Data
    init(point: Data, mldsa87: Data) { (self.point, self.mldsa87) = (point, mldsa87) }
    func classicalPublicKey() -> Data { point }
    func mldsa87PublicKey() -> Data { mldsa87 }
    func sign(message: Data) throws -> Data { Data(count: 96 + 4627) }
}
