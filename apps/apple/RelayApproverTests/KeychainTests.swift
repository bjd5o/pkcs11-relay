// The keychain extension's platform parts, in the app's own process (simulator or Mac): the
// shared keychain items behave as relay-ffi's store requires, the liveness state round-trips,
// and whether this platform registers the embedded token extension at all.

import CryptoTokenKit
import XCTest
@testable import RelayApprover

final class KeychainTests: XCTestCase {
    /// Items under a service of their own, so the test never touches the real store.
    private let items = SharedKeychainItems(service: "pkcs11-relay.keychain.test")

    override func setUp() {
        items.removeAll()
    }

    override func tearDown() {
        items.removeAll()
    }

    /// The access group needs the app's keychain-access-groups entitlement, which an unsigned
    /// build doesn't carry.
    private func skipWithoutGroup() throws {
        do {
            _ = try items.list()
        } catch {
            throw XCTSkip("no shared keychain group in this build: \(error)")
        }
    }

    func testCreateIsExclusiveAndOtherCallsBehave() throws {
        try skipWithoutGroup()
        XCTAssertTrue(try items.create(name: "a.request", value: Data([1])))
        XCTAssertFalse(try items.create(name: "a.request", value: Data([2])), "exists: false, not an error")
        XCTAssertEqual(try items.read(name: "a.request"), Data([1]))
        try items.write(name: "a.request", value: Data([3]))
        try items.write(name: "b.response", value: Data([4]))
        XCTAssertEqual(try items.read(name: "a.request"), Data([3]))
        XCTAssertEqual(Set(try items.list()), ["a.request", "b.response"])
        XCTAssertTrue(try items.delete(name: "a.request"))
        XCTAssertFalse(try items.delete(name: "a.request"))
        XCTAssertNil(try items.read(name: "a.request"))
    }

    /// The app's own key items (EnclaveKey's `Keychain`) stay out of the group it shares with
    /// the extension, though that group comes first in keychain-access-groups.
    func testAppKeyItemsStayOutOfTheSharedGroup() throws {
        try skipWithoutGroup()
        let own = Keychain.accessGroup
        XCTAssertFalse(own.isEmpty, "RelayAppKeychainGroup missing from Info.plist")
        XCTAssertNotEqual(own, KeychainShare.accessGroup)
        let account = "test-\(UUID().uuidString)"
        defer { Keychain.delete(account: account) }
        try Keychain.write(account: account, data: Data([7]))
        XCTAssertEqual(try Keychain.read(account: account), Data([7]))

        // Search every group the app holds, and check where the item landed.
        var out: AnyObject?
        let any: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "relay-approver",
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        XCTAssertEqual(SecItemCopyMatching(any as CFDictionary, &out), errSecSuccess)
        let groups = (out as? [[String: Any]] ?? []).compactMap { $0[kSecAttrAccessGroup as String] as? String }
        XCTAssertEqual(groups, [own])

        var shared = any
        shared[kSecAttrAccessGroup as String] = KeychainShare.accessGroup
        shared.removeValue(forKey: kSecMatchLimit as String)
        XCTAssertEqual(SecItemCopyMatching(shared as CFDictionary, &out), errSecItemNotFound)
    }

    func testLivenessStateRoundTrips() throws {
        let l = DarwinLiveness()
        let name = "pkcs11-relay.keychain.alive.test-\(UUID().uuidString)"
        XCTAssertEqual(l.get(name: name) ?? 0, 0)
        try l.set(name: name, value: 1_800_000_000)
        XCTAssertEqual(l.get(name: name), 1_800_000_000)
        try l.set(name: name, value: 1_800_000_001)
        XCTAssertEqual(l.get(name: name), 1_800_000_001)
        l.release(name: name)
    }

    /// Plan step 7: "Simulator test if persistent tokens work there (check first)". This
    /// reports the answer: skipped where the system doesn't register the extension.
    func testTheTokenExtensionIsRegistered() throws {
        let classID = KeychainShare.classID
        XCTAssertFalse(classID.isEmpty, "RelayTokenClassID missing from Info.plist")
        guard TKTokenDriver.Configuration.driverConfigurations[classID] != nil else {
            throw XCTSkip(
                "no driver configuration for \(classID); registered: \(TKTokenDriver.Configuration.driverConfigurations.keys.sorted())")
        }
    }
}
