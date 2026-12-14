import Security
import XCTest

@testable import RelayApprover

/// TEMPORARY, do not commit. Lists the device-key blobs an earlier build left in the shared
/// keychain group (service "relay-approver"), and deletes them only when the test process has
/// RELAY_DELETE_OLD_KEYS=1 (from xcodebuild: TEST_RUNNER_RELAY_DELETE_OLD_KEYS=1). Deleting a
/// blob destroys that Secure Enclave key for good.
final class OldSharedKeysTests: XCTestCase {
    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "relay-approver",
            kSecAttrAccessGroup as String: KeychainShare.accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    func testListAndOptionallyDeleteOldSharedKeys() throws {
        var q = query
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var out: AnyObject?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        guard s != errSecItemNotFound else {
            print("old-shared-keys: none in \(KeychainShare.accessGroup)")
            return
        }
        XCTAssertEqual(s, errSecSuccess, "SecItemCopyMatching")
        let items = out as? [[String: Any]] ?? []
        for a in items {
            let account = a[kSecAttrAccount as String] as? String ?? "(no account)"
            let created = a[kSecAttrCreationDate as String].map { "\($0)" } ?? "?"
            print("old-shared-keys: found account=\(account) created=\(created)")
        }
        print("old-shared-keys: \(items.count) item(s) in \(KeychainShare.accessGroup)")

        guard ProcessInfo.processInfo.environment["RELAY_DELETE_OLD_KEYS"] == "1" else {
            print("old-shared-keys: not deleting (set RELAY_DELETE_OLD_KEYS=1)")
            return
        }
        XCTAssertEqual(SecItemDelete(query as CFDictionary), errSecSuccess, "SecItemDelete")
        var check = query
        check[kSecReturnAttributes as String] = true
        XCTAssertEqual(SecItemCopyMatching(check as CFDictionary, &out), errSecItemNotFound)
        print("old-shared-keys: deleted \(items.count) item(s)")
    }
}
