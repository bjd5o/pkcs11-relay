// The simulator end-to-end test, run by tests/sim-e2e.sh: a real relay on the host, the app with
// relay-ffi's software test card, and `relay-test-approver sim-client` on the host as the client.
// The test plays the person: enroll, approve the pairing, approve the decrypt with the PIN.

import XCTest

final class SimEndToEnd: XCTestCase {
    func testEnrollPairAndApproveADecrypt() throws {
        let env = ProcessInfo.processInfo.environment
        guard env["RELAY_TEST_LINK"] != nil, env["RELAY_TEST_CARD"] != nil else {
            throw XCTSkip("run by tests/sim-e2e.sh")
        }
        let pin = env["RELAY_TEST_PIN"] ?? "123456"
        continueAfterFailure = false
        let app = XCUIApplication()
        // The setup link arrives as if scanned; test roots and a keyserver stand-in come along.
        for k in ["RELAY_TEST_LINK", "RELAY_TEST_CARD", "RELAY_TEST_ROOTS", "RELAY_TEST_KEYSERVER"] {
            app.launchEnvironment[k] = env[k]
        }
        app.launch()

        // Setup: the checked link is shown; the person reads it, scrolls down and confirms.
        let device = element(app, "setup-device")
        if !device.waitForExistence(timeout: 60) {
            // Show what the app shows instead (an error alert, usually).
            XCTFail("the setup link was not accepted:\n\(app.debugDescription)")
            return
        }
        let confirm = app.buttons["confirm-setup"]
        for _ in 0..<6 where !confirm.exists || !confirm.isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(confirm.waitForExistence(timeout: 10))
        confirm.tap()

        // Enroll: PIN, then the (software) tap.
        let status = app.tabBars.buttons["Status"]
        XCTAssertTrue(status.waitForExistence(timeout: 60), "the app connected to the relay")
        status.tap()
        // First tap: read the keys, no PIN.
        let read = app.buttons["read-yubikey"]
        XCTAssertTrue(read.waitForExistence(timeout: 10))
        read.tap()
        let pinField = app.secureTextFields["pin"]
        XCTAssertTrue(pinField.waitForExistence(timeout: 10))
        type(pin, into: pinField)
        dismissKeyboard(app)
        app.buttons["enroll"].tap()
        if !element(app, "attestation-valid").waitForExistence(timeout: 60) {
            // Show what the app shows instead (an error, usually).
            XCTFail("not enrolled:\n\(app.debugDescription)")
            return
        }

        // Approve the client's pairing for the unseal key.
        app.tabBars.buttons["Requests"].tap()
        let pairing = element(app, "pairing-openbao-pi5")
        XCTAssertTrue(pairing.waitForExistence(timeout: 300), "the client asked to pair")
        pairing.tap()
        let key = app.switches["key-openbao-unseal"]
        XCTAssertTrue(key.waitForExistence(timeout: 10))
        key.switches.firstMatch.exists ? key.switches.firstMatch.tap() : key.tap()
        // Approving signs the client's grant on the card: the PIN, then the (software) tap.
        let pairingPin = app.secureTextFields["pairing-pin"]
        for _ in 0..<6 where !pairingPin.exists || !pairingPin.isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(pairingPin.waitForExistence(timeout: 10))
        type(pin, into: pairingPin)
        dismissKeyboard(app)
        let approvePairing = app.buttons["approve-pairing"]
        for _ in 0..<3 where !approvePairing.isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(approvePairing.waitForExistence(timeout: 10))
        XCTAssertTrue(approvePairing.isEnabled, "a key and a PIN were given")
        approvePairing.tap()

        // Approve the decrypt with the PIN.
        let request = element(app, "request-openbao-unseal")
        XCTAssertTrue(request.waitForExistence(timeout: 300), "the client's decrypt arrived")
        request.tap()
        // The PIN comes after the request details: scroll down to it, as a person would.
        let pin2 = app.secureTextFields["pin"]
        for _ in 0..<6 where !pin2.exists || !pin2.isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(pin2.waitForExistence(timeout: 10))
        type(pin, into: pin2)
        dismissKeyboard(app)
        let approve = app.buttons["approve"]
        for _ in 0..<3 where !approve.isHittable {
            app.swipeUp()
        }
        approve.tap()
        XCTAssertTrue(request.waitForNonExistence(timeout: 60), "approved and gone from the list")
    }

    // Tap a text field until it has keyboard focus, then type. On a slow, freshly booted
    // simulator a tap can land before the field takes focus, and typeText then fails with
    // "Neither element nor any descendant has keyboard focus" (seen in CI).
    private func type(_ text: String, into field: XCUIElement) {
        let focused = NSPredicate(format: "hasKeyboardFocus == true")
        for _ in 0..<5 {
            field.tap()
            if XCTWaiter().wait(for: [XCTNSPredicateExpectation(predicate: focused, object: field)],
                                timeout: 2) == .completed {
                break
            }
        }
        field.typeText(text)
    }

    // With the software keyboard up (CI's simulators; a Mac's hardware keyboard hides it), the
    // keyboard's Done bar sits over the button below the PIN field and takes its tap.
    private func dismissKeyboard(_ app: XCUIApplication) {
        let done = app.toolbars.buttons["Done"].firstMatch
        if app.keyboards.count > 0, done.exists {
            done.tap()
            XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5), "keyboard dismissed")
        }
    }

    private func element(_ app: XCUIApplication, _ id: String) -> XCUIElement {
        app.descendants(matching: .any)[id].firstMatch
    }
}
