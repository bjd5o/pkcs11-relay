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
        enterPIN(pin, into: pinField)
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
        turnOn(key)
        // Approving signs the client's grant on the card: the PIN, then the (software) tap.
        let pairingPin = app.secureTextFields["pairing-pin"]
        for _ in 0..<6 where !pairingPin.exists || !pairingPin.isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(pairingPin.waitForExistence(timeout: 10))
        enterPIN(pin, into: pairingPin)
        dismissKeyboard(app)
        let approvePairing = app.buttons["approve-pairing"]
        for _ in 0..<3 where !approvePairing.isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(approvePairing.waitForExistence(timeout: 10))
        if !approvePairing.isEnabled {
            // It needs a chosen key and six digits (PairingView); show which one is missing.
            let digits = (pairingPin.value as? String)?.count ?? -1
            XCTFail("approve-pairing is disabled: key switch value \(String(describing: key.value)), "
                + "PIN field holds \(digits) characters\n\(app.debugDescription)")
            return
        }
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
        enterPIN(pin, into: pin2)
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

    // Type a PIN and check that every digit arrived. On a slow simulator keystrokes can be lost,
    // which leaves a button that needs six digits disabled (CI, 2026-12-12). A secure field's value
    // is one bullet per character (its placeholder while empty), so the count shows what arrived.
    private func enterPIN(_ pin: String, into field: XCUIElement) {
        for attempt in 0..<3 {
            if attempt > 0 {
                field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 2 * pin.count))
            }
            type(pin, into: field)
            if (field.value as? String)?.count == pin.count { return }
        }
        XCTFail("the PIN field holds \(String(describing: field.value)) after three tries")
    }

    // Turn a toggle on and check that it is. A tap on a full-width row can land on its label,
    // which doesn't toggle it; later tries tap the switch itself, at the row's trailing edge.
    private func turnOn(_ toggle: XCUIElement) {
        let on = NSPredicate(format: "value == '1'")
        for attempt in 0..<3 where (toggle.value as? String) != "1" {
            if attempt == 0 {
                toggle.switches.firstMatch.exists ? toggle.switches.firstMatch.tap() : toggle.tap()
            } else {
                toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
            }
            _ = XCTWaiter().wait(for: [XCTNSPredicateExpectation(predicate: on, object: toggle)], timeout: 2)
        }
        XCTAssertEqual(toggle.value as? String, "1", "the key switch is on")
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
