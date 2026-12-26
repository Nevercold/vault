import XCTest

/// Walks through the app with a new account. Needs a server that lets anyone
/// register, see README.md.
@MainActor
final class AccountTests: XCTestCase {
    private var app: XCUIApplication!
    private let password = "test \(UUID().uuidString)"

    override func setUp() async throws {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
    }

    func testAccountAndOrganization() throws {
        removeOldAccount()
        createAccount()
        createLogin()
        lockAndUnlock()
        createOrganization()
        createSharedVault()
        deleteAccount()
    }

    private func removeOldAccount() {
        guard app.secureTextFields["Password"].waitForExistence(timeout: 3) else { return }
        tap(app.buttons["Forgot Password?"])
        tap(app.alerts.buttons["Remove"])
    }

    private func createAccount() {
        show("welcome")
        tap(app.buttons["Set Up with Your Organization"])
        type("vault-invite:x", into: app.textFields["Invitation Link"])
        tap(app.buttons["Continue"])
        XCTAssert(app.images["exclamationmark.triangle"].firstMatch.waitForExistence(timeout: 10))
        show("managed-setup")
        app.navigationBars.buttons.firstMatch.tap()
        tap(app.buttons["Create Account"])
        let server = ProcessInfo.processInfo.environment["VAULT_TEST_SERVER"] ?? "http://127.0.0.1:18081"
        type(server, into: app.textFields["Server"])
        type("ada\(Int.random(in: 0..<1_000_000_000))@example.org", into: app.textFields["Email"])
        type(password, into: app.secureTextFields["New Master Password"])
        type(password, into: app.secureTextFields["Repeat Password"])
        show("create-account")
        tap(app.buttons["Continue"])
        let toggle = app.switches["I saved the kit in a safe place"]
        XCTAssert(toggle.waitForExistence(timeout: 10))
        show("kit")
        app.swipeUp()
        toggle.switches.firstMatch.tap()
        tap(app.buttons["Continue"].firstMatch)
        show("creating")
        XCTAssert(app.navigationBars["All Items"].waitForExistence(timeout: 30))
        show("empty")
    }

    private func createLogin() {
        tap(app.buttons["New Login"])
        type("Router", into: app.textFields["Title"])
        type("admin", into: app.textFields["Username"])
        show("editor")
        tap(app.buttons["Save"])
        XCTAssert(app.staticTexts["Router"].firstMatch.waitForExistence(timeout: 10))
        show("items")
    }

    private func lockAndUnlock() {
        openSidebar()
        show("sidebar")
        tap(app.buttons["More"])
        tap(app.buttons["Lock"])
        let field = app.secureTextFields["Password"]
        // The keyboard moves the button.
        type("wrong password\n", into: field)
        XCTAssert(app.staticTexts["The password or key is incorrect."].waitForExistence(timeout: 20))
        show("wrong-password")
        type(password + "\n", into: field)
        show("unlocking")
        XCTAssert(app.navigationBars["All Items"].waitForExistence(timeout: 20))
    }

    private func createOrganization() {
        openSidebar()
        tap(app.buttons["Settings"])
        show("settings")
        tap(app.staticTexts["Security"])
        XCTAssert(app.switches["Notifications"].waitForExistence(timeout: 10))
        show("security")
        app.navigationBars.buttons.firstMatch.tap()
        tap(app.staticTexts["Organizations"])
        tap(app.buttons["New Organization…"])
        type("Example", into: app.textFields["Name"])
        show("new-organization")
        tap(app.buttons["Create"])
        tap(app.buttons["Manage Example"])
        XCTAssert(app.navigationBars["Example"].waitForExistence(timeout: 10))
        show("organization")

        tap(app.buttons["Invite Person…"])
        type("Cleo", into: app.textFields["Name"])
        tap(app.buttons["Create Link"])
        XCTAssert(app.buttons["Copy Link"].waitForExistence(timeout: 10))
        show("invitation")
        tap(app.buttons["Done"].firstMatch)
        XCTAssert(app.staticTexts["Cleo"].waitForExistence(timeout: 10))

        app.swipeUp()
        show("organization-settings")
        tap(app.buttons.matching(NSPredicate(format: "label CONTAINS 'Set up single sign-on'")).firstMatch)
        type("127.0.0.1:1", into: app.textFields["Issuer"])
        type("vault", into: app.textFields["Client ID"])
        tap(app.buttons["Save"])
        // Nothing answers there, so nobody gets locked out.
        XCTAssert(
            app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'The login did not work'"))
                .firstMatch.waitForExistence(timeout: 20))
        show("identity-provider")
        tap(app.buttons["Cancel"].firstMatch)
        tap(app.buttons["Done"].firstMatch)
        tap(app.navigationBars.buttons.firstMatch)
        tap(app.buttons["Done"].firstMatch)
    }

    private func createSharedVault() {
        tap(app.buttons["More"])
        tap(app.buttons["New Vault…"])
        type("Servers", into: app.textFields["Name"])
        show("new-vault")
        tap(app.buttons["Create"])
        XCTAssert(app.staticTexts["Servers"].firstMatch.waitForExistence(timeout: 10))
        show("vaults")
    }

    private func deleteAccount() {
        openSidebar()
        tap(app.buttons["Settings"])
        tap(app.staticTexts["Account"])
        app.swipeUp()
        tap(app.buttons["Delete Account…"])
        type(password, into: app.secureTextFields["Password"])
        show("delete-account")
        tap(app.navigationBars.buttons["Delete"])
        XCTAssert(
            app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'You are an owner'"))
                .firstMatch.waitForExistence(timeout: 20))
        show("delete-account-owner")
        tap(app.buttons["Cancel"].firstMatch)
        app.navigationBars.buttons.firstMatch.tap()

        tap(app.staticTexts["Organizations"])
        tap(app.buttons["Manage Example"])
        app.swipeUp()
        tap(app.buttons["Delete Organization…"])
        type(password, into: app.secureTextFields["Password"])
        tap(app.navigationBars.buttons["Delete"])
        XCTAssert(app.buttons["Manage Example"].waitForNonExistence(timeout: 20))
        show("organization-deleted")
        app.navigationBars.buttons.firstMatch.tap()

        tap(app.staticTexts["Account"])
        app.swipeUp()
        tap(app.buttons["Delete Account…"])
        type(password, into: app.secureTextFields["Password"])
        tap(app.navigationBars.buttons["Delete"])
        XCTAssert(app.buttons["Create Account"].waitForExistence(timeout: 20))
        show("account-deleted")
    }

    // Helpers

    private func openSidebar() {
        let settings = app.buttons["Settings"]
        for _ in 0..<3 where !settings.waitForExistence(timeout: 2) {
            app.navigationBars.buttons["BackButton"].firstMatch.tap()
        }
    }

    private func tap(_ element: XCUIElement, line: UInt = #line) {
        XCTAssert(element.waitForExistence(timeout: 15), "\(element) is missing", line: line)
        element.tap()
    }

    private func type(_ text: String, into field: XCUIElement, line: UInt = #line) {
        tap(field, line: line)
        field.typeText(text)
    }

    private func show(_ name: String) {
        let screenshot = XCTAttachment(screenshot: app.screenshot())
        screenshot.name = name
        screenshot.lifetime = .keepAlways
        add(screenshot)
    }
}
