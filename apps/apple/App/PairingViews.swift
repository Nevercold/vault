import LocalAuthentication
import SwiftUI

/// Six digits that are the same on both devices.
private struct CheckNumber: View {
    let number: String

    var body: some View {
        Text("\(String(number.prefix(3))) \(String(number.suffix(3)))")
            .font(.system(.largeTitle, design: .monospaced, weight: .semibold))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .accessibilityLabel(Text(verbatim: number.map(String.init).joined(separator: " ")))
    }
}

/// Shown on the device that is signed in.
struct AddDeviceView: View {
    private enum Step {
        case preparing
        case code(String)
        case compare(String)
        case done
        case failed(String)
    }

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var step = Step.preparing
    @State private var offer: DeviceOffer?
    @State private var isWorking = false

    var body: some View {
        NavigationStack {
            Form {
                switch step {
                case .preparing:
                    ProgressView().frame(maxWidth: .infinity)
                case .code(let code):
                    Section {
                        PairingCodeView(code: PairingCode(server: model.session?.server() ?? "", code: code))
                        LabeledContent("Server", value: model.session?.server() ?? "")
                            .textSelection(.enabled)
                        LabeledContent("Code") {
                            Text(code).font(.title3.monospaced()).textSelection(.enabled)
                        }
                    } footer: {
                        Text("On the new device, choose Set Up with Another Device. Scan the QR code, or enter the server and this code. It works once and expires after five minutes.")
                            .foregroundStyle(.secondary)
                    }
                case .compare(let number):
                    Section {
                        CheckNumber(number: number)
                    } footer: {
                        Text("Only continue if the new device shows the same number. Otherwise someone else has used your code.")
                            .foregroundStyle(.secondary)
                    }
                case .done:
                    Section {
                        Label("Device Confirmed", systemImage: "checkmark.circle")
                    } footer: {
                        Text("Continue on the new device to finish.")
                            .foregroundStyle(.secondary)
                    }
                case .failed(let message):
                    ErrorLabel(message)
                }
            }
            .formStyle(.grouped)
            .fitsContents()
            .navigationTitle("Add Device")
            .inlineTitle()
            .toolbar {
                if case .done = step {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", role: .cancel) { dismiss() }
                    }
                }
                if case .compare = step {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Numbers Match", action: approve).disabled(isWorking)
                    }
                }
            }
        }
        .sheetSize(width: 460)
        .task { await start() }
    }

    private func start() async {
        do {
            // Someone at an unlocked device must not be able to add a device.
            try await LAContext().evaluatePolicy(
                .deviceOwnerAuthentication, localizedReason: String(localized: "add a device to your account"))
            let offer = try await model.perform { try $0.offerDevice() }
            self.offer = offer
            step = .code(offer.code())
            while !Task.isCancelled {
                if let number = try await inBackground({ try offer.wait() }) {
                    step = .compare(number)
                    return
                }
            }
        } catch is LAError {
            dismiss()
        } catch VaultError.NotFound {
            step = .failed(String(localized: "The code has expired. Try again to get a new one."))
        } catch {
            step = .failed(error.userMessage)
        }
    }

    private func approve() {
        guard let offer else { return }
        isWorking = true
        Task {
            do {
                try await inBackground { try offer.approve() }
                step = .done
            } catch VaultError.NotFound {
                step = .failed(String(localized: "The code has expired. Try again to get a new one."))
            } catch {
                step = .failed(error.userMessage)
            }
            isWorking = false
        }
    }
}

/// Shown on the new device.
struct DeviceSetupView: View {
    private enum Step {
        case code
        /// The email address is there once the other device has confirmed.
        case compare(DeviceRequest, email: String?)
        case password(DeviceRequest, email: String, isNew: Bool)
    }

    @Environment(AppModel.self) private var model
    @State private var step = Step.code
    @State private var server = ""
    @State private var code = ""
    @State private var password = ""
    @State private var repeated = ""
    @State private var message: String?
    @State private var isWorking = false
    @State private var width: CGFloat = 0
    @State private var waiting: Task<Void, Never>?
    #if os(iOS)
        @State private var showsCamera = false
    #endif

    private var isComplete: Bool {
        switch step {
        case .code: URL(string: serverAddress(server))?.host() != nil && code.filter { $0.isLetter || $0.isNumber }.count == 16
        case .compare(_, let email): email != nil
        case .password(_, let email, let isNew):
            isNew
                ? isStrongPassword(password: password, email: email) && password == repeated
                : !password.isEmpty
        }
    }

    var body: some View {
        Form {
            switch step {
            case .code:
                #if os(iOS)
                    Section {
                        Button("Scan QR Code", systemImage: "qrcode.viewfinder") { showsCamera = true }
                    }
                #endif
                Section {
                    TextField("Server", text: $server, prompt: Text(verbatim: "vault.example.org"))
                        .literalInput(.address)
                        .fieldLabel("Server")
                    TextField("Code", text: $code, prompt: Text(verbatim: "XXXX-XXXX-XXXX-XXXX"))
                        .fontDesign(.monospaced)
                        .literalInput(.key)
                        .fieldLabel("Code")
                } footer: {
                    Text("On a device that is signed in, open Settings, choose Devices and then Add Device.")
                        .foregroundStyle(.secondary)
                }
            case .compare(let request, let email):
                Section {
                    CheckNumber(number: request.number())
                    if let email {
                        LabeledContent("Email", value: email)
                        LabeledContent("Server", value: serverAddress(server))
                    }
                } footer: {
                    if email == nil {
                        Text("Compare this number with the one on your other device and confirm it there.")
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Only continue if your other device shows the same number and this is your account. Otherwise you would save your passwords in the account of someone else.")
                            .foregroundStyle(.secondary)
                    }
                }
            case .password(_, let email, let isNew):
                Section {
                    LabeledContent("Email", value: email)
                    SecureField(isNew ? "New Password for This Mac" : "Master Password", text: $password)
                        .withoutAutoFill()
                    if isNew {
                        SecureField("Repeat Password", text: $repeated)
                            .withoutAutoFill()
                    }
                } footer: {
                    if isNew {
                        Text("Use at least 12 characters that are hard to guess, for example several random words.")
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if let message { ErrorLabel(message) }
        }
        .formStyle(.grouped)
        .contentMargins(.horizontal, width > 600 ? (width - 560) / 2 : nil, for: .scrollContent)
        .onGeometryChange(for: CGFloat.self, of: \.size.width) { width = $0 }
        .inlineTitle()
        .disabled(isWorking)
        .navigationTitle("Set Up This Mac")
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                SubmitButton(submitTitle, isWorking: isWorking, action: submit)
                    .disabled(!isComplete || isWorking)
            }
        }
        .onDisappear { waiting?.cancel() }
        #if os(iOS)
            .sheet(isPresented: $showsCamera) {
                CameraScanner(title: "Scan QR Code") { text in
                    guard let scanned = PairingCode(text) else { return false }
                    // The user sees the server before the app connects to it.
                    (server, code) = (scanned.server, scanned.code)
                    return true
                }
            }
        #endif
    }

    private var submitTitle: LocalizedStringKey {
        if case .compare = step { "Numbers Match" } else { "Continue" }
    }

    private func submit() {
        guard isComplete, !isWorking else { return }
        message = nil
        isWorking = true
        waiting = Task {
            do {
                switch step {
                case .code: try await connect()
                case .compare(let request, let email):
                    step = .password(request, email: email ?? "", isNew: request.needsNewPassword())
                case .password(let request, _, _): try await signIn(request)
                }
            } catch VaultError.NotFound {
                fail(String(localized: "This code is wrong or has expired. Get a new one on your other device."))
            } catch VaultError.InvalidKey {
                fail(String(localized: "This code contains a typo."))
            } catch {
                fail(error.userMessage)
            }
            isWorking = false
        }
    }

    private func fail(_ message: String) {
        self.message = message
        if case .compare = step { step = .code }
    }

    private func connect() async throws {
        let (server, code) = (serverAddress(server), code)
        let request = try await inBackground { try DeviceRequest(server: server, code: code) }
        step = .compare(request, email: nil)
        while !Task.isCancelled {
            if let email = try await inBackground({ try request.wait() }) {
                step = .compare(request, email: email)
                return
            }
        }
    }

    private func signIn(_ request: DeviceRequest) async throws {
        let (directory, password) = (model.directory, password)
        let session = try await inBackground {
            let session = try request.signIn(directory: directory, password: password)
            QuickUnlock.passwordWasUsed(in: session)
            return session
        }
        model.open(session)
        model.sync()
    }
}
