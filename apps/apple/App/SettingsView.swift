import AuthenticationServices
import SwiftUI

struct SettingsView: View {
    @AppStorage("settingsTab") private var tab = "security"

    var body: some View {
        TabView(selection: $tab) {
            Tab("Security", systemImage: "lock", value: "security") { SecuritySettings() }
            Tab("Account", systemImage: "person.crop.circle", value: "account") { AccountSettings() }
            Tab("Devices", systemImage: "laptopcomputer", value: "devices") { DeviceSettings() }
            Tab("Emergency", systemImage: "staroflife", value: "emergency") { EmergencySettings() }
        }
        .formStyle(.grouped)
        .frame(width: 520, height: 460)
    }
}

private struct SecuritySettings: View {
    @Environment(AppModel.self) private var model
    @AppStorage(AutoLock.minutesKey) private var minutes = AutoLock.defaultMinutes
    @State private var usesTouchID = QuickUnlock.isEnabled
    @State private var days = QuickUnlock.days
    @State private var message: String?

    var body: some View {
        Form {
            if QuickUnlock.isSupported {
                Section {
                    Toggle("Unlock with Touch ID", isOn: $usesTouchID)
                        .disabled(!model.isUnlocked)
                    if usesTouchID {
                        Picker("Ask for Master Password After", selection: $days) {
                            Text("1 Day").tag(1)
                            Text("7 Days").tag(7)
                            Text("14 Days").tag(14)
                            Text("30 Days").tag(30)
                        }
                    }
                    if let message { ErrorLabel(message) }
                } footer: {
                    Text("Your master password is also needed after a restart and when fingerprints are added.")
                        .foregroundStyle(.secondary)
                }
                .onChange(of: usesTouchID, changeTouchID)
                .onChange(of: days) { QuickUnlock.days = days }
            }
            if Storage.group != nil {
                Section {
                    LabeledContent("AutoFill") {
                        Button("Open System Settings…") {
                            ASSettingsHelper.openCredentialProviderAppSettings { _ in }
                        }
                    }
                } footer: {
                    Text("Allow Vault there to fill in passwords and codes. macOS then stores the websites and user names of your logins to suggest them, even while Vault is locked.")
                        .foregroundStyle(.secondary)
                }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    if model.isUnlocked { model.updateSuggestions() }
                }
            }
            Section {
                Picker("Lock When Unused For", selection: $minutes) {
                    Text("1 Minute").tag(1)
                    Text("5 Minutes").tag(5)
                    Text("15 Minutes").tag(15)
                    Text("1 Hour").tag(60)
                }
            } footer: {
                Text("Vault also locks when the Mac is locked or goes to sleep. Copied passwords are cleared after 90 seconds.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func changeTouchID() {
        guard usesTouchID != QuickUnlock.isEnabled else { return }
        message = nil
        let enable = usesTouchID
        Task {
            do {
                try await model.perform { session in
                    if enable {
                        try QuickUnlock.enable(in: session)
                    } else {
                        QuickUnlock.disable()
                        try session.deleteQuickKey()
                    }
                }
            } catch {
                message = error.userMessage
                usesTouchID = QuickUnlock.isEnabled
            }
        }
    }
}

private struct LockedNotice: View {
    var body: some View {
        ContentUnavailableView("Vault Is Locked", systemImage: "lock", description: Text("Unlock it to see your account."))
    }
}

private struct EmergencySettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.isUnlocked { EmergencySettingsView() } else { LockedNotice() }
    }
}

private struct AccountSettings: View {
    @Environment(AppModel.self) private var model
    @State private var isChangingPassword = false
    @State private var isKeyVisible = false
    @State private var isRemoving = false

    var body: some View {
        if let session = model.session {
            Form {
                Section {
                    LabeledContent("Email", value: session.email())
                    LabeledContent("Server", value: session.server())
                    LabeledContent("Secret Key") {
                        if isKeyVisible {
                            Text(session.secretKey())
                                .font(.body.monospaced())
                                .textSelection(.enabled)
                        } else {
                            Button("Show") { isKeyVisible = true }
                                .accessibilityLabel("Show Secret Key")
                        }
                    }
                }
                Section("Fingerprint") {
                    Text(session.fingerprint())
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                }
                Section {
                    Button("Change Master Password…") { isChangingPassword = true }
                    Button("Remove Account from This Mac…") { isRemoving = true }
                }
            }
            .sheet(isPresented: $isChangingPassword) { NewKeysForm(removing: nil) }
            .alert("Remove the account from this Mac?", isPresented: $isRemoving) {
                Button("Cancel", role: .cancel) {}
                Button("Remove") {
                    Task {
                        do {
                            try await model.removeFromDevice()
                        } catch {
                            model.errorMessage = error.userMessage
                        }
                    }
                }
            } message: {
                Text("Changes that are not synced yet are lost. You need your Secret Key and password to sign in again.")
            }
        } else {
            LockedNotice()
        }
    }
}

private struct DeviceSettings: View {
    @Environment(AppModel.self) private var model
    @State private var deviceToRemove: DeviceInfo?
    @State private var isAdding = false

    var body: some View {
        if model.isUnlocked {
            Form {
                Section {
                    Button("Add Device…") { isAdding = true }
                }
                Section {
                    ForEach(model.snapshot.devices, id: \.id) { device in
                        LabeledContent {
                            if device.isCurrent {
                                Text("This Mac")
                            } else {
                                Button("Remove…") { deviceToRemove = device }
                            }
                        } label: {
                            Text(device.id.prefix(8)).monospaced()
                        }
                    }
                } footer: {
                    Text("Removing a device replaces your keys. Your other devices then need the new Secret Key.")
                        .foregroundStyle(.secondary)
                }
            }
            .sheet(item: $deviceToRemove) { NewKeysForm(removing: $0) }
            .sheet(isPresented: $isAdding) { AddDeviceView() }
        } else {
            LockedNotice()
        }
    }
}

extension DeviceInfo: Identifiable {}

/// Changes the password, or removes a device. Both create new keys.
private struct NewKeysForm: View {
    let removing: DeviceInfo?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var newPassword = ""
    @State private var repeated = ""
    @State private var kit: EmergencyKit?
    @State private var message: String?
    @State private var isWorking = false

    private var isValid: Bool {
        if password.isEmpty { return false }
        return removing != nil
            || (isStrongPassword(password: newPassword, email: model.session?.email() ?? "") && newPassword == repeated)
    }

    var body: some View {
        NavigationStack {
            Form {
                SecureField(removing == nil ? "Current Password" : "Master Password", text: $password)
                if removing == nil {
                    Section {
                        SecureField("New Password", text: $newPassword)
                        SecureField("Repeat Password", text: $repeated)
                    } footer: {
                        Text("Use at least 12 characters that are hard to guess. Your other devices have to sign in again.")
                            .foregroundStyle(.secondary)
                    }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fixedSize(horizontal: false, vertical: true)
            .disabled(isWorking)
            .navigationTitle(removing == nil ? "Change Password" : "Remove Device")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue", action: createKit)
                        .disabled(!isValid || isWorking)
                }
            }
        }
        .frame(width: 440)
        .sheet(item: $kit) { kit in
            KitView(kit: kit, account: account) { submit(kit) }
        }
    }

    private var account: Account {
        Account(server: model.session?.server() ?? "", email: model.session?.email() ?? "", password: "")
    }

    private func createKit() {
        do {
            var kit = try newEmergencyKit()
            // Only a lost device makes the old Secret Key unsafe.
            if removing == nil, let session = model.session { kit.secretKey = session.secretKey() }
            self.kit = kit
        } catch {
            message = error.userMessage
        }
    }

    private func submit(_ kit: EmergencyKit) {
        isWorking = true
        message = nil
        let (old, new, device) = (password, newPassword, removing?.id)
        Task {
            do {
                try await model.perform { session in
                    if let device {
                        try session.removeDevice(id: device, password: old, kit: kit)
                    } else {
                        try session.changePassword(old: old, new: new, kit: kit)
                    }
                    QuickUnlock.passwordWasUsed(in: session)
                }
                model.sync()
                dismiss()
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}
