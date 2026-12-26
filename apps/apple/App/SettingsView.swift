import AuthenticationServices
import SwiftUI

enum SettingsTab: String, CaseIterable, Identifiable {
    case security
    case account
    case devices
    case emergency
    case organizations

    var id: Self { self }

    var title: LocalizedStringKey {
        switch self {
        case .security: "Security"
        case .account: "Account"
        case .devices: "Devices"
        case .emergency: "Emergency"
        case .organizations: "Organizations"
        }
    }

    var symbol: String {
        switch self {
        case .security: "lock"
        case .account: "person.crop.circle"
        case .devices: "laptopcomputer.and.iphone"
        case .emergency: "staroflife"
        case .organizations: "building.2"
        }
    }

    @MainActor @ViewBuilder
    fileprivate var content: some View {
        switch self {
        case .security: SecuritySettings()
        case .account: AccountSettings()
        case .devices: DeviceSettings()
        case .emergency: EmergencySettings()
        case .organizations: OrganizationSettings()
        }
    }
}

struct SettingsView: View {
    #if os(macOS)
        @AppStorage("settingsTab") private var tab = SettingsTab.security

        var body: some View {
            TabView(selection: $tab) {
                ForEach(SettingsTab.allCases) { tab in
                    Tab(tab.title, systemImage: tab.symbol, value: tab) { tab.content }
                }
            }
            .formStyle(.grouped)
            .frame(width: 520, height: 460)
        }
    #else
        @Environment(\.dismiss) private var dismiss
        @State var path: [SettingsTab] = []

        var body: some View {
            NavigationStack(path: $path) {
                List(SettingsTab.allCases) { tab in
                    NavigationLink(value: tab) { Label(tab.title, systemImage: tab.symbol) }
                }
                .navigationTitle("Settings")
                .navigationBarTitleDisplayMode(.inline)
                .navigationDestination(for: SettingsTab.self) { tab in
                    tab.content.navigationTitle(tab.title)
                }
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
            .formStyle(.grouped)
        }
    #endif
}

private struct SecuritySettings: View {
    @Environment(AppModel.self) private var model
    @AppStorage(AutoLock.minutesKey) private var minutes = AutoLock.defaultMinutes
    @State private var usesTouchID = QuickUnlock.isEnabled
    @State private var days = QuickUnlock.days
    @State private var isSupported = QuickUnlock.isSupported
    #if os(iOS)
        @State private var offersNotifications = Notifications.isEnabled
    #endif
    @State private var message: String?

    var body: some View {
        Form {
            if isSupported {
                Section {
                    Toggle("Unlock with \(QuickUnlock.name)", isOn: $usesTouchID)
                        .disabled(!model.isUnlocked)
                    if usesTouchID {
                        Picker("Ask for Password After", selection: $days) {
                            Text("1 Day").tag(1)
                            Text("7 Days").tag(7)
                            Text("14 Days").tag(14)
                            Text("30 Days").tag(30)
                        }
                    }
                    if let message { ErrorLabel(message) }
                } footer: {
                    Text("Your password is also needed after a restart and when fingerprints are added.")
                        .foregroundStyle(.secondary)
                }
                .onChange(of: usesTouchID, changeTouchID)
                .onChange(of: days) { QuickUnlock.days = days }
            } else if QuickUnlock.needsSetup {
                Section {
                    Toggle("Unlock with \(QuickUnlock.name)", isOn: .constant(false))
                        .disabled(true)
                } footer: {
                    Text("Set up \(QuickUnlock.name) on this Mac first and allow Vault to use it.")
                        .foregroundStyle(.secondary)
                }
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
            }
            #if os(iOS)
                if offersNotifications { NotificationSettings() }
            #endif
            Section {
                Picker("Lock When Unused For", selection: $minutes) {
                    #if os(iOS)
                        Text("Immediately").tag(0)
                    #endif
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
        #if os(iOS)
            .task(id: model.isUnlocked) {
                guard let session = model.session, let relay = Notifications.relay, !offersNotifications else { return }
                offersNotifications = await (try? inBackground { try session.offersNotifications(relay: relay) }) ?? false
            }
        #endif
        // The user may come back from the settings of the system.
        .onReceive(NotificationCenter.default.publisher(for: SystemApplication.didBecomeActiveNotification)) { _ in
            isSupported = QuickUnlock.isSupported
            if Storage.group != nil, model.isUnlocked { model.updateSuggestions() }
        }
    }

    private func changeTouchID() {
        guard usesTouchID != QuickUnlock.isEnabled else { return }
        message = nil
        let enable = usesTouchID
        Task {
            do {
                #if os(iOS)
                    // Better to find out now that it does not work.
                    if enable { _ = try await QuickUnlock.approve() }
                #endif
                try await model.perform { session in
                    if enable {
                        try QuickUnlock.enable(in: session)
                    } else {
                        QuickUnlock.disable()
                        try session.deleteQuickKey()
                    }
                }
            } catch {
                if !(error is CancellationError) { message = error.userMessage }
                usesTouchID = QuickUnlock.isEnabled
            }
        }
    }
}

#if os(iOS)
    /// Only visible when the server sends notifications.
    private struct NotificationSettings: View {
        @Environment(AppModel.self) private var model
        @State private var isOn = Notifications.isEnabled
        @State private var isWorking = false
        @State private var message: String?

        var body: some View {
            Section {
                Toggle("Notifications", isOn: $isOn)
                    .disabled(!model.isUnlocked || isWorking)
                if let message { ErrorLabel(message) }
            } footer: {
                Text("When someone asks for emergency access or wants to join your organization. Apple only learns that there is a notification.")
                    .foregroundStyle(.secondary)
            }
            .onChange(of: isOn, change)
        }

        private func change() {
            guard isOn != Notifications.isEnabled else { return }
            message = nil
            isWorking = true
            let enable = isOn
            Task {
                do {
                    if enable {
                        try await Notifications.enable(in: model)
                    } else {
                        try await Notifications.disable(in: model)
                    }
                } catch {
                    if !(error is CancellationError) { message = error.userMessage }
                    isOn = Notifications.isEnabled
                }
                isWorking = false
            }
        }
    }
#endif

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

private struct OrganizationSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.isUnlocked { OrganizationSettingsView() } else { LockedNotice() }
    }
}

private struct AccountSettings: View {
    @Environment(AppModel.self) private var model
    @State private var newKeys: NewKeys?
    @State private var isKeyVisible = false
    @State private var isRemoving = false
    @State private var isChangingPassword = false
    @State private var isDeleting = false

    private var kind: PasswordKind { model.snapshot.passwordKind }

    var body: some View {
        if let session = model.session {
            Form {
                Section {
                    LabeledContent("Email", value: session.email())
                    LabeledContent("Server", value: session.server())
                    if kind == .master {
                        LabeledContent("Secret Key") {
                            if isKeyVisible {
                                Text(session.secretKey())
                                    .font(.body.monospaced())
                                    .withoutHyphens()
                                    .textSelection(.enabled)
                            } else {
                                Button("Show") { isKeyVisible = true }
                                    .accessibilityLabel("Show Secret Key")
                            }
                        }
                    }
                }
                Section("Fingerprint") {
                    Text(model.snapshot.fingerprint)
                        .font(.body.monospaced())
                        .withoutHyphens()
                        .textSelection(.enabled)
                }
                Section {
                    if kind == .master {
                        Button("Change Master Password…") { newKeys = .password(.master) }
                    } else {
                        Button("Change Password for This Mac…") { isChangingPassword = true }
                    }
                    Button("Remove Account from This Mac…") { isRemoving = true }
                }
                Section {
                    if kind == .master {
                        Button("Use a Separate Password on Each Device…") { newKeys = .password(.device) }
                    } else {
                        Button("Use a Master Password…") { newKeys = .password(.master) }
                    }
                } footer: {
                    if model.snapshot.isManaged {
                        Text(
                            "Your organization has the keys of this account and can open it. This ends when you use a master password."
                        )
                        .foregroundStyle(.secondary)
                    } else {
                        Text(
                            kind == .master
                                ? "Without a master password, new devices are set up with one that is signed in."
                                : "A master password works on all your devices, together with the Secret Key."
                        )
                        .foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button("Replace All Keys…") { newKeys = .everything }
                } footer: {
                    Text("Do this if someone had access to one of your devices while Vault was unlocked.")
                        .foregroundStyle(.secondary)
                }
                Section {
                    Button("Delete Account…", role: .destructive) { isDeleting = true }
                }
            }
            .sheet(item: $newKeys) { NewKeysForm(reason: $0) }
            .sheet(isPresented: $isChangingPassword) { DevicePasswordForm() }
            .sheet(isPresented: $isDeleting) { DeleteAccountForm() }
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
                if model.snapshot.isManaged {
                    Text("Changes that are not synced yet are lost. To sign in again, you need the invitation link and your login.")
                } else if kind == .master {
                    Text("Changes that are not synced yet are lost. You need your Secret Key and password to sign in again.")
                } else {
                    Text("Changes that are not synced yet are lost. You need another device or your recovery key to sign in again.")
                }
            }
        } else {
            LockedNotice()
                .onAppear { isKeyVisible = false }
        }
    }
}

private struct DevicePasswordForm: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var newPassword = ""
    @State private var repeated = ""

    private var isValid: Bool {
        !password.isEmpty && newPassword == repeated
            && isStrongPassword(password: newPassword, email: model.session?.email() ?? "")
    }

    var body: some View {
        ActionForm(title: "New Password for This Mac", action: "Change", isValid: isValid) {
            let (old, new) = (password, newPassword)
            try await model.perform { session in
                try session.changeDevicePassword(old: old, new: new)
                QuickUnlock.passwordWasUsed(in: session)
            }
        } content: {
            SecureField("Current Password", text: $password)
                .withoutAutoFill()
            Section {
                SecureField("New Password", text: $newPassword)
                    .withoutAutoFill()
                SecureField("Repeat Password", text: $repeated)
                    .withoutAutoFill()
            } footer: {
                Text("Use at least 12 characters that are hard to guess. Your other devices keep their own passwords.")
                    .foregroundStyle(.secondary)
            }
        }
    }
}

private struct DeleteAccountForm: View {
    @Environment(AppModel.self) private var model
    @Environment(\.webAuthenticationSession) private var browser
    @State private var password = ""

    var body: some View {
        ActionForm(title: "Delete Account", action: "Delete", isValid: !password.isEmpty) {
            if model.snapshot.isManaged {
                guard try await model.logInToKeyServer(in: browser) else { throw CancellationError() }
            }
            try await model.deleteAccount(password: password)
        } content: {
            Section {
                Text(
                    "Your account and your vaults are deleted from the server, also for people you share them with. You leave your organizations. This can’t be undone."
                )
                Text("Export your items first if you want to keep them.")
            }
            Section {
                SecureField("Password", text: $password)
                    .withoutAutoFill()
            } footer: {
                Text("Your other devices keep their copy until you remove the account there.")
                    .foregroundStyle(.secondary)
            }
        }
    }
}

private struct DeviceSettings: View {
    @Environment(AppModel.self) private var model
    @State private var newKeys: NewKeys?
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
                                Button("Remove…") { newKeys = .device(device) }
                            }
                        } label: {
                            Text(device.id.prefix(8)).monospaced()
                        }
                    }
                } footer: {
                    Text(
                        model.snapshot.passwordKind == .device
                            ? "Removing a device replaces your keys. You then have to set up your other devices again."
                            : "Removing a device replaces your keys. Your other devices then need the new Secret Key."
                    )
                        .foregroundStyle(.secondary)
                }
            }
            .sheet(item: $newKeys) { NewKeysForm(reason: $0) }
            .sheet(isPresented: $isAdding) { AddDeviceView() }
        } else {
            LockedNotice()
        }
    }
}

/// Why the user needs new keys.
private enum NewKeys: Identifiable {
    /// With the kind of the new one.
    case password(PasswordKind)
    case device(DeviceInfo)
    case everything

    var id: String {
        switch self {
        case .password(.master): "master password"
        case .password(.device): "device password"
        case .device(let device): device.id
        case .everything: "everything"
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .password(.master): "New Master Password"
        case .password(.device): "New Password for This Mac"
        case .device: "Remove Device"
        case .everything: "Replace All Keys"
        }
    }
}

private struct NewKeysForm: View {
    let reason: NewKeys
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.webAuthenticationSession) private var browser
    @State private var wasUnlocked = false
    @State private var password = ""
    @State private var newPassword = ""
    @State private var repeated = ""
    @State private var kit: EmergencyKit?
    @State private var message: String?
    @State private var isWorking = false

    private var device: DeviceInfo? {
        if case .device(let device) = reason { device } else { nil }
    }

    /// Whoever used an unlocked device may have the identity key as well.
    private var replacesIdentity: Bool {
        if case .everything = reason { true } else { wasUnlocked }
    }

    /// What the new password opens.
    private var kind: PasswordKind {
        if case .password(let kind) = reason { kind } else { model.snapshot.passwordKind }
    }

    private var needsNewPassword: Bool { device == nil || replacesIdentity }

    private var isValid: Bool {
        if password.isEmpty { return false }
        return !needsNewPassword
            || (isStrongPassword(password: newPassword, email: model.session?.email() ?? "") && newPassword == repeated)
    }

    var body: some View {
        NavigationStack {
            Form {
                if device != nil {
                    Section {
                        Toggle("Someone may have used it unlocked", isOn: $wasUnlocked)
                    } footer: {
                        Text("Also turn this on if someone may know your password.")
                            .foregroundStyle(.secondary)
                    }
                }
                SecureField(needsNewPassword ? "Current Password" : "Password", text: $password)
                    .withoutAutoFill()
                if needsNewPassword {
                    Section {
                        SecureField("New Password", text: $newPassword)
                            .withoutAutoFill()
                        SecureField("Repeat Password", text: $repeated)
                            .withoutAutoFill()
                    } footer: {
                        Text(
                            kind == .master
                                ? "Use at least 12 characters that are hard to guess. Your other devices have to sign in again."
                                : "Use at least 12 characters that are hard to guess. You have to set up your other devices again."
                        )
                        .foregroundStyle(.secondary)
                    }
                }
                if replacesIdentity {
                    Section {
                        Text(
                            "You get a new fingerprint. Contacts have to compare it with you before they can share with you again. Members who are not your contacts lose access to your vaults."
                        )
                        Text("Your stored passwords may be known to someone else. Change the important ones afterwards.")
                    }
                }
                if let message { ErrorLabel(message) }
            }
            .formStyle(.grouped)
            .fitsContents()
            .disabled(isWorking)
            .navigationTitle(reason.title)
            .inlineTitle()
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
        .sheetSize(width: 440)
        .sheet(item: $kit) { kit in
            KitView(kit: kit, account: account, kind: kind) { submit(kit) }
        }
    }

    private var account: Account {
        Account(server: model.session?.server() ?? "", email: model.session?.email() ?? "", password: "")
    }

    private func createKit() {
        do {
            var kit = try newEmergencyKit()
            // The old Secret Key stays safe when only the password changes.
            if case .password(.master) = reason, let session = model.session,
                model.snapshot.passwordKind == .master
            {
                kit.secretKey = session.secretKey()
            }
            if model.snapshot.isManaged, kind == .device {
                // The organization can recover the account.
                submit(kit)
            } else {
                self.kit = kit
            }
        } catch {
            message = error.userMessage
        }
    }

    private func submit(_ kit: EmergencyKit) {
        isWorking = true
        message = nil
        let (old, new, device) = (password, newPassword, device?.id)
        let (replacesIdentity, kind) = (replacesIdentity, kind)
        Task {
            do {
                if model.snapshot.isManaged, kind == .device {
                    guard try await model.logInToKeyServer(in: browser) else {
                        isWorking = false
                        return
                    }
                }
                try await model.perform { session in
                    if replacesIdentity {
                        try session.replaceIdentity(old: old, new: new, kit: kit)
                    } else if let device {
                        try session.removeDevice(id: device, password: old, kit: kit)
                    } else {
                        try session.changePassword(old: old, new: new, kind: kind, kit: kit)
                    }
                    QuickUnlock.passwordWasUsed(in: session)
                }
                if replacesIdentity { model.place = .all }
                model.sync()
                dismiss()
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}
