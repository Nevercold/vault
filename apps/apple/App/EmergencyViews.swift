import SwiftUI

extension EmergencyContact: Identifiable {
    public var id: String { userId }
}

extension EmergencyOffer: Identifiable {
    public var id: String { userId }

    var isAvailable: Bool { availableAt.map { Date(seconds: $0) <= .now } ?? false }
}

extension Date {
    fileprivate init(seconds: UInt64) {
        self.init(timeIntervalSince1970: TimeInterval(seconds))
    }
}

struct EmergencySettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var isAdding = false
    @State private var edited: EmergencyContact?
    @State private var removed: EmergencyContact?
    @State private var copiedVaults: Int?
    @State private var message: String?
    @State private var isWorking = false

    var body: some View {
        Form {
            Section {
                ForEach(model.snapshot.emergencyContacts) { row(for: $0) }
                Button("Add Emergency Contact…") { isAdding = true }
            } header: {
                Text("Can Access Your Vaults")
            } footer: {
                Text("Emergency contacts can ask for access. They get it after the waiting period unless you refuse.")
                    .foregroundStyle(.secondary)
            }
            if !model.snapshot.emergencyOffers.isEmpty {
                Section("Trust You") {
                    ForEach(model.snapshot.emergencyOffers) { row(for: $0) }
                }
            }
            if let message { ErrorLabel(message) }
        }
        .disabled(isWorking)
        .sheet(isPresented: $isAdding) { EmergencyContactForm(contact: nil) }
        .sheet(item: $edited) { EmergencyContactForm(contact: $0) }
        .alert(
            "Remove the emergency access of \(removed?.email ?? "")?",
            isPresented: Binding { removed != nil } set: { if !$0 { removed = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Remove") {
                if let id = removed?.userId { run { try $0.removeEmergencyAccess(userId: id) } }
            }
        } message: {
            Text("The vaults get new keys.")
        }
        .alert(
            "Items Copied",
            isPresented: Binding { copiedVaults != nil } set: { if !$0 { copiedVaults = nil } }
        ) {
            Button("OK") {}
        } message: {
            Text("You find them in \(copiedVaults ?? 0) new vaults in the sidebar.")
        }
    }

    private func row(for contact: EmergencyContact) -> some View {
        LabeledContent {
            if contact.availableAt != nil {
                Button("Refuse") { run { try $0.refuseEmergencyAccess(userId: contact.userId) } }
                    .buttonsInRow()
            }
            #if os(macOS)
                Button("Edit…") { edited = contact }
                Button("Remove…") { removed = contact }
            #else
                Menu("More", systemImage: "ellipsis.circle") {
                    Button("Edit…", systemImage: "pencil") { edited = contact }
                    Button("Remove…", systemImage: "trash", role: .destructive) { removed = contact }
                }
                .labelStyle(.iconOnly)
            #endif
        } label: {
            Text(contact.email)
            if let date = contact.availableAt.map(Date.init(seconds:)) {
                Text(
                    date <= .now
                        ? "Has access" : "Has asked for access and gets it on \(date.formatted(date: .abbreviated, time: .shortened))"
                )
                .foregroundStyle(.red)
            } else if contact.isActive {
                Text("Waiting period: \(EmergencyContactForm.title(days: contact.days))")
            } else {
                Text("Not set up yet. Sync, or check the fingerprint of this contact.")
            }
        }
    }

    private func row(for offer: EmergencyOffer) -> some View {
        LabeledContent {
            if !offer.isTrusted {
                Text("Add as a contact first").foregroundStyle(.secondary)
            } else if offer.isAvailable {
                Button("Copy Items") { copyItems(of: offer) }
            } else if offer.availableAt == nil {
                Button("Ask for Access") { run { try $0.requestEmergencyAccess(userId: offer.userId) } }
            }
        } label: {
            Text(offer.email)
            if let date = offer.availableAt.map(Date.init(seconds:)), date > .now {
                Text("Access from \(date.formatted(date: .abbreviated, time: .shortened))")
            } else if offer.availableAt == nil {
                Text("Waiting period: \(EmergencyContactForm.title(days: offer.days))")
            }
        }
    }

    private func copyItems(of offer: EmergencyOffer) {
        let id = offer.userId
        perform {
            copiedVaults = try await model.perform { try $0.useEmergencyAccess(userId: id) }.count
            model.sync()
        }
    }

    private func run(_ work: @escaping @Sendable (Session) throws -> Void) {
        perform { try await model.perform(work) }
    }

    private func perform(_ work: @escaping () async throws -> Void) {
        isWorking = true
        message = nil
        Task {
            do {
                try await work()
            } catch {
                message = error.userMessage
            }
            isWorking = false
        }
    }
}

struct EmergencyContactForm: View {
    let contact: EmergencyContact?
    @Environment(AppModel.self) private var model
    @State private var userId = ""
    @State private var days: UInt64 = 7
    @State private var vaultIds: Set<String> = []
    @State private var isAddingContact = false

    static func title(days: UInt64) -> String {
        days == 0
            ? String(localized: "None")
            : Duration.seconds(days * 86_400).formatted(.units(allowed: [.days], width: .wide))
    }

    private var ownVaults: [Vault] {
        model.snapshot.vaults.filter { $0.role == .owner && $0.isAvailable }
    }

    private var candidates: [Contact] {
        let existing = Set(model.snapshot.emergencyContacts.map(\.userId))
        return model.snapshot.contacts.filter { !existing.contains($0.userId) }
    }

    var body: some View {
        ActionForm(
            title: contact == nil ? "Add Emergency Contact" : "Emergency Access",
            action: contact == nil ? "Add" : "Save",
            isValid: !userId.isEmpty && !vaultIds.isEmpty
        ) {
            let (userId, days, vaultIds) = (userId, days, vaultIds.sorted())
            try await model.perform {
                try $0.setEmergencyAccess(userId: userId, days: days, vaultIds: vaultIds)
            }
            model.sync()
        } content: {
            Section {
                if let contact {
                    LabeledContent("Contact", value: contact.email)
                } else {
                    if !candidates.isEmpty {
                        Picker("Contact", selection: $userId) {
                            Text("Choose").tag("")
                            ForEach(candidates, id: \.userId) { Text($0.email).tag($0.userId) }
                        }
                    }
                    Button("New Contact…") { isAddingContact = true }
                }
                Picker("Waiting Period", selection: $days) {
                    ForEach([0, 1, 3, 7, 14, 30, 90] as [UInt64], id: \.self) {
                        Text(Self.title(days: $0)).tag($0)
                    }
                }
            } footer: {
                if contact == nil, candidates.isEmpty {
                    Text("Add the person as a contact first.")
                        .foregroundStyle(.secondary)
                } else {
                    Text("Choose a period in which you would notice a request that you don’t want.")
                        .foregroundStyle(.secondary)
                }
            }
            Section("Vaults") {
                ForEach(ownVaults, id: \.id) { vault in
                    Toggle(
                        vault.title,
                        isOn: Binding { vaultIds.contains(vault.id) } set: {
                            if $0 { vaultIds.insert(vault.id) } else { vaultIds.remove(vault.id) }
                        }
                    )
                }
            }
        }
        .sheet(isPresented: $isAddingContact) { AddContactView() }
        .onAppear {
            if let contact {
                (userId, days, vaultIds) = (contact.userId, contact.days, Set(contact.vaultIds))
            }
        }
    }
}
