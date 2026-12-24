import SwiftUI

@main
struct MainApp: App {
    #if os(iOS)
        @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    #endif
    @State private var model = AppModel()

    var body: some Scene {
        #if os(macOS)
        // The name of the app. The translated "Vault" is the kind that holds items.
        Window(Text(verbatim: "Vault"), id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: 720, minHeight: 440)
                .onOpenURL { model.open($0) }
        }
        .defaultSize(width: 1040, height: 660)
        .commands { AppCommands(model: model) }

        Settings {
            SettingsView()
                .environment(model)
        }
        #else
        WindowGroup {
            RootView()
                .environment(model)
                .onOpenURL { model.open($0) }
        }
        .commands { AppCommands(model: model) }
        #endif
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        switch model.phase {
        case .welcome: WelcomeView()
        case .locked: UnlockView()
        case .unlocked: MainView()
        }
    }
}

/// Every action of the toolbar is also here.
struct AppCommands: Commands {
    let model: AppModel

    private var item: VaultItem? { model.selectedItem }

    var body: some Commands {
        CommandGroup(after: .appSettings) {
            Button("Lock", systemImage: "lock") { model.lock(byUser: true) }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(!model.isUnlocked)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Login", systemImage: "plus") { model.newItem(.login) }
                .keyboardShortcut("n")
                .disabled(!model.canCreate)
            Menu("New Item") {
                ForEach(ItemKind.creatable) { kind in
                    Button(kind.title, systemImage: kind.symbol) { model.newItem(kind) }
                }
            }
            .disabled(!model.canCreate)
            Button("New Vault…", systemImage: "folder.badge.plus") { model.sheet = .newVault }
                .disabled(!model.isUnlocked)
            Menu("Vault") {
                if let vault = model.openVault { VaultActions(vault: vault, model: model) }
            }
            .disabled(model.openVault == nil)
            Button("New Contact…", systemImage: "person.badge.plus") { model.sheet = .addContact }
                .disabled(!model.isUnlocked)
            Divider()
            Button("Import…", systemImage: "square.and.arrow.down") { model.isImporting = true }
                .disabled(!model.canCreate)
            Button("Export…", systemImage: "square.and.arrow.up") { model.sheet = .export }
                .disabled(!model.isUnlocked)
            Divider()
            Button("Sync Now", systemImage: "arrow.triangle.2.circlepath") { model.sync() }
                .keyboardShortcut("r")
                .disabled(!model.isUnlocked)
        }
        SidebarCommands()
        CommandMenu("Item") {
            Button("Copy Username", systemImage: "person") { model.copy("username") }
                .keyboardShortcut("u", modifiers: [.command, .shift])
                .disabled(item?.text("username") == nil)
            Button("Copy Password", systemImage: "key") { model.copy("password") }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(item?.text("password") == nil)
            Button("Copy One-Time Code", systemImage: "clock") { model.copyCode() }
                .keyboardShortcut("t", modifiers: [.command, .shift])
                .disabled(item?.text("totp") == nil)
            Divider()
            Button("Edit", systemImage: "pencil") { model.editSelectedItem() }
                .keyboardShortcut("e")
                .disabled(!model.canEditSelection)
            Button("Restore", systemImage: "arrow.uturn.backward") { model.restoreSelectedItem() }
                .disabled(item?.deletedAt == nil)
            // No shortcut: Command-Delete also deletes text. The list handles the Delete key.
            Button("Delete", systemImage: "trash") { model.deleteSelectedItem() }
                .disabled(!model.canEditSelection)
        }
    }
}
