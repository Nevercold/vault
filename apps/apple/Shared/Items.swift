import SwiftUI

extension Vault {
    /// The first vault gets an English name from the core library.
    var title: String {
        isHome && name == "Personal" ? String(localized: "Personal") : name
    }

    var canManage: Bool { role == .manage || role == .owner }

    /// Vaults of an organization have no owner.
    var canDelete: Bool { organizationId == nil ? role == .owner : canManage }
}

enum ItemKind: String, CaseIterable, Identifiable {
    case login
    case card
    case identity
    case note
    case sshKey = "ssh_key"
    case other

    static let creatable: [ItemKind] = [.login, .card, .identity, .note, .sshKey]

    var id: Self { self }

    var title: LocalizedStringResource {
        switch self {
        case .login: "Login"
        case .card: "Card"
        case .identity: "Identity"
        case .note: "Note"
        case .sshKey: "SSH Key"
        case .other: "Other"
        }
    }

    var newTitle: LocalizedStringResource {
        switch self {
        case .login: "New Login"
        case .card: "New Card"
        case .identity: "New Identity"
        case .note: "New Note"
        case .sshKey: "New SSH Key"
        case .other: "New Item"
        }
    }

    var pluralTitle: LocalizedStringResource {
        switch self {
        case .login: "Logins"
        case .card: "Cards"
        case .identity: "Identities"
        case .note: "Notes"
        case .sshKey: "SSH Keys"
        case .other: "Other"
        }
    }

    var symbol: String {
        switch self {
        case .login: "key"
        case .card: "creditcard"
        case .identity: "person.text.rectangle"
        case .note: "note.text"
        case .sshKey: "terminal"
        case .other: "square.grid.2x2"
        }
    }

    /// Text fields in the order in which they are shown.
    var fieldNames: [String] {
        switch self {
        case .login: ["username", "password", "totp"]
        case .card: ["cc-name", "cc-number", "cc-exp-month", "cc-exp-year", "cc-csc"]
        case .identity:
            [
                "given-name", "family-name", "organization", "email", "tel", "address-line1",
                "address-line2", "postal-code", "address-level2", "country",
            ]
        case .sshKey: ["private-key", "public-key"]
        case .note, .other: []
        }
    }
}

enum FieldName {
    static let secret: Set<String> = ["password", "totp", "cc-number", "cc-csc", "private-key"]
    static let multiline: Set<String> = ["notes", "private-key", "public-key"]

    static func label(_ name: String) -> String {
        switch name {
        case "username": String(localized: "Username")
        case "password": String(localized: "Password")
        case "totp": String(localized: "One-Time Code")
        case "notes": String(localized: "Notes")
        case "cc-name": String(localized: "Name on Card")
        case "cc-number": String(localized: "Number")
        case "cc-exp-month": String(localized: "Expiration Month")
        case "cc-exp-year": String(localized: "Expiration Year")
        case "cc-csc": String(localized: "Security Code")
        case "cc-type": String(localized: "Brand")
        case "honorific-prefix": String(localized: "Prefix")
        case "given-name": String(localized: "First Name")
        case "additional-name": String(localized: "Middle Name")
        case "family-name": String(localized: "Last Name")
        case "organization": String(localized: "Company")
        case "email": String(localized: "Email")
        case "tel": String(localized: "Phone")
        case "address-line1": String(localized: "Address")
        case "address-line2": String(localized: "Address Line 2")
        case "address-line3": String(localized: "Address Line 3")
        case "address-level1": String(localized: "State")
        case "address-level2": String(localized: "City")
        case "postal-code": String(localized: "Postal Code")
        case "country": String(localized: "Country")
        case "private-key": String(localized: "Private Key")
        case "public-key": String(localized: "Public Key")
        case "fingerprint": String(localized: "Fingerprint")
        default: name
        }
    }

    /// A name for a field that can occur several times.
    static func random(_ prefix: String) -> String {
        let id = UUID().uuidString.replacing("-", with: "").lowercased()
        return "\(prefix).\(id)"
    }
}

extension VaultItem {
    var itemKind: ItemKind { ItemKind(rawValue: kind) ?? .other }

    func text(_ name: String) -> String? {
        for field in fields where field.name == name {
            if case .text(let text) = field.value { return text }
        }
        return nil
    }

    var urls: [String] {
        fields.compactMap { if case .url(let url, _) = $0.value { url } else { nil } }
    }

    var tags: [String] {
        fields.compactMap { if case .tag(let name) = $0.value { name } else { nil } }
    }

    /// Names of the text fields: first those of the kind, then all others.
    var textNames: [String] {
        let known = itemKind.fieldNames.filter { text($0) != nil }
        let others = fields.compactMap { field -> String? in
            guard case .text = field.value, field.name != "notes", !known.contains(field.name) else {
                return nil
            }
            return field.name
        }
        return known + others
    }

    var subtitle: String {
        let candidates = [
            text("username"), text("cc-name"), text("email"), urls.first, text("organization"),
        ]
        return candidates.compactMap(\.self).first { !$0.isEmpty } ?? String(localized: itemKind.title)
    }

    func matches(_ search: String) -> Bool {
        let words = search.split(separator: " ")
        let texts = [title, text("username") ?? "", text("email") ?? ""] + urls + tags
        return words.allSatisfy { word in
            texts.contains { $0.localizedStandardContains(word) }
        }
    }
}

/// An item while it is edited.
struct ItemDraft {
    struct Url: Identifiable, Equatable {
        var id = FieldName.random("url")
        var url = ""
        var rule = UrlRule.exactHost
    }

    struct Custom: Identifiable, Equatable {
        var id = FieldName.random("custom")
        var label = ""
        var text = ""
        var hidden = false
    }

    private let original: VaultItem?
    let kind: ItemKind
    var vaultId: String
    var title = ""
    var texts: [String: String] = [:]
    var names: [String]
    var urls: [Url] = []
    var customs: [Custom] = []
    /// They can only be removed.
    var passkeys: [Field] = []
    /// Not edited here, but they have to stay.
    private var attachments: [Field] = []
    var tags = ""

    var id: String? { original?.id }

    init(kind: ItemKind, vaultId: String) {
        original = nil
        self.kind = kind
        self.vaultId = vaultId
        names = kind.fieldNames
        if kind == .login { urls = [Url()] }
    }

    init(_ item: VaultItem) {
        original = item
        kind = item.itemKind
        vaultId = item.vaultId
        title = item.title
        names = kind.fieldNames + item.textNames.filter { !item.itemKind.fieldNames.contains($0) }
        tags = item.tags.joined(separator: ", ")
        for field in item.fields {
            switch field.value {
            case .text(let text):
                texts[field.name] = text
            case .url(let url, let rule):
                urls.append(Url(id: field.name, url: url, rule: rule))
            case .custom(let label, let text, let hidden):
                customs.append(Custom(id: field.name, label: label, text: text, hidden: hidden))
            case .passkey:
                passkeys.append(field)
            case .attachment:
                attachments.append(field)
            case .tag:
                break
            }
        }
        if kind == .login && urls.isEmpty { urls = [Url()] }
    }

    /// Whether the settings for one-time codes can be used.
    var hasValidCode: Bool {
        guard let settings = texts["totp"], !settings.isEmpty else { return true }
        return (try? oneTimeCode(settings: settings, unixSeconds: 0)) != nil
    }

    var isValid: Bool {
        !title.trimmingCharacters(in: .whitespaces).isEmpty && !vaultId.isEmpty && hasValidCode
    }

    private var allFields: [Field] {
        var fields = texts.filter { !$0.value.isEmpty }.map { Field(name: $0.key, value: .text(text: $0.value)) }
        for url in urls {
            let text = url.url.trimmingCharacters(in: .whitespaces)
            if !text.isEmpty { fields.append(Field(name: url.id, value: .url(url: text, rule: url.rule))) }
        }
        for custom in customs where !custom.text.isEmpty {
            let value = FieldValue.custom(label: custom.label, text: custom.text, hidden: custom.hidden)
            fields.append(Field(name: custom.id, value: value))
        }
        let names = Set(tags.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
        for name in names where !name.isEmpty {
            fields.append(Field(name: "tag.\(name)", value: .tag(name: name)))
        }
        return fields + passkeys + attachments
    }

    /// Only what has changed, so that edits on other devices are kept.
    var changes: (fields: [Field], removed: [String]) {
        let new = allFields
        let old = original?.fields ?? []
        var changed = new.filter { !old.contains($0) }
        let title = title.trimmingCharacters(in: .whitespaces)
        if title != original?.title { changed.append(Field(name: "title", value: .text(text: title))) }
        if original == nil { changed.append(Field(name: "type", value: .text(text: kind.rawValue))) }
        let names = Set(new.map(\.name))
        return (changed, old.map(\.name).filter { !names.contains($0) })
    }
}
