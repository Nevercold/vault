import AuthenticationServices

/// Tells the system for which websites there are logins, so that it can suggest
/// them. It learns user names and addresses, but no passwords.
enum AutoFillIdentity {
    static func update(with items: [VaultItem]) async {
        guard Storage.group != nil else { return }
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        try? await store.replaceCredentialIdentities(items.flatMap(identities))
    }

    static func add(_ passkey: Passkey) async {
        try? await ASCredentialIdentityStore.shared.saveCredentialIdentities([identity(of: passkey, record: nil)])
    }

    /// Doesn't wait, because the system may never answer while AutoFill is off.
    static func removeAll() {
        guard Storage.group != nil else { return }
        Task {
            let store = ASCredentialIdentityStore.shared
            guard await store.state().isEnabled else { return }
            try? await store.removeAllCredentialIdentities()
        }
    }

    static func recordIdentifier(of item: VaultItem) -> String {
        "\(item.vaultId)/\(item.id)"
    }

    private static func identity(of passkey: Passkey, record: String?) -> ASPasskeyCredentialIdentity {
        ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: passkey.relyingParty, userName: passkey.userName,
            credentialID: passkey.id, userHandle: passkey.userHandle, recordIdentifier: record
        )
    }

    private static func identities(of item: VaultItem) -> [any ASCredentialIdentity] {
        guard item.deletedAt == nil else { return [] }
        let record = recordIdentifier(of: item)
        let passkeys = item.passkeys.map { identity(of: $0, record: record) }
        guard item.itemKind == .login else { return passkeys }
        let user = item.text("username") ?? ""
        return passkeys + item.fields.flatMap { field -> [any ASCredentialIdentity] in
            guard case .url(let url, let rule) = field.value, let service = service(url, rule) else { return [] }
            var identities: [any ASCredentialIdentity] = []
            if item.text("password") != nil {
                identities.append(
                    ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: record)
                )
            }
            if item.text("totp") != nil {
                let label = user.isEmpty ? item.title : user
                identities.append(
                    ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: label, recordIdentifier: record)
                )
            }
            return identities
        }
    }

    private static func service(_ text: String, _ rule: UrlRule) -> ASCredentialServiceIdentifier? {
        let text = text.contains("://") ? text : "https://\(text)"
        guard let host = URL(string: text)?.host() else { return nil }
        return switch rule {
        case .exactHost: ASCredentialServiceIdentifier(identifier: text, type: .URL)
        case .domain: ASCredentialServiceIdentifier(identifier: host, type: .domain)
        case .regex: nil
        }
    }
}
