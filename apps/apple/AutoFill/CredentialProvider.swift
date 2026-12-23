import AuthenticationServices
import SwiftUI

/// Fills logins, one-time codes and passkeys into other apps. It has no network
/// access. The only things it stores are new passkeys and passwords, which the
/// app then takes over.
final class CredentialProvider: ASCredentialProviderViewController {
    private let model = FillModel()

    #if os(macOS)
        override func loadView() {
            model.finish = { [weak self] in self?.finish($0) }
            view = NSHostingView(rootView: FillView().environment(model))
            preferredContentSize = NSSize(width: 420, height: 460)
        }
    #else
        override func viewDidLoad() {
            super.viewDidLoad()
            model.finish = { [weak self] in self?.finish($0) }
            let content = UIHostingController(rootView: FillView().environment(model))
            addChild(content)
            content.view.frame = view.bounds
            content.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            view.addSubview(content.view)
            content.didMove(toParent: self)
        }

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            model.isVisible = true
        }

        override func viewDidDisappear(_ animated: Bool) {
            super.viewDidDisappear(animated)
            model.isVisible = false
        }
    #endif

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.start(.password, for: serviceIdentifiers.map(\.identifier))
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let request = PasskeyRequest(
            relyingParty: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowed: requestParameters.allowedCredentials
        )
        model.start(.passkey(request), for: serviceIdentifiers.map(\.identifier))
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.start(.oneTimeCode, for: serviceIdentifiers.map(\.identifier))
    }

    /// Nothing is filled in without the user.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        let identity = credentialRequest.credentialIdentity
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
            let passkey = identity as? ASPasskeyCredentialIdentity
        {
            let request = PasskeyRequest(
                relyingParty: passkey.relyingPartyIdentifier,
                clientDataHash: request.clientDataHash,
                chosen: passkey.credentialID
            )
            model.start(.passkey(request), for: [passkey.relyingPartyIdentifier])
            return
        }
        let kind: FillModel.Kind = credentialRequest.type == .oneTimeCode ? .oneTimeCode : .password
        model.start(kind, for: [identity.serviceIdentifier.identifier], record: identity.recordIdentifier)
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
            request.supportedAlgorithms.contains(.ES256)
        else {
            cancel(.failed)
            return
        }
        let registration = PasskeyRegistrationRequest(
            relyingParty: identity.relyingPartyIdentifier,
            userName: identity.userName,
            userHandle: identity.userHandle,
            clientDataHash: request.clientDataHash,
            excluded: request.excludedCredentials?.map(\.credentialID) ?? []
        )
        model.start(.registration(registration), for: [identity.relyingPartyIdentifier])
    }

    #if os(iOS)
        /// Works without unlocking, because nothing is read or stored. The system
        /// asks to save the password when it is used.
        @available(iOS 26.2, *)
        override func performWithoutUserInteraction(generatePasswordsRequest request: ASGeneratePasswordsRequest) {
            let rules = [
                request.passwordFieldPasswordRules, request.confirmPasswordFieldPasswordRules,
                request.passwordRulesFromQuirks,
            ]
            guard let passwords = try? suggestPasswords(rules: rules.lazy.compactMap(\.self).first { !$0.isEmpty } ?? "")
            else {
                cancel(.failed)
                return
            }
            var results = [ASGeneratedPassword(kind: .strong, value: passwords.strong)]
            if let password = passwords.alphanumeric {
                results.append(ASGeneratedPassword(kind: .alphanumeric, value: password))
            }
            if let password = passwords.passphrase {
                results.append(ASGeneratedPassword(kind: .passphrase, value: password))
            }
            extensionContext.completeGeneratePasswordRequest(results: results)
        }

        /// The vault is locked, so this always needs the user. That includes a
        /// suggested password in a form that was not sent yet, because it would
        /// be lost if the form never reports back.
        @available(iOS 26.2, *)
        override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
            cancel(.userInteractionRequired)
        }

        @available(iOS 26.2, *)
        override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
            let service = savePasswordRequest.serviceIdentifier
            let credential = savePasswordRequest.credential
            guard !credential.password.isEmpty else {
                cancel(.failed)
                return
            }
            // Apps without a website have an ID instead of an address.
            let url = service.type == .app ? "" : Self.origin(of: service.identifier)
            let name = service.displayName ?? service.identifier
            let login = EnteredLogin(
                title: savePasswordRequest.title.flatMap { $0.isEmpty ? nil : $0 } ?? name,
                url: url, userName: credential.user, password: credential.password
            )
            model.start(.saving(login), for: url.isEmpty ? [] : [url])
        }

        /// The rest of an address can contain secrets.
        private static func origin(of address: String) -> String {
            guard var parts = URLComponents(string: address), parts.host != nil else { return address }
            parts.user = nil
            parts.password = nil
            parts.path = ""
            parts.query = nil
            parts.fragment = nil
            return parts.string ?? address
        }
    #endif

    private func finish(_ result: FillModel.Result) {
        switch result {
        case .password(let user, let password):
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
        case .oneTimeCode(let code):
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
        case .passkey(let request, let id, let assertion):
            extensionContext.completeAssertionRequest(
                using: ASPasskeyAssertionCredential(
                    userHandle: assertion.userHandle,
                    relyingParty: request.relyingParty,
                    signature: assertion.signature,
                    clientDataHash: request.clientDataHash,
                    authenticatorData: assertion.authenticatorData,
                    credentialID: id
                )
            )
        case .registration(let request, let passkey):
            extensionContext.completeRegistrationRequest(
                using: ASPasskeyRegistrationCredential(
                    relyingParty: request.relyingParty,
                    clientDataHash: request.clientDataHash,
                    credentialID: passkey.credentialId,
                    attestationObject: passkey.attestationObject
                )
            )
        case .saved:
            #if os(iOS)
                if #available(iOS 26.2, *) { extensionContext.completeSavePasswordRequest() }
            #endif
        case .alreadyRegistered:
            cancel(.matchedExcludedCredential)
        case .cancelled:
            cancel(.userCanceled)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }
}
