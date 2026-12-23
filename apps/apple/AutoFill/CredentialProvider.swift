import AuthenticationServices
import SwiftUI

/// Fills logins and one-time codes into other apps. It has no network access
/// and only reads what the app has stored.
final class CredentialProvider: ASCredentialProviderViewController {
    private let model = FillModel()

    override func loadView() {
        model.finish = { [weak self] in self?.finish($0) }
        view = NSHostingView(rootView: FillView().environment(model))
        preferredContentSize = NSSize(width: 420, height: 460)
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.start(.password, for: serviceIdentifiers.map(\.identifier))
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
        let kind: FillModel.Kind = credentialRequest.type == .oneTimeCode ? .oneTimeCode : .password
        model.start(kind, for: [identity.serviceIdentifier.identifier], record: identity.recordIdentifier)
    }

    private func finish(_ result: FillModel.Result) {
        switch result {
        case .password(let user, let password):
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
        case .oneTimeCode(let code):
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
        case .cancelled:
            cancel(.userCanceled)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }
}
