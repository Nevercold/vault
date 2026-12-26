import Foundation

extension Error {
    var userMessage: String {
        guard let error = self as? VaultError else { return localizedDescription }
        return switch error {
        case .Offline:
            String(localized: "The server can’t be reached. Check the address and your connection.")
        case .UnexpectedResponse:
            String(localized: "The server doesn’t support this. It may need an update, or the address is wrong.")
        case .InsecureServer:
            String(localized: "Enter an address that starts with https://.")
        case .WrongPassword:
            String(localized: "The password or key is incorrect.")
        case .WeakPassword:
            String(localized: "This password is easy to guess. Use at least 12 characters, or several random words.")
        case .InvalidKey:
            String(localized: "This key contains a typo. Compare it with your emergency kit.")
        case .SignedOut:
            String(localized: "Your session has ended. Sign in again to sync.")
        case .DeviceRemoved:
            String(localized: "This Mac was removed from the account.")
        case .IdentityReplaced:
            String(
                localized:
                    "Your keys were replaced on another device. Remove the account from this Mac in the settings, then sign in again."
            )
        case .KeysReplaced:
            String(
                localized:
                    "Your keys were replaced on another device. Remove the account from this Mac in the settings, then set it up with that device."
            )
        case .KeyServerLogin:
            String(localized: "Your login has expired. Try again.")
        case .NoKeyServer:
            String(
                localized:
                    "For this organization, you need an account first. Create one, then open the invitation in the settings."
            )
        case .EmailTaken:
            String(localized: "There is already an account with this email address.")
        case .RegistrationClosed:
            String(localized: "This server needs a valid invitation code for new accounts.")
        case .TooManyRequests:
            String(localized: "There were too many attempts. Wait a few minutes and try again.")
        case .StorageFull:
            String(localized: "The storage on the server is full. Delete attachments you no longer need.")
        case .NotFound:
            String(localized: "Nothing was found.")
        case .OtherVersion:
            String(
                localized:
                    "The keys of this account have a format that this version doesn’t know. Update the app. If that doesn’t help, the account is too old, and you need a new one."
            )
        case .InvalidLink:
            String(localized: "This link is not complete. Copy the whole invitation link.")
        case .OtherServer:
            String(localized: "This invitation is for an account on another server.")
        case .LoginRequired:
            String(localized: "Log in to the organization first. You find this in the settings.")
        case .OtherInvitation:
            String(localized: "This person is already a member. Decline the request and invite them again from the list of members.")
        case .MissingLogin:
            String(localized: "This person has not logged in at the identity provider.")
        case .UnknownProvider:
            String(localized: "The person who runs the server has to allow this identity provider first.")
        case .LoginFailed(let message):
            String(localized: "The login did not work: \(message)")
        case .NotPermitted:
            String(localized: "Your role doesn’t allow this change.")
        case .OwnsOrganization:
            String(
                localized:
                    "You are an owner of an organization. Delete it, or let another owner change your role first."
            )
        case .UnverifiedContact:
            String(localized: "Add this person as a contact first.")
        case .ChangedIdentity:
            String(localized: "The identity of this person has changed. Compare fingerprints with them again.")
        case .Tampered:
            String(localized: "The server shows a different history than this Mac knows. Contact the person who runs the server.")
        case .UnreadableFile:
            String(localized: "This file can’t be read. Use a Bitwarden export without encryption or a CSV file.")
        case .EncryptedFile:
            String(localized: "This file is encrypted. Export it without encryption.")
        case .TooLarge:
            String(localized: "This is too large. Files can have up to 100 MB.")
        case .Other(let message):
            message
        }
    }
}
