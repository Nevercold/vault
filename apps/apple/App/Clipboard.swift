import SwiftUI
import UniformTypeIdentifiers

@MainActor
enum Clipboard {
    private static let lifetime = 90.0

    /// Copies a secret. It stays on this device, clipboard managers are asked to
    /// ignore it, and it is removed again unless something else was copied.
    static func copy(_ text: String) {
        #if os(macOS)
            let pasteboard = NSPasteboard.general
            pasteboard.prepareForNewContents(with: .currentHostOnly)
            pasteboard.setString(text, forType: .string)
            pasteboard.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
            let change = pasteboard.changeCount
            Task {
                try? await Task.sleep(for: .seconds(lifetime))
                if pasteboard.changeCount == change { pasteboard.clearContents() }
            }
        #else
            UIPasteboard.general.setItems(
                [[UTType.utf8PlainText.identifier: text]],
                options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(lifetime)]
            )
        #endif
    }
}
