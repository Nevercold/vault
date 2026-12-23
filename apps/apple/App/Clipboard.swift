import AppKit

@MainActor
enum Clipboard {
    private static let lifetime = Duration.seconds(90)

    /// Copies a secret. It stays on this Mac, clipboard managers are asked to
    /// ignore it, and it is removed again unless something else was copied.
    static func copy(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.setString(text, forType: .string)
        pasteboard.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let change = pasteboard.changeCount
        Task {
            try? await Task.sleep(for: lifetime)
            if pasteboard.changeCount == change { pasteboard.clearContents() }
        }
    }
}
