import SwiftUI

#if os(macOS)
    typealias SystemApplication = NSApplication
#else
    typealias SystemApplication = UIApplication
#endif

/// What people type into a field that is not normal text.
enum LiteralInput {
    case address
    case email
    case key
    case text
}

/// A button of a toolbar that shows the progress in place of its title. Next to
/// the button, toolbars leave too little room for it.
struct SubmitButton: View {
    private let title: LocalizedStringKey
    private let isWorking: Bool
    private let action: () -> Void

    init(_ title: LocalizedStringKey, isWorking: Bool, action: @escaping () -> Void) {
        (self.title, self.isWorking, self.action) = (title, isWorking, action)
    }

    var body: some View {
        Button(action: action) {
            Text(title)
                .opacity(isWorking ? 0 : 1)
                .overlay {
                    if isWorking { ProgressView().controlSize(.small).fixedSize() }
                }
        }
        .accessibilityLabel(Text(title))
    }
}

extension View {
    /// Sheets have a fixed size on the Mac and fill the width everywhere else.
    func sheetSize(width: CGFloat, height: CGFloat? = nil) -> some View {
        #if os(macOS)
            frame(width: width, height: height)
        #else
            self
        #endif
    }

    /// Makes a form as high as its contents. On other devices than the Mac it
    /// has to scroll above the keyboard.
    func fitsContents() -> some View {
        #if os(macOS)
            fixedSize(horizontal: false, vertical: true)
        #else
            self
        #endif
    }

    /// Text fields only show their label on the Mac.
    @ViewBuilder
    func fieldLabel(_ title: LocalizedStringKey) -> some View {
        #if os(macOS)
            self
        #else
            LabeledContent(title) { multilineTextAlignment(.trailing) }
        #endif
    }

    func fieldLabel(verbatim title: String) -> some View {
        #if os(macOS)
            self
        #else
            LabeledContent(title) { multilineTextAlignment(.trailing) }
        #endif
    }

    @ViewBuilder
    func literalInput(_ kind: LiteralInput) -> some View {
        #if os(macOS)
            self
        #else
            let field = autocorrectionDisabled().textInputAutocapitalization(.never)
            switch kind {
            case .address: field.keyboardType(.URL)
            case .email: field.keyboardType(.emailAddress)
            case .key: field.keyboardType(.asciiCapable)
            case .text: self
            }
        #endif
    }

    /// Other password managers would offer their own passwords for these fields
    /// and to save what is entered. iOS has no way to turn that off, but it does
    /// not do it for fields with this content type.
    func withoutAutoFill() -> some View {
        #if os(macOS)
            self
        #else
            textContentType(.oneTimeCode)
        #endif
    }

    /// For keys and passwords. In a language with hyphenation, a line break
    /// would add a hyphen that does not belong to the text.
    func withoutHyphens() -> some View {
        typesettingLanguage(.init(identifier: "zxx"))
    }

    /// For sheets and forms, where a large title takes too much room.
    func inlineTitle() -> some View {
        #if os(macOS)
            self
        #else
            navigationBarTitleDisplayMode(.inline)
        #endif
    }

    /// Icons next to a value need more room for a finger than for a pointer.
    func iconTarget() -> some View {
        #if os(macOS)
            frame(width: 20, height: 20)
        #else
            frame(width: 36, height: 36).contentShape(.rect)
        #endif
    }

    /// Without a style, a tap on a row of a list presses all its buttons.
    @ViewBuilder
    func buttonsInRow() -> some View {
        #if os(macOS)
            self
        #else
            buttonStyle(.borderless)
        #endif
    }
}
