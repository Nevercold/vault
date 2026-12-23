import CoreImage.CIFilterBuiltins
import SwiftUI

/// What a new device needs to find the one that is signed in. The QR code saves
/// typing. The user still compares the check number on both devices.
struct PairingCode: Equatable {
    private static let prefix = "vault-device:"

    let server: String
    let code: String

    init(server: String, code: String) {
        self.server = server
        self.code = code
    }

    init?(_ text: String) {
        guard text.hasPrefix(Self.prefix) else { return nil }
        let parts = text.dropFirst(Self.prefix.count).split(separator: "@", maxSplits: 1)
        guard parts.count == 2, let host = URL(string: String(parts[1]))?.host(), !host.isEmpty else { return nil }
        (code, server) = (String(parts[0]), String(parts[1]))
    }

    var text: String { "\(Self.prefix)\(code)@\(server)" }

    var image: CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        guard let output = filter.outputImage else { return nil }
        return CIContext().createCGImage(output, from: output.extent)
    }
}

struct PairingCodeView: View {
    let code: PairingCode

    var body: some View {
        if let image = code.image {
            Image(decorative: image, scale: 1)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(width: 180, height: 180)
                .padding(12)
                // Cameras need dark modules on a light background.
                .background(.white, in: .rect(cornerRadius: 8))
                .frame(maxWidth: .infinity)
                .accessibilityElement()
                .accessibilityLabel("QR code for the new device")
        }
    }
}
