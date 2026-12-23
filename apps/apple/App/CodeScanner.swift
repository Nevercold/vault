import AppKit
import ScreenCaptureKit
import Vision

/// Finds the QR code a website shows for one-time codes.
enum CodeScanner {
    enum Failure: LocalizedError {
        case noCode
        case noImage

        var errorDescription: String? {
            switch self {
            case .noCode: String(localized: "There is no QR code for one-time codes in this picture.")
            case .noImage: String(localized: "There is no picture on the clipboard.")
            }
        }
    }

    /// Lets the user pick a window or a screen. The system shows the picker, so
    /// the app sees nothing else and needs no permission to record the screen.
    @MainActor
    static func scanScreen() async throws -> String {
        try await settings(in: ScreenPicker().pick())
    }

    @MainActor
    static func scanClipboard() async throws -> String {
        let image = NSImage(pasteboard: .general)
        guard let image = image?.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
            throw Failure.noImage
        }
        return try await settings(in: image)
    }

    private static func settings(in image: CGImage) async throws -> String {
        var request = DetectBarcodesRequest()
        request.symbologies = [.qr]
        let codes = try await request.perform(on: image).compactMap(\.payloadString)
        let settings = codes.first { code in
            code.lowercased().hasPrefix("otpauth://") && (try? oneTimeCode(settings: code, unixSeconds: 0)) != nil
        }
        guard let settings else { throw Failure.noCode }
        return settings
    }
}

@MainActor
private final class ScreenPicker: NSObject, SCContentSharingPickerObserver {
    private var continuation: CheckedContinuation<CGImage, any Error>?

    func pick() async throws -> CGImage {
        let picker = SCContentSharingPicker.shared
        var configuration = SCContentSharingPickerConfiguration()
        configuration.allowedPickerModes = [.singleWindow, .singleDisplay]
        picker.defaultConfiguration = configuration
        picker.add(self)
        picker.isActive = true
        defer {
            picker.remove(self)
            picker.isActive = false
        }
        return try await withCheckedThrowingContinuation {
            continuation = $0
            picker.present()
        }
    }

    private func finish(_ result: Result<CGImage, any Error>) {
        continuation?.resume(with: result)
        continuation = nil
    }

    nonisolated func contentSharingPicker(
        _ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter, for stream: SCStream?
    ) {
        let configuration = SCStreamConfiguration()
        configuration.width = Int(filter.contentRect.width * CGFloat(filter.pointPixelScale))
        configuration.height = Int(filter.contentRect.height * CGFloat(filter.pointPixelScale))
        configuration.showsCursor = false
        SCScreenshotManager.captureImage(contentFilter: filter, configuration: configuration) { image, error in
            let result: Result<CGImage, any Error> =
                if let image { .success(image) } else { .failure(error ?? CodeScanner.Failure.noCode) }
            Task { @MainActor in self.finish(result) }
        }
    }

    nonisolated func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
        Task { @MainActor in self.finish(.failure(CancellationError())) }
    }

    nonisolated func contentSharingPickerStartDidFailWithError(_ error: any Error) {
        Task { @MainActor in self.finish(.failure(error)) }
    }
}
