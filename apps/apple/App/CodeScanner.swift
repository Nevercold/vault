import SwiftUI
import Vision

#if os(macOS)
    import ScreenCaptureKit
#else
    import AVFoundation
    import VisionKit
#endif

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

    #if os(macOS)
        /// Lets the user pick a window or a screen. The system shows the picker,
        /// so the app sees nothing else and needs no permission to record the
        /// screen.
        @MainActor
        static func scanScreen() async throws -> String {
            try await settings(in: ScreenPicker().pick())
        }
    #else
        static func scan(_ picture: Data?) async throws -> String {
            guard let image = picture.flatMap(UIImage.init(data:))?.cgImage else { throw Failure.noCode }
            return try await settings(in: image)
        }
    #endif

    @MainActor
    static func scanClipboard() async throws -> String {
        #if os(macOS)
            let image = NSImage(pasteboard: .general)?.cgImage(forProposedRect: nil, context: nil, hints: nil)
        #else
            let image = UIPasteboard.general.image?.cgImage
        #endif
        guard let image else { throw Failure.noImage }
        return try await settings(in: image)
    }

    static func isSettings(_ code: String) -> Bool {
        code.lowercased().hasPrefix("otpauth://") && (try? oneTimeCode(settings: code, unixSeconds: 0)) != nil
    }

    private static func settings(in image: CGImage) async throws -> String {
        var request = DetectBarcodesRequest()
        request.symbologies = [.qr]
        let codes = try await request.perform(on: image).compactMap(\.payloadString)
        guard let settings = codes.first(where: isSettings) else { throw Failure.noCode }
        return settings
    }
}

#if os(macOS)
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
#else
    /// Shows the camera until it sees a QR code that can be used.
    struct CameraScanner: View {
        let title: LocalizedStringKey
        /// Returns false for other codes.
        let use: (String) -> Bool

        @Environment(\.dismiss) private var dismiss
        @Environment(\.openURL) private var openURL
        @State private var isAllowed: Bool?

        var body: some View {
            NavigationStack {
                Group {
                    if !DataScannerViewController.isSupported {
                        ContentUnavailableView("No Camera", systemImage: "camera")
                    } else if isAllowed == true {
                        Camera { if use($0) { dismiss() } }
                            .ignoresSafeArea()
                    } else if isAllowed == false {
                        ContentUnavailableView {
                            Label("Vault Can’t Use the Camera", systemImage: "camera")
                        } description: {
                            Text("Allow access to the camera in Settings to scan QR codes.")
                        } actions: {
                            Button("Open Settings") {
                                if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                            }
                        }
                    }
                }
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", role: .cancel) { dismiss() }
                    }
                }
            }
            .task { isAllowed = await AVCaptureDevice.requestAccess(for: .video) }
        }
    }

    private struct Camera: UIViewControllerRepresentable {
        let found: (String) -> Void

        func makeCoordinator() -> Coordinator { Coordinator(found: found) }

        func makeUIViewController(context: Context) -> DataScannerViewController {
            let scanner = DataScannerViewController(
                recognizedDataTypes: [.barcode(symbologies: [.qr])], isHighlightingEnabled: true
            )
            scanner.delegate = context.coordinator
            try? scanner.startScanning()
            return scanner
        }

        func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}

        static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
            scanner.stopScanning()
        }

        @MainActor
        final class Coordinator: DataScannerViewControllerDelegate {
            let found: (String) -> Void

            init(found: @escaping (String) -> Void) {
                self.found = found
            }

            func dataScanner(
                _ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]
            ) {
                for case .barcode(let code) in items {
                    if let text = code.payloadStringValue { found(text) }
                }
            }
        }
    }
#endif
