import SwiftUI

struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var message: String?
    @State private var isWorking = false
    @State private var usesTouchID = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.fill")
                .font(.system(size: 40))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Vault Is Locked")
                .font(.title.bold())
            SecureField("Master Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .focused($isFocused)
                .onSubmit(unlock)
                .frame(width: 280)
            Button(action: unlock) {
                Text("Unlock").frame(width: 120)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(password.isEmpty || isWorking)
            if usesTouchID {
                Button("Use Touch ID", systemImage: "touchid", action: unlockWithTouchID)
                    .controlSize(.large)
                    .disabled(isWorking)
            }
            // Reserves the space, so that nothing moves.
            ZStack {
                ProgressView()
                    .controlSize(.small)
                    .opacity(isWorking ? 1 : 0)
                if let message { ErrorLabel(message) }
            }
            .frame(minHeight: 32)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle("Locked")
        .onAppear {
            isFocused = true
            usesTouchID = QuickUnlock.isAvailable()
            if usesTouchID, !model.wasLocked { unlockWithTouchID() }
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        run { try await model.unlock(password: password) }
    }

    private func unlockWithTouchID() {
        run { try await model.unlockWithTouchID() }
    }

    private func run(_ work: @escaping () async throws -> Void) {
        guard !isWorking else { return }
        isWorking = true
        message = nil
        Task {
            do {
                try await work()
            } catch {
                if !(error is CancellationError) { message = error.userMessage }
                password = ""
                usesTouchID = QuickUnlock.isAvailable()
                isFocused = true
            }
            isWorking = false
        }
    }
}
