import SwiftUI

struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var message: String?
    @State private var isWorking = false
    @State private var usesTouchID = false
    @State private var isRemoving = false
    @FocusState private var isFocused: Bool
    #if os(iOS)
        @Environment(\.scenePhase) private var scenePhase
        @State private var hasAsked = false
    #endif

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.fill")
                .font(.system(size: 40))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Vault Is Locked")
                .font(.title.bold())
            SecureField("Master Password", text: $password)
                .withoutAutoFill()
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
                Button("Use \(QuickUnlock.name)", systemImage: QuickUnlock.symbol, action: unlockWithTouchID)
                    .controlSize(.large)
                    .disabled(isWorking)
            }
            Button("Forgot Password?") { isRemoving = true }
                .buttonStyle(.borderless)
                .disabled(isWorking)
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
        .alert("Remove the account from this Mac?", isPresented: $isRemoving) {
            Button("Cancel", role: .cancel) {}
            Button("Remove", role: .destructive) { run { try await model.removeLockedAccount() } }
        } message: {
            Text(
                "Then choose Sign In and Forgot Password, and enter the recovery key from your emergency kit. Changes that are not synced yet are lost."
            )
        }
        #if os(macOS)
            .onAppear {
                isFocused = true
                usesTouchID = QuickUnlock.isAvailable()
                if usesTouchID, !model.wasLocked { unlockWithTouchID() }
            }
        #else
            // The app may lock itself in the background, where it can't ask.
            .onChange(of: scenePhase, initial: true) {
                guard scenePhase == .active, !isWorking else { return }
                usesTouchID = QuickUnlock.isAvailable()
                if usesTouchID, !model.wasLocked, !hasAsked {
                    hasAsked = true
                    unlockWithTouchID()
                } else if !usesTouchID {
                    isFocused = true
                }
            }
        #endif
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
