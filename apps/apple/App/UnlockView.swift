import SwiftUI

struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var message: String?
    @State private var isWorking = false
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
        .onAppear { isFocused = true }
    }

    private func unlock() {
        guard !password.isEmpty, !isWorking else { return }
        isWorking = true
        message = nil
        Task {
            do {
                try await model.unlock(password: password)
            } catch {
                message = error.userMessage
                password = ""
                isFocused = true
            }
            isWorking = false
        }
    }
}
