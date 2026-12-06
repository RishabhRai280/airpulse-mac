import Combine
import SwiftUI

private final class LoginFormState: ObservableObject {
    @Published var host: String
    @Published var username: String
    @Published var password: String = ""
    @Published var saveInKeychain: Bool = true
    @Published var isConnecting: Bool = false

    init(host: String, username: String) {
        self.host = host
        self.username = username
    }
}

struct LoginSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var appState: AppState
    @StateObject private var form: LoginFormState

    init(appState: AppState) {
        self.appState = appState
        _form = StateObject(wrappedValue: LoginFormState(host: appState.savedHost, username: appState.savedUsername))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "wifi.router.fill")
                    .font(.system(size: 30))
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Connect to Your Home Router")
                        .font(.title3.weight(.semibold))
                    Text("Nokia GPON Router Dashboard")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }

            Text("Your login stays on this Mac in Apple's encrypted Keychain and is sent only to your own router on your local network.")
                .font(.callout)
                .foregroundStyle(.secondary)

            Form {
                TextField("Router IP Address", text: $form.host, prompt: Text("192.168.1.254"))
                TextField("Admin Username", text: $form.username, prompt: Text("Router admin username"))
                SecureField("Admin Password", text: $form.password, prompt: Text("Router admin password"))
                Toggle("Save securely in macOS Keychain", isOn: $form.saveInKeychain)
            }
            .formStyle(.grouped)

            if let err = appState.errorBanner, !err.isEmpty {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
            }

            HStack {
                Button("Universal Mac Mode") {
                    appState.showLoginSheet = false
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if form.isConnecting {
                    ProgressView()
                        .controlSize(.small)
                        .padding(.trailing, 6)
                }

                Button("Connect Router") {
                    Task {
                        form.isConnecting = true
                        await appState.login(
                            host: form.host,
                            username: form.username,
                            password: form.password,
                            saveInKeychain: form.saveInKeychain
                        )
                        form.isConnecting = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(
                    form.isConnecting
                    || form.host.trimmingCharacters(in: .whitespaces).isEmpty
                    || form.username.trimmingCharacters(in: .whitespaces).isEmpty
                    || form.password.isEmpty
                )
            }
        }
        .padding(20)
        .frame(width: 440)
    }
}
