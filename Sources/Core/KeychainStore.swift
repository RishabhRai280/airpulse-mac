import Foundation
import Security

struct RouterCredentials: Sendable, Equatable {
    let routerHost: String
    let username: String
    let password: String
}

enum DNSProviderType: String, Codable, CaseIterable, Identifiable, Sendable {
    case nextdns = "NextDNS"
    case adguardHome = "AdGuard Home"

    var id: String { rawValue }
}

struct DNSProviderCredentials: Sendable, Equatable {
    let provider: DNSProviderType
    let endpointOrProfile: String // NextDNS Profile ID or AdGuard Home base URL
    let username: String          // Empty for NextDNS, Basic Auth username for AdGuard Home
    let secret: String            // NextDNS API Key or AdGuard Home password
}

enum KeychainError: LocalizedError {
    case unexpectedStatus(OSStatus)
    case encodingFailed

    var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain error: \(message)"
            }
            return "Keychain error (code \(status))"
        case .encodingFailed:
            return "Could not encode credentials for Keychain storage."
        }
    }
}

enum KeychainStore {
    private static let service = "local.homewifi.router"
    private static let dnsService = "local.homewifi.dns"

    static func save(_ credentials: RouterCredentials) throws {
        guard let passwordData = credentials.password.data(using: .utf8) else {
            throw KeychainError.encodingFailed
        }
        let accountKey = "\(credentials.routerHost)|\(credentials.username)"

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]

        // Remove any prior entry so only one active router login is stored cleanly
        SecItemDelete(query as CFDictionary)

        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey,
            kSecAttrLabel as String: "Home Wi-Fi Router (\(credentials.routerHost))",
            kSecValueData as String: passwordData,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    static func load() -> RouterCredentials? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let dict = item as? [String: Any],
              let accountKey = dict[kSecAttrAccount as String] as? String,
              let data = dict[kSecReturnData as String] as? Data ?? dict[kSecValueData as String] as? Data,
              let password = String(data: data, encoding: .utf8) else {
            return nil
        }

        let parts = accountKey.split(separator: "|", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return nil }
        return RouterCredentials(routerHost: parts[0], username: parts[1], password: password)
    }

    static func delete() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - DNS Protection Credentials (NextDNS / AdGuard Home)

    static func saveDNS(_ creds: DNSProviderCredentials) throws {
        guard let secretData = creds.secret.data(using: .utf8) else {
            throw KeychainError.encodingFailed
        }
        let accountKey = "\(creds.provider.rawValue)|\(creds.endpointOrProfile)|\(creds.username)"

        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dnsService
        ]
        SecItemDelete(deleteQuery as CFDictionary)

        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dnsService,
            kSecAttrAccount as String: accountKey,
            kSecAttrLabel as String: "Home Wi-Fi DNS Protection (\(creds.provider.rawValue))",
            kSecValueData as String: secretData,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    static func loadDNS() -> DNSProviderCredentials? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dnsService,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let dict = item as? [String: Any],
              let accountKey = dict[kSecAttrAccount as String] as? String,
              let data = dict[kSecReturnData as String] as? Data ?? dict[kSecValueData as String] as? Data,
              let secret = String(data: data, encoding: .utf8) else {
            return nil
        }

        let parts = accountKey.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        guard parts.count >= 3, let provider = DNSProviderType(rawValue: parts[0]) else { return nil }
        return DNSProviderCredentials(
            provider: provider,
            endpointOrProfile: parts[1],
            username: parts[2],
            secret: secret
        )
    }

    static func deleteDNS() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dnsService
        ]
        SecItemDelete(query as CFDictionary)
    }
}
