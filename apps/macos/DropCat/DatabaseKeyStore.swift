import Foundation
import Security

enum DatabaseKeyStoreError: Error, Equatable {
    case invalidKeyLength(expected: Int, found: Int)
    case keychain(OSStatus, String)
}

/// 数据库密钥的平台安全存储边界。密钥为 32 字节原始随机值，只用于 SQLCipher，
/// 绝不以明文写入 SQLite、日志或网络请求，也不与设备身份私钥混用。
protocol DatabaseKeyStore: Sendable {
    /// 返回 32 字节密钥；未保存时返回 `nil`。
    func loadKey() throws -> Data?
    func saveKey(_ key: Data) throws
    func deleteKey() throws
}

enum DatabaseKeyMaterial {
    static let length = 32

    static func generate() -> Data {
        var bytes = [UInt8](repeating: 0, count: length)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "无法从系统随机源生成数据库密钥")
        return Data(bytes)
    }

    static func validate(_ key: Data) throws {
        guard key.count == length else {
            throw DatabaseKeyStoreError.invalidKeyLength(expected: length, found: key.count)
        }
    }
}

/// macOS Keychain generic password 实现；`ThisDeviceOnly` 保证密钥随设备绑定，
/// 不进入 iCloud Keychain 或可迁移备份。
final class KeychainDatabaseKeyStore: DatabaseKeyStore, @unchecked Sendable {
    static let defaultService = "com.dropcat.desktop.history"
    static let defaultAccount = "database-key.v1"

    private let service: String
    private let account: String
    private let lock = NSLock()

    init(
        service: String = KeychainDatabaseKeyStore.defaultService,
        account: String = KeychainDatabaseKeyStore.defaultAccount
    ) {
        self.service = service
        self.account = account
    }

    func loadKey() throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw DatabaseKeyStoreError.keychain(status, "无法从钥匙串读取数据库密钥")
        }
        return data
    }

    func saveKey(_ key: Data) throws {
        try DatabaseKeyMaterial.validate(key)
        lock.lock()
        defer { lock.unlock() }
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = key
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }
        guard addStatus == errSecDuplicateItem else {
            throw DatabaseKeyStoreError.keychain(addStatus, "无法将数据库密钥写入钥匙串")
        }
        let attributes: [String: Any] = [
            kSecValueData as String: key,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        guard updateStatus == errSecSuccess else {
            throw DatabaseKeyStoreError.keychain(updateStatus, "无法更新钥匙串中的数据库密钥")
        }
    }

    func deleteKey() throws {
        lock.lock()
        defer { lock.unlock() }
        let status = SecItemDelete(baseQuery as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw DatabaseKeyStoreError.keychain(status, "无法删除钥匙串中的数据库密钥")
        }
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }
}

/// 内存替身：仅用于测试与 SwiftUI 预览，不提供持久化或设备绑定。
final class InMemoryDatabaseKeyStore: DatabaseKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storedKey: Data?

    init(initialKey: Data? = nil) {
        self.storedKey = initialKey
    }

    func loadKey() throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return storedKey
    }

    func saveKey(_ key: Data) throws {
        try DatabaseKeyMaterial.validate(key)
        lock.lock()
        defer { lock.unlock() }
        storedKey = key
    }

    func deleteKey() throws {
        lock.lock()
        defer { lock.unlock() }
        storedKey = nil
    }

    var keyForTesting: Data? {
        lock.lock()
        defer { lock.unlock() }
        return storedKey
    }
}

/// 隔离开发目录专用的文件密钥存储（0600），仅在显式指定 `DROPCAT_DATA_DIR` 时启用，
/// 避免开发/验证实例读写生产钥匙串。
final class FileDatabaseKeyStore: DatabaseKeyStore, @unchecked Sendable {
    private let fileURL: URL
    private let lock = NSLock()

    init(fileURL: URL) {
        self.fileURL = fileURL
    }

    func loadKey() throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return nil
        }
        return try Data(contentsOf: fileURL)
    }

    func saveKey(_ key: Data) throws {
        try DatabaseKeyMaterial.validate(key)
        lock.lock()
        defer { lock.unlock() }
        try FileManager.default.createDirectory(
            at: fileURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try key.write(to: fileURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }

    func deleteKey() throws {
        lock.lock()
        defer { lock.unlock() }
        if FileManager.default.fileExists(atPath: fileURL.path) {
            try FileManager.default.removeItem(at: fileURL)
        }
    }
}
