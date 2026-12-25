import CryptoKit
import Foundation
import Security

/// 标记长期私钥的实际存储保护级别，不将软件 Keychain 伪装成硬件隔离。
enum IdentityProtectionLevel: Equatable {
    case secureEnclave
    case softwareKeychain
}

struct LocalDeviceIdentity: Equatable {
    /// 规范化 X.509 SPKI DER 公钥的完整 SHA-256 十六进制指纹（64 字符）。
    let deviceId: String
    /// 91 字节 P-256 X.509 SPKI DER 规范公钥编码，非私钥材料。
    let spkiPublicKey: Data
    let protectionLevel: IdentityProtectionLevel
}

enum LocalIdentityState: Equatable {
    case loading
    case ready(LocalDeviceIdentity)
    /// 检测到已有设备身份记录，但 Keychain 中的私钥丢失、不可访问或公钥不匹配。
    /// 不会静默生成新密钥替换原有身份。
    case keyUnavailable(expectedDeviceId: String?, detail: String)
    case failed(String)
}

enum DeviceIdentityError: Error, Equatable {
    case keyMissingOrInaccessible(String)
    case identityMismatch(expected: String, actual: String)
    case publicKeyEncodingFailed
    case signingFailed(String)
    case storageFailed(String)
}

/// 长期 P-256 签名身份的 Keychain 访问边界；私钥不导出，仅通过受限签名操作使用。
protocol KeychainIdentityBackend: Sendable {
    func loadPrivateKey(tag: Data) throws -> SecKey?
    func createPrivateKey(tag: Data, preferSecureEnclave: Bool) throws -> (SecKey, IdentityProtectionLevel)
    func deletePrivateKey(tag: Data) throws
    func exportUncompressedPublicKey(from privateKey: SecKey) throws -> Data
    func signSHA256DER(message: Data, with privateKey: SecKey) throws -> Data
}

/// macOS Security.framework Keychain 实现；不将私钥写入 SQLite、文件或日志。
struct SystemKeychainIdentityBackend: KeychainIdentityBackend {
    func loadPrivateKey(tag: Data) throws -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let item else {
            throw DeviceIdentityError.keyMissingOrInaccessible("Keychain 读取失败（OSStatus \(status)）")
        }
        // CoreFoundation 类型已由查询限定为 kSecClassKey。
        return (item as! SecKey)
    }

    func createPrivateKey(tag: Data, preferSecureEnclave: Bool) throws -> (SecKey, IdentityProtectionLevel) {
        if preferSecureEnclave {
            if let key = tryCreateKey(tag: tag, secureEnclave: true) {
                return (key, .secureEnclave)
            }
        }
        guard let key = tryCreateKey(tag: tag, secureEnclave: false) else {
            throw DeviceIdentityError.keyMissingOrInaccessible("无法在 Keychain 中创建 P-256 长期签名密钥")
        }
        return (key, .softwareKeychain)
    }

    func deletePrivateKey(tag: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw DeviceIdentityError.keyMissingOrInaccessible("Keychain 删除密钥失败（OSStatus \(status)）")
        }
    }

    func exportUncompressedPublicKey(from privateKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw DeviceIdentityError.publicKeyEncodingFailed
        }
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw DeviceIdentityError.publicKeyEncodingFailed
        }
        guard raw.count == 65, raw.first == 0x04 else {
            throw DeviceIdentityError.publicKeyEncodingFailed
        }
        return raw
    }

    func signSHA256DER(message: Data, with privateKey: SecKey) throws -> Data {
        let algorithm: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256
        guard SecKeyIsAlgorithmSupported(privateKey, .sign, algorithm) else {
            throw DeviceIdentityError.signingFailed("私钥不支持 ECDSA-SHA256 签名算法")
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(privateKey, algorithm, message as CFData, &error) as Data? else {
            let detail = error?.takeRetainedValue().localizedDescription ?? "未知签名错误"
            throw DeviceIdentityError.signingFailed(detail)
        }
        return signature
    }

    private func tryCreateKey(tag: Data, secureEnclave: Bool) -> SecKey? {
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrLabel as String: "DropCat Device Identity",
            ] as [String: Any],
        ]
        if secureEnclave {
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }
        var error: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }
}

/// 隔离开发目录专用的非持久 Keychain 后端：通过内存 `SecKey` 与目录内 0600 文件保存 P-256 私钥，
/// 仅在显式指定 `DROPCAT_DATA_DIR` 时使用，不接触生产钥匙串。
final class FileBackedIdentityBackend: KeychainIdentityBackend, @unchecked Sendable {
    private let keyFileURL: URL
    private let lock = NSLock()

    init(keyFileURL: URL) {
        self.keyFileURL = keyFileURL
    }

    func loadPrivateKey(tag: Data) throws -> SecKey? {
        lock.lock()
        defer { lock.unlock() }
        guard FileManager.default.fileExists(atPath: keyFileURL.path) else {
            return nil
        }
        let raw = try Data(contentsOf: keyFileURL)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(raw as CFData, attrs as CFDictionary, &error) else {
            let msg = error?.takeRetainedValue().localizedDescription ?? "无法解码隔离身份密钥"
            throw DeviceIdentityError.keyMissingOrInaccessible(msg)
        }
        return key
    }

    func createPrivateKey(tag: Data, preferSecureEnclave: Bool) throws -> (SecKey, IdentityProtectionLevel) {
        lock.lock()
        defer { lock.unlock() }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            let msg = error?.takeRetainedValue().localizedDescription ?? "无法创建隔离 P-256 密钥"
            throw DeviceIdentityError.keyMissingOrInaccessible(msg)
        }
        guard let raw = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
            let msg = error?.takeRetainedValue().localizedDescription ?? "无法序列化隔离 P-256 密钥"
            throw DeviceIdentityError.storageFailed(msg)
        }
        try FileManager.default.createDirectory(
            at: keyFileURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try raw.write(to: keyFileURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyFileURL.path)
        return (key, .softwareKeychain)
    }

    func deletePrivateKey(tag: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        if FileManager.default.fileExists(atPath: keyFileURL.path) {
            try FileManager.default.removeItem(at: keyFileURL)
        }
    }

    func exportUncompressedPublicKey(from privateKey: SecKey) throws -> Data {
        try SystemKeychainIdentityBackend().exportUncompressedPublicKey(from: privateKey)
    }

    func signSHA256DER(message: Data, with privateKey: SecKey) throws -> Data {
        try SystemKeychainIdentityBackend().signSHA256DER(message: message, with: privateKey)
    }
}

/// 负责初始化、校验与使用本机长期设备身份。
/// 元数据文件仅保存公开的 SHA-256 指纹，用于检测私钥丢失或被静默替换，绝不保存私钥。
final class DeviceIdentityStore: @unchecked Sendable {
    // ASN.1 DER SubjectPublicKeyInfo header for EC P-256 (id-ecPublicKey + prime256v1) + 65-byte uncompressed point.
    private static let p256SpkiHeader = Data([
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    ])

    static let defaultKeyTag = Data("com.dropcat.desktop.identity.p256".utf8)

    private let backend: KeychainIdentityBackend
    private let keyTag: Data
    private let metadataURL: URL
    private let preferSecureEnclave: Bool

    init(
        backend: KeychainIdentityBackend = SystemKeychainIdentityBackend(),
        keyTag: Data = DeviceIdentityStore.defaultKeyTag,
        metadataURL: URL,
        preferSecureEnclave: Bool = false
    ) {
        self.backend = backend
        self.keyTag = keyTag
        self.metadataURL = metadataURL
        self.preferSecureEnclave = preferSecureEnclave
    }

    static func encodeP256SPKI(uncompressedPoint: Data) throws -> Data {
        guard uncompressedPoint.count == 65, uncompressedPoint.first == 0x04 else {
            throw DeviceIdentityError.publicKeyEncodingFailed
        }
        var spki = Data(capacity: p256SpkiHeader.count + uncompressedPoint.count)
        spki.append(p256SpkiHeader)
        spki.append(uncompressedPoint)
        return spki
    }

    static func fingerprintHex(spki: Data) -> String {
        let digest = SHA256.hash(data: spki)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// 首次运行时初始化长期密钥；后续重启时验证 Keychain 中的私钥与已知指纹一致。
    /// 若已知身份存在但私钥丢失、不可访问或指纹变化，绝不静默生成新身份。
    func loadOrInitialize() -> LocalIdentityState {
        let recorded = readRecordedFingerprint()
        do {
            if let privateKey = try backend.loadPrivateKey(tag: keyTag) {
                let rawPublic = try backend.exportUncompressedPublicKey(from: privateKey)
                let spki = try Self.encodeP256SPKI(uncompressedPoint: rawPublic)
                let fingerprint = Self.fingerprintHex(spki: spki)
                if let expected = recorded.fingerprint, expected != fingerprint {
                    return .keyUnavailable(
                        expectedDeviceId: expected,
                        detail: "Keychain 中的设备公钥与本地记录的设备身份不一致，已阻止静默替换。"
                    )
                }
                if recorded.fingerprint == nil {
                    try writeRecordedMetadata(fingerprint: fingerprint, protection: .softwareKeychain)
                }
                let protection = recorded.protection ?? .softwareKeychain
                return .ready(LocalDeviceIdentity(
                    deviceId: fingerprint,
                    spkiPublicKey: spki,
                    protectionLevel: protection
                ))
            }

            // Keychain 中不存在私钥：若之前已初始化过设备身份，则属于私钥丢失，严禁静默重新生成。
            if let expected = recorded.fingerprint {
                return .keyUnavailable(
                    expectedDeviceId: expected,
                    detail: "找不到此设备的长期私钥（可能已从钥匙串删除或被拒绝访问）。为避免静默更改身份，已暂停自动重建。"
                )
            }

            let (privateKey, protection) = try backend.createPrivateKey(
                tag: keyTag,
                preferSecureEnclave: preferSecureEnclave
            )
            let rawPublic = try backend.exportUncompressedPublicKey(from: privateKey)
            let spki = try Self.encodeP256SPKI(uncompressedPoint: rawPublic)
            let fingerprint = Self.fingerprintHex(spki: spki)
            try writeRecordedMetadata(fingerprint: fingerprint, protection: protection)
            return .ready(LocalDeviceIdentity(
                deviceId: fingerprint,
                spkiPublicKey: spki,
                protectionLevel: protection
            ))
        } catch let error as DeviceIdentityError {
            return .keyUnavailable(expectedDeviceId: recorded.fingerprint, detail: Self.describe(error))
        } catch {
            return .failed("设备身份初始化失败：\(error.localizedDescription)")
        }
    }

    /// 仅在用户显式确认后重建全新身份；原有配对关系将不再认可新身份。
    func resetIdentity() -> LocalIdentityState {
        do {
            try backend.deletePrivateKey(tag: keyTag)
            if FileManager.default.fileExists(atPath: metadataURL.path) {
                try FileManager.default.removeItem(at: metadataURL)
            }
            return loadOrInitialize()
        } catch let error as DeviceIdentityError {
            return .keyUnavailable(expectedDeviceId: nil, detail: Self.describe(error))
        } catch {
            return .failed("重建设备身份失败：\(error.localizedDescription)")
        }
    }

    /// 使用 Keychain 中的长期私钥对消息执行 ECDSA-SHA256 签名（ASN.1 DER 编码），不导出私钥。
    func sign(message: Data) throws -> Data {
        guard let privateKey = try backend.loadPrivateKey(tag: keyTag) else {
            throw DeviceIdentityError.keyMissingOrInaccessible("长期私钥不可访问，无法签名")
        }
        return try backend.signSHA256DER(message: message, with: privateKey)
    }

    /// 使用 CryptoKit 交叉验证规范 SPKI 公钥与 ASN.1 DER 签名是否匹配。
    static func verify(signatureDER: Data, message: Data, spki: Data) -> Bool {
        guard let publicKey = try? P256.Signing.PublicKey(derRepresentation: spki),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signatureDER) else {
            return false
        }
        return publicKey.isValidSignature(signature, for: message)
    }

    /// 跨 FFI 原型验证：用两把不导出私钥的 Keychain 长期身份驱动 Rust `rustls` 完成
    /// 双向 TLS 1.3 固定 SPKI 认证、`CertificateVerify`、TLS exporter 消息 AEAD 及冒用拦截。
    static func verifyMutualTLS13Prototype(
        firstStore: DeviceIdentityStore,
        firstSPKI: Data,
        secondStore: DeviceIdentityStore,
        secondSPKI: Data
    ) -> Int32 {
        let signCallback: DropCatExternalSignFn = { context, msg, msgLen, outSig, outCap, outLen in
            guard let context, let msg, let outSig, let outLen, outCap > 0 else { return -1 }
            let store = Unmanaged<DeviceIdentityStore>.fromOpaque(context).takeUnretainedValue()
            let data = Data(bytes: msg, count: msgLen)
            guard let signature = try? store.sign(message: data), signature.count <= outCap else {
                return -2
            }
            signature.copyBytes(to: outSig, count: signature.count)
            outLen.pointee = signature.count
            return 0
        }
        let ctxA = Unmanaged.passUnretained(firstStore).toOpaque()
        let ctxB = Unmanaged.passUnretained(secondStore).toOpaque()
        return withExtendedLifetime((firstStore, secondStore)) {
            firstSPKI.withUnsafeBytes { bytesA in
                secondSPKI.withUnsafeBytes { bytesB in
                    dropcat_tls_prototype_verify_keychain_handshake(
                        bytesA.bindMemory(to: UInt8.self).baseAddress,
                        firstSPKI.count,
                        signCallback,
                        ctxA,
                        bytesB.bindMemory(to: UInt8.self).baseAddress,
                        secondSPKI.count,
                        signCallback,
                        ctxB
                    )
                }
            }
        }
    }

    private func readRecordedFingerprint() -> (fingerprint: String?, protection: IdentityProtectionLevel?) {
        guard let content = try? String(contentsOf: metadataURL, encoding: .utf8) else {
            return (nil, nil)
        }
        let lines = content.split(separator: "\n", omittingEmptySubsequences: true)
        guard let first = lines.first else { return (nil, nil) }
        let fingerprint = String(first).trimmingCharacters(in: .whitespacesAndNewlines)
        guard fingerprint.count == 64 else { return (nil, nil) }
        let protection: IdentityProtectionLevel?
        if lines.count >= 2 {
            switch lines[1].trimmingCharacters(in: .whitespacesAndNewlines) {
            case "secure_enclave": protection = .secureEnclave
            case "software_keychain": protection = .softwareKeychain
            default: protection = nil
            }
        } else {
            protection = nil
        }
        return (fingerprint, protection)
    }

    private func writeRecordedMetadata(fingerprint: String, protection: IdentityProtectionLevel) throws {
        let directory = metadataURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let level = protection == .secureEnclave ? "secure_enclave" : "software_keychain"
            let content = "\(fingerprint)\n\(level)\n"
            try content.write(to: metadataURL, atomically: true, encoding: .utf8)
        } catch {
            throw DeviceIdentityError.storageFailed(error.localizedDescription)
        }
    }

    private static func describe(_ error: DeviceIdentityError) -> String {
        switch error {
        case .keyMissingOrInaccessible(let detail):
            return detail
        case .identityMismatch:
            return "设备身份指纹不匹配，已拒绝静默替换。"
        case .publicKeyEncodingFailed:
            return "无法编码本机规范公钥。"
        case .signingFailed(let detail):
            return "设备签名失败：\(detail)"
        case .storageFailed(let detail):
            return "无法保存设备身份指纹记录：\(detail)"
        }
    }
}
