import CryptoKit
import Foundation
import Security
import XCTest
@testable import DropCat

private final class InMemoryKeychainBackend: KeychainIdentityBackend, @unchecked Sendable {
    var storedKey: SecKey?
    var loadError: DeviceIdentityError?
    var createCount = 0

    func loadPrivateKey(tag: Data) throws -> SecKey? {
        if let loadError {
            throw loadError
        }
        return storedKey
    }

    func createPrivateKey(tag: Data, preferSecureEnclave: Bool) throws -> (SecKey, IdentityProtectionLevel) {
        createCount += 1
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
            ] as [String: Any],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw DeviceIdentityError.keyMissingOrInaccessible("无法创建测试内存密钥")
        }
        storedKey = key
        return (key, .softwareKeychain)
    }

    func deletePrivateKey(tag: Data) throws {
        storedKey = nil
    }

    func exportUncompressedPublicKey(from privateKey: SecKey) throws -> Data {
        try SystemKeychainIdentityBackend().exportUncompressedPublicKey(from: privateKey)
    }

    func signSHA256DER(message: Data, with privateKey: SecKey) throws -> Data {
        try SystemKeychainIdentityBackend().signSHA256DER(message: message, with: privateKey)
    }
}

final class DeviceIdentityTests: XCTestCase {
    func testRealKeychainLifecycleSigningAndNoSilentReplacement() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let tag = Data("com.dropcat.test.identity.\(UUID().uuidString)".utf8)
        let metadataURL = directory.appendingPathComponent("identity-fingerprint.txt")
        let backend = SystemKeychainIdentityBackend()
        defer { try? backend.deletePrivateKey(tag: tag) }

        let store = DeviceIdentityStore(backend: backend, keyTag: tag, metadataURL: metadataURL)
        let initial = store.loadOrInitialize()
        guard case .ready(let identity) = initial else {
            return XCTFail("期望本机 Keychain 身份就绪，实际状态：\(initial)")
        }
        XCTAssertEqual(identity.deviceId.count, 64)
        XCTAssertEqual(identity.spkiPublicKey.count, 91)
        XCTAssertEqual(identity.deviceId, DeviceIdentityStore.fingerprintHex(spki: identity.spkiPublicKey))
        XCTAssertNotNil(try? P256.Signing.PublicKey(derRepresentation: identity.spkiPublicKey))

        // 验证重启后保持同一长期身份与指纹。
        let restartedStore = DeviceIdentityStore(backend: backend, keyTag: tag, metadataURL: metadataURL)
        XCTAssertEqual(restartedStore.loadOrInitialize(), .ready(identity))

        // 验证通过 Keychain 私钥签名的 DER 结果可被标准 P-256 SPKI 验签通过。
        let message = Data("dropcat-tls-certificate-verify-prototype".utf8)
        let signature = try restartedStore.sign(message: message)
        XCTAssertTrue(DeviceIdentityStore.verify(signatureDER: signature, message: message, spki: identity.spkiPublicKey))
        XCTAssertFalse(DeviceIdentityStore.verify(signatureDER: signature, message: Data("tampered".utf8), spki: identity.spkiPublicKey))

        // 删除 Keychain 私钥后再次启动：必须明确报错，绝不静默生成新身份。
        try backend.deletePrivateKey(tag: tag)
        let missingState = restartedStore.loadOrInitialize()
        guard case .keyUnavailable(let expectedId, _) = missingState else {
            return XCTFail("密钥丢失后不得静默替换，实际状态：\(missingState)")
        }
        XCTAssertEqual(expectedId, identity.deviceId)

        // 仅在显式重置后才创建新身份。
        let resetState = restartedStore.resetIdentity()
        guard case .ready(let newIdentity) = resetState else {
            return XCTFail("显式重置后应生成新身份，实际状态：\(resetState)")
        }
        XCTAssertNotEqual(newIdentity.deviceId, identity.deviceId)
    }

    func testInaccessibleOrMismatchedKeyBlocksSilentReplacement() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let backend = InMemoryKeychainBackend()
        let tag = Data("com.dropcat.test.mock".utf8)
        let metadataURL = directory.appendingPathComponent("identity-fingerprint.txt")
        let store = DeviceIdentityStore(backend: backend, keyTag: tag, metadataURL: metadataURL)

        guard case .ready(let original) = store.loadOrInitialize() else {
            return XCTFail("内存后端应初始化成功")
        }
        XCTAssertEqual(backend.createCount, 1)

        // 模拟 Keychain 锁定/拒绝访问：不触发重建且保留原指纹。
        backend.loadError = .keyMissingOrInaccessible("钥匙串已锁定")
        let locked = store.loadOrInitialize()
        guard case .keyUnavailable(let expectedLocked, _) = locked else {
            return XCTFail("访问受限时应上报 keyUnavailable，实际：\(locked)")
        }
        XCTAssertEqual(expectedLocked, original.deviceId)
        XCTAssertEqual(backend.createCount, 1)

        // 模拟 Keychain 中同标签被替换成另一把私钥：检测指纹不匹配并阻止静默替换。
        backend.loadError = nil
        let (otherKey, _) = try backend.createPrivateKey(tag: tag, preferSecureEnclave: false)
        backend.storedKey = otherKey
        let mismatched = store.loadOrInitialize()
        guard case .keyUnavailable(let expectedMismatch, _) = mismatched else {
            return XCTFail("公钥指纹变化时应阻止静默替换，实际：\(mismatched)")
        }
        XCTAssertEqual(expectedMismatch, original.deviceId)
    }

    func testRealKeychainKeysCompleteRustlsMutualTLS13AndExporterAEAD() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let backend = SystemKeychainIdentityBackend()
        let tagA = Data("com.dropcat.test.mtls.a.\(UUID().uuidString)".utf8)
        let tagB = Data("com.dropcat.test.mtls.b.\(UUID().uuidString)".utf8)
        defer {
            try? backend.deletePrivateKey(tag: tagA)
            try? backend.deletePrivateKey(tag: tagB)
        }

        let storeA = DeviceIdentityStore(backend: backend, keyTag: tagA, metadataURL: directory.appendingPathComponent("a.txt"))
        let storeB = DeviceIdentityStore(backend: backend, keyTag: tagB, metadataURL: directory.appendingPathComponent("b.txt"))

        guard case .ready(let identityA) = storeA.loadOrInitialize(),
              case .ready(let identityB) = storeB.loadOrInitialize() else {
            return XCTFail("双端 Keychain 身份初始化失败")
        }

        let result = DeviceIdentityStore.verifyMutualTLS13Prototype(
            firstStore: storeA,
            firstSPKI: identityA.spkiPublicKey,
            secondStore: storeB,
            secondSPKI: identityB.spkiPublicKey
        )
        XCTAssertEqual(result, 0, "两把真实 macOS Keychain 私钥应通过 rustls 双向 TLS 1.3 与 exporter AEAD 验证")
    }

    func testCrossPlatformMessageAEADVectorMatchesRustCore() throws {
        let secret = SymmetricKey(data: Data(repeating: 0x11, count: 32))
        let salt = Data(repeating: 0x22, count: 16)
        let clientId = Data(repeating: 0xAA, count: 32)
        let serverId = Data(repeating: 0xBB, count: 32)

        var info = Data("dropcat-msg-v1".utf8)
        info.append(contentsOf: [0x00, 0x01, 0x00, 0x00])
        info.append(clientId)
        info.append(serverId)
        info.append(0x00)
        info.append(Data("c2s".utf8))

        let okm = HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, salt: salt, info: info, outputByteCount: 36)
        let okmData = okm.withUnsafeBytes { Data($0) }
        let key = SymmetricKey(data: okmData.prefix(32))
        var nonceData = Data(okmData.suffix(4))
        nonceData.append(contentsOf: [0, 0, 0, 0, 0, 0, 0, 0])
        let nonce = try ChaChaPoly.Nonce(data: nonceData)

        var tagInput = Data("dropcat-msg-v1".utf8)
        tagInput.append(salt)
        let sessionTag = Data(SHA256.hash(data: tagInput).prefix(8))

        var aad = Data("dropcat-aad-v1".utf8)
        aad.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0])
        aad.append(Data(repeating: 0x33, count: 16))
        aad.append(sessionTag)

        let sealed = try ChaChaPoly.seal(Data("hello dropcat".utf8), using: key, nonce: nonce, authenticating: aad)
        let combined = sealed.ciphertext + sealed.tag
        let hex = combined.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "3dfc6d04cd6f308c5096698440b3db5b4828b200ebfa25c5b7a3633be0")
    }
}
