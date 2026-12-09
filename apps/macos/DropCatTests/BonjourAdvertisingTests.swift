import Darwin
import Foundation
import XCTest
@testable import DropCat

final class BonjourAdvertisingTests: XCTestCase {
    func testDiscoveredCandidateRetainsOptionalBonjourMetadataAndEquatable() {
        let manual = DiscoveredCandidate(
            id: "manual-1",
            displayName: "手动设备",
            interfaceDescription: "192.168.1.25:47890",
            source: .manual
        )
        XCTAssertNil(manual.serviceName)
        XCTAssertNil(manual.serviceType)
        XCTAssertNil(manual.serviceDomain)
        XCTAssertFalse(manual.isTrusted)

        let bonjourA = DiscoveredCandidate(
            id: "peer|_dropcat._tcp|local.|en0",
            displayName: "抛猫-A",
            interfaceDescription: "en0",
            source: .bonjour,
            serviceName: "抛猫-A",
            serviceType: "_dropcat._tcp",
            serviceDomain: "local."
        )
        let bonjourB = DiscoveredCandidate(
            id: "peer|_dropcat._tcp|local.|en0",
            displayName: "抛猫-A",
            interfaceDescription: "en0",
            source: .bonjour,
            serviceName: "抛猫-A",
            serviceType: "_dropcat._tcp",
            serviceDomain: "local."
        )
        let bonjourDifferentDomain = DiscoveredCandidate(
            id: "peer|_dropcat._tcp|local.|en0",
            displayName: "抛猫-A",
            interfaceDescription: "en0",
            source: .bonjour,
            serviceName: "抛猫-A",
            serviceType: "_dropcat._tcp",
            serviceDomain: "example."
        )

        XCTAssertEqual(bonjourA.serviceName, "抛猫-A")
        XCTAssertEqual(bonjourA.serviceType, "_dropcat._tcp")
        XCTAssertEqual(bonjourA.serviceDomain, "local.")
        XCTAssertEqual(bonjourA, bonjourB)
        XCTAssertNotEqual(bonjourA, bonjourDifferentDomain)
        XCTAssertNotEqual(manual, bonjourA)
    }

    @MainActor
    func testPairingAdvertiserLifecycleAndInvalidPortNoOp() {
        weak var weakAdvertiser: LanPairingAdvertiser?

        autoreleasepool {
            let advertiser = LanPairingAdvertiser()
            weakAdvertiser = advertiser

            // 端口为 0 时安全忽略，不启动广播
            advertiser.start(displayName: "", port: 0)
            XCTAssertNil(advertiser.publishedServiceName)
            XCTAssertNil(advertiser.publishedPort)
            XCTAssertFalse(advertiser.isPublished)

            // 空名称回退为默认“抛猫”
            advertiser.start(displayName: "   \n ", port: 47891)
            XCTAssertEqual(advertiser.publishedServiceName, "抛猫")
            XCTAssertEqual(advertiser.publishedPort, 47891)

            // 重新启动并停止不应崩溃或泄漏
            advertiser.start(displayName: "抛猫测试", port: 47890)
            XCTAssertEqual(advertiser.publishedServiceName, "抛猫测试")
            XCTAssertEqual(advertiser.publishedPort, 47890)

            advertiser.stop()
            XCTAssertNil(advertiser.publishedServiceName)
            XCTAssertNil(advertiser.publishedPort)
            XCTAssertFalse(advertiser.isPublished)

            // 重复 stop 保持幂等
            advertiser.stop()
        }

        XCTAssertNil(weakAdvertiser, "LanPairingAdvertiser 停止并离开作用域后不应存在引用循环或泄漏")
    }

    @MainActor
    func testResolveManualCandidateWithoutBonjourInfoReturnsMissingServiceInfo() async {
        let browser = LanDiscoveryBrowser()
        let manualCandidate = DiscoveredCandidate(
            id: "manual-192.168.1.25",
            displayName: "手动候选",
            interfaceDescription: "192.168.1.25:47890",
            source: .manual
        )

        let result = await browser.resolve(candidate: manualCandidate, timeoutSeconds: 1.0)
        XCTAssertEqual(result, .failure(.missingServiceInfo))
        XCTAssertNotNil(BonjourResolveError.missingServiceInfo.errorDescription)
    }

    func testParseSocketAddressSupportsIPv4AndIPv6AndRejectsInvalidData() {
        let ipv4Data = makeIPv4SocketAddress(ip: "192.168.1.25", port: 47890)
        XCTAssertEqual(
            LanDiscoveryBrowser.parseSocketAddress(ipv4Data),
            ManualEndpoint(host: "192.168.1.25", port: 47890, isIPv6: false)
        )

        let ipv6Data = makeIPv6SocketAddress(ip: "2001:db8::42", port: 51234)
        XCTAssertEqual(
            LanDiscoveryBrowser.parseSocketAddress(ipv6Data),
            ManualEndpoint(host: "2001:db8::42", port: 51234, isIPv6: true)
        )

        let linkLocalIPv6Data = makeIPv6SocketAddress(ip: "fe80::1", port: 47890, scopeID: 4)
        XCTAssertEqual(
            LanDiscoveryBrowser.parseSocketAddress(linkLocalIPv6Data),
            ManualEndpoint(host: "fe80::1", port: 47890, isIPv6: true)
        )

        let zeroPortIPv4 = makeIPv4SocketAddress(ip: "192.168.1.25", port: 0)
        XCTAssertNil(LanDiscoveryBrowser.parseSocketAddress(zeroPortIPv4))

        let zeroPortIPv6 = makeIPv6SocketAddress(ip: "2001:db8::42", port: 0)
        XCTAssertNil(LanDiscoveryBrowser.parseSocketAddress(zeroPortIPv6))

        XCTAssertNil(LanDiscoveryBrowser.parseSocketAddress(Data()))
        XCTAssertNil(LanDiscoveryBrowser.parseSocketAddress(Data([0x01, 0x02, 0x03])))
    }

    func testSelectBestEndpointPrefersNonLoopbackIPv4ThenIPv6() {
        let loopbackV4 = makeIPv4SocketAddress(ip: "127.0.0.1", port: 47890)
        let loopbackV6 = makeIPv6SocketAddress(ip: "::1", port: 47890)
        let unspecifiedV4 = makeIPv4SocketAddress(ip: "0.0.0.0", port: 47890)
        let linkLocalV6 = makeIPv6SocketAddress(ip: "fe80::1", port: 47890, scopeID: 5)
        let routableV6 = makeIPv6SocketAddress(ip: "fd12:3456::9", port: 47890)
        let lanV4 = makeIPv4SocketAddress(ip: "192.168.50.18", port: 47890)

        // 优先选择非回环 IPv4
        XCTAssertEqual(
            LanDiscoveryBrowser.selectBestEndpoint(from: [loopbackV4, loopbackV6, linkLocalV6, routableV6, lanV4]),
            ManualEndpoint(host: "192.168.50.18", port: 47890, isIPv6: false)
        )

        // 无 IPv4 时优先选择非回环非链路本地 IPv6
        XCTAssertEqual(
            LanDiscoveryBrowser.selectBestEndpoint(from: [loopbackV4, loopbackV6, linkLocalV6, routableV6]),
            ManualEndpoint(host: "fd12:3456::9", port: 47890, isIPv6: true)
        )

        // 仅有回环或未指定地址时返回 nil
        XCTAssertNil(LanDiscoveryBrowser.selectBestEndpoint(from: [loopbackV4, loopbackV6, unspecifiedV4]))
    }

    func testOrderedConnectEndpointsPrefersRoutableIPv4AndDropsUnusableAddresses() {
        let endpoints = [
            ManualEndpoint(host: "fe80::1", port: 47890, isIPv6: true),
            ManualEndpoint(host: "fd12:3456::9", port: 47890, isIPv6: true),
            ManualEndpoint(host: "169.254.245.36", port: 54080, isIPv6: false),
            ManualEndpoint(host: "192.168.0.20", port: 54080, isIPv6: false),
            ManualEndpoint(host: "192.168.0.20", port: 54080, isIPv6: false),
            ManualEndpoint(host: "127.0.0.1", port: 47890, isIPv6: false),
            ManualEndpoint(host: "::1", port: 47890, isIPv6: true),
        ]

        XCTAssertEqual(
            LanDiscoveryBrowser.orderedConnectEndpoints(endpoints),
            [
                ManualEndpoint(host: "192.168.0.20", port: 54080, isIPv6: false),
                ManualEndpoint(host: "169.254.245.36", port: 54080, isIPv6: false),
                ManualEndpoint(host: "fd12:3456::9", port: 47890, isIPv6: true),
            ]
        )
        XCTAssertTrue(LanDiscoveryBrowser.isLinkLocalEndpoint(
            ManualEndpoint(host: "169.254.245.36", port: 54080, isIPv6: false)
        ))
        XCTAssertTrue(LanDiscoveryBrowser.isLinkLocalEndpoint(
            ManualEndpoint(host: "fe80::1", port: 47890, isIPv6: true)
        ))
        XCTAssertFalse(LanDiscoveryBrowser.isLinkLocalEndpoint(
            ManualEndpoint(host: "192.168.0.20", port: 54080, isIPv6: false)
        ))
        XCTAssertTrue(LanDiscoveryBrowser.orderedConnectEndpoints([
            ManualEndpoint(host: "fe80::1", port: 47890, isIPv6: true)
        ]).isEmpty)
    }

    func testShouldExcludeSelfMatchesLocalBonjourInstanceToken() {
        XCTAssertTrue(LanDiscoveryBrowser.shouldExcludeSelf(txtInstanceToken: "abc123", localInstanceToken: "abc123"))
        XCTAssertFalse(LanDiscoveryBrowser.shouldExcludeSelf(txtInstanceToken: "peer999", localInstanceToken: "abc123"))
        XCTAssertFalse(LanDiscoveryBrowser.shouldExcludeSelf(txtInstanceToken: nil, localInstanceToken: "abc123"))
        XCTAssertFalse(LanDiscoveryBrowser.shouldExcludeSelf(txtInstanceToken: "abc123", localInstanceToken: nil))
    }

    func testIsSelfResolvedServiceDetectsAllLocalInterfacesAndTokens() {
        let localIPs: Set<String> = ["192.168.50.10", "10.8.0.2", "fe80::1234"]
        let localPort: UInt16 = 47890

        // 1. 即使 TXT 为空，只要任意网口 IP（如 Wi-Fi / VPN / 链路本地 IPv6）和监听端口匹配，直接判为本机过滤
        let resolvedOtherNic = ResolvedBonjourService(
            endpoints: [ManualEndpoint(host: "10.8.0.2", port: 47890, isIPv6: false)],
            bestEndpoint: ManualEndpoint(host: "10.8.0.2", port: 47890, isIPv6: false),
            txtInstanceToken: nil,
            txtDeviceIdPrefix: nil
        )
        XCTAssertTrue(LanDiscoveryBrowser.isSelfResolvedService(
            resolvedOtherNic,
            localIPs: localIPs,
            localPort: localPort,
            localInstanceToken: "tokA",
            localDeviceIdPrefix: "didA"
        ))

        let resolvedLinkLocalV6 = ResolvedBonjourService(
            endpoints: [ManualEndpoint(host: "FE80::1234", port: 47890, isIPv6: true)],
            bestEndpoint: ManualEndpoint(host: "FE80::1234", port: 47890, isIPv6: true),
            txtInstanceToken: nil,
            txtDeviceIdPrefix: nil
        )
        XCTAssertTrue(LanDiscoveryBrowser.isSelfResolvedService(
            resolvedLinkLocalV6,
            localIPs: localIPs,
            localPort: localPort,
            localInstanceToken: "tokA",
            localDeviceIdPrefix: "didA"
        ))

        // 2. 即使解析到了远端 IP 或测试环境端口不同，只要 TXT token 或设备 ID 前缀匹配，也直接过滤
        let resolvedByDid = ResolvedBonjourService(
            endpoints: [ManualEndpoint(host: "192.168.50.99", port: 47891, isIPv6: false)],
            bestEndpoint: ManualEndpoint(host: "192.168.50.99", port: 47891, isIPv6: false),
            txtInstanceToken: nil,
            txtDeviceIdPrefix: "didA"
        )
        XCTAssertTrue(LanDiscoveryBrowser.isSelfResolvedService(
            resolvedByDid,
            localIPs: localIPs,
            localPort: localPort,
            localInstanceToken: "tokA",
            localDeviceIdPrefix: "didA"
        ))

        // 3. 对端局域网 Mac（不同 IP、不同 TXT）不会被过滤
        let resolvedRemote = ResolvedBonjourService(
            endpoints: [ManualEndpoint(host: "192.168.50.88", port: 47890, isIPv6: false)],
            bestEndpoint: ManualEndpoint(host: "192.168.50.88", port: 47890, isIPv6: false),
            txtInstanceToken: "tokB",
            txtDeviceIdPrefix: "didB"
        )
        XCTAssertFalse(LanDiscoveryBrowser.isSelfResolvedService(
            resolvedRemote,
            localIPs: localIPs,
            localPort: localPort,
            localInstanceToken: "tokA",
            localDeviceIdPrefix: "didA"
        ))
    }

    private func makeIPv4SocketAddress(ip: String, port: UInt16) -> Data {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        let result = ip.withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }
        XCTAssertEqual(result, 1, "测试 IPv4 地址无效: \(ip)")
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    private func makeIPv6SocketAddress(ip: String, port: UInt16, scopeID: UInt32 = 0) -> Data {
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_scope_id = scopeID
        let result = ip.withCString { inet_pton(AF_INET6, $0, &addr.sin6_addr) }
        XCTAssertEqual(result, 1, "测试 IPv6 地址无效: \(ip)")
        return withUnsafeBytes(of: &addr) { Data($0) }
    }
}
