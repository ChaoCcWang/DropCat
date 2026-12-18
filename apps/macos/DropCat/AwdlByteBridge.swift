import Darwin
import Foundation
import Network

/// AWDL 字节桥接错误类型。
enum AwdlBridgeError: LocalizedError, Equatable, Sendable {
    case disabled
    case concurrencyLimitReached
    case invalidTargetPort
    case loopbackBindFailed(Int32)
    case loopbackConnectFailed(Int32)
    case remoteConnectionFailed(String)
    case acceptTimedOut

    var errorDescription: String? {
        switch self {
        case .disabled:
            return "AWDL 点对点直连已关闭。"
        case .concurrencyLimitReached:
            return "AWDL 并发连接数已达上限，请稍后重试。"
        case .invalidTargetPort:
            return "本地监听端口未就绪，无法建立 AWDL 桥接。"
        case .loopbackBindFailed(let code):
            return "无法绑定本地回环桥接端口（errno=\(code)）。"
        case .loopbackConnectFailed(let code):
            return "无法连接到本地安全监听端口（errno=\(code)）。"
        case .remoteConnectionFailed(let detail):
            return "无法建立 AWDL 点对点连接：\(detail)"
        case .acceptTimedOut:
            return "等待本地安全引擎接入 AWDL 桥接超时。"
        }
    }
}

/// 字节桥接配置参数（有界缓冲、并发上限与超时保护）。
struct AwdlBridgeConfig: Equatable, Sendable {
    var maxConcurrentBridges: Int = 16
    var maxOutboundPendingPerPeer: Int = 2
    var chunkSize: Int = 64 * 1024
    var outboundAcceptTimeout: TimeInterval = 8.0
    var handshakeTimeout: TimeInterval = 10.0
    var idleTimeout: TimeInterval = 300.0
}

/// 可注入的双向字节通道抽象，用于包装 `NWConnection` 与本机回环 TCP 套接字并支持无硬件单元测试。
protocol AwdlByteChannel: AnyObject, Sendable {
    func receive(maxLength: Int, completion: @escaping @Sendable (Data?, Bool, Error?) -> Void)
    /// 多次提交按调用顺序写入；调用方负责限制未完成的发送数量。
    func send(data: Data, isComplete: Bool, completion: @escaping @Sendable (Error?) -> Void)
    func cancel()
}

/// 基于 Network.framework `NWConnection` 的字节通道实现。
final class NWConnectionByteChannel: AwdlByteChannel, @unchecked Sendable {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var isCancelled = false

    init(connection: NWConnection, queue: DispatchQueue, startImmediately: Bool = false) {
        self.connection = connection
        self.queue = queue
        if startImmediately {
            connection.start(queue: queue)
        }
    }

    func receive(maxLength: Int, completion: @escaping @Sendable (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let cancelled = isCancelled
        lock.unlock()
        if cancelled {
            completion(nil, true, nil)
            return
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: max(1, maxLength)) { content, _, isComplete, error in
            completion(content, isComplete, error)
        }
    }

    func send(data: Data, isComplete: Bool, completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock()
        let cancelled = isCancelled
        lock.unlock()
        if cancelled {
            completion(NSError(domain: NSPOSIXErrorDomain, code: Int(ECANCELED)))
            return
        }
        let context: NWConnection.ContentContext = isComplete ? .finalMessage : .defaultMessage
        let payload: Data? = data.isEmpty && isComplete ? nil : data
        connection.send(
            content: payload,
            contentContext: context,
            isComplete: true,
            completion: .contentProcessed { error in
                completion(error)
            }
        )
    }

    func cancel() {
        lock.lock()
        if isCancelled {
            lock.unlock()
            return
        }
        isCancelled = true
        lock.unlock()
        connection.cancel()
    }
}

/// 基于 POSIX 非阻塞回环 TCP 套接字的字节通道实现，提供 `SO_NOSIGPIPE`、`TCP_NODELAY`、半关闭与安全 fd 生命周期管理。
final class LoopbackTcpByteChannel: AwdlByteChannel, @unchecked Sendable {
    let localPort: UInt16
    let peerPort: UInt16

    private let queue: DispatchQueue
    private var fd: Int32
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var isClosed = false

    private var pendingReadMaxLength: Int?
    private var pendingReadCompletion: (@Sendable (Data?, Bool, Error?) -> Void)?

    private struct WriteRequest {
        let data: Data
        let isComplete: Bool
        let completion: @Sendable (Error?) -> Void
    }

    private var pendingWrites: [WriteRequest] = []
    private var pendingWriteOffset = 0
    private var finalWriteQueued = false

    private var pendingSourceCancels: Int = 0

    init(fileDescriptor: Int32, queueLabel: String = "com.dropcat.awdl.tcp-channel") throws {
        Self.configureSocket(fileDescriptor)
        self.fd = fileDescriptor
        self.queue = DispatchQueue(label: queueLabel)
        self.localPort = Self.extractLocalPort(fileDescriptor)
        self.peerPort = Self.extractPeerPort(fileDescriptor)
    }

    static func connectLoopback(
        port: UInt16,
        timeoutSeconds: TimeInterval = 5.0,
        onPreBoundLocalPort: (@Sendable (UInt16) -> Void)? = nil,
        onConnectFailed: (@Sendable (UInt16) -> Void)? = nil
    ) throws -> LoopbackTcpByteChannel {
        guard port > 0 else {
            throw AwdlBridgeError.invalidTargetPort
        }
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AwdlBridgeError.loopbackConnectFailed(errno)
        }
        configureSocket(fd)

        var preBoundPort: UInt16 = 0
        if let onPreBoundLocalPort {
            var localAddr = sockaddr_in()
            localAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            localAddr.sin_family = sa_family_t(AF_INET)
            localAddr.sin_port = 0
            localAddr.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bindResult = withUnsafePointer(to: &localAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if bindResult != 0 {
                let err = errno
                Darwin.close(fd)
                throw AwdlBridgeError.loopbackBindFailed(err)
            }
            preBoundPort = extractLocalPort(fd)
            if preBoundPort > 0 {
                onPreBoundLocalPort(preBoundPort)
            }
        }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if connectResult != 0 {
            let err = errno
            if err != EINPROGRESS {
                if preBoundPort > 0 {
                    onConnectFailed?(preBoundPort)
                }
                Darwin.close(fd)
                throw AwdlBridgeError.loopbackConnectFailed(err)
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let timeoutMs = max(100, Int32(timeoutSeconds * 1000))
            let pollRes = Darwin.poll(&pfd, 1, timeoutMs)
            if pollRes <= 0 {
                let pollErr = pollRes == 0 ? ETIMEDOUT : errno
                if preBoundPort > 0 {
                    onConnectFailed?(preBoundPort)
                }
                Darwin.close(fd)
                throw AwdlBridgeError.loopbackConnectFailed(pollErr)
            }
            var soError: Int32 = 0
            var soLen = socklen_t(MemoryLayout<Int32>.size)
            if Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soLen) != 0 || soError != 0 {
                if preBoundPort > 0 {
                    onConnectFailed?(preBoundPort)
                }
                Darwin.close(fd)
                throw AwdlBridgeError.loopbackConnectFailed(soError != 0 ? soError : errno)
            }
        }
        return try LoopbackTcpByteChannel(fileDescriptor: fd)
    }

    static func configureSocket(_ fd: Int32) {
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    static func extractLocalPort(_ fd: Int32) -> UInt16 {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let rc = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &len)
            }
        }
        guard rc == 0 else { return 0 }
        return UInt16(bigEndian: addr.sin_port)
    }

    static func extractPeerPort(_ fd: Int32) -> UInt16 {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let rc = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getpeername(fd, sockPtr, &len)
            }
        }
        guard rc == 0 else { return 0 }
        return UInt16(bigEndian: addr.sin_port)
    }

    func receive(maxLength: Int, completion: @escaping @Sendable (Data?, Bool, Error?) -> Void) {
        let clamped = max(1, maxLength)
        queue.async { [weak self] in
            guard let self else {
                completion(nil, true, nil)
                return
            }
            if self.isClosed || self.fd < 0 {
                completion(nil, true, nil)
                return
            }
            self.pendingReadMaxLength = clamped
            self.pendingReadCompletion = completion
            self.attemptReadLocked()
        }
    }

    func send(data: Data, isComplete: Bool, completion: @escaping @Sendable (Error?) -> Void) {
        queue.async { [weak self] in
            guard let self else {
                completion(NSError(domain: NSPOSIXErrorDomain, code: Int(ECANCELED)))
                return
            }
            guard !self.isClosed, self.fd >= 0, !self.finalWriteQueued else {
                completion(NSError(domain: NSPOSIXErrorDomain, code: Int(ECANCELED)))
                return
            }
            self.finalWriteQueued = isComplete
            self.pendingWrites.append(WriteRequest(data: data, isComplete: isComplete, completion: completion))
            if self.writeSource == nil {
                self.attemptWriteLocked()
            }
        }
    }

    func cancel() {
        queue.async { [weak self] in
            self?.closeLocked()
        }
    }

    private func attemptReadLocked() {
        guard !isClosed, fd >= 0, let maxLen = pendingReadMaxLength, let completion = pendingReadCompletion else {
            return
        }
        var buffer = [UInt8](repeating: 0, count: maxLen)
        let n = buffer.withUnsafeMutableBytes { raw -> ssize_t in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.read(fd, base, maxLen)
        }
        if n > 0 {
            let chunk = Data(buffer.prefix(n))
            pendingReadMaxLength = nil
            pendingReadCompletion = nil
            cancelReadSourceLocked()
            completion(chunk, false, nil)
        } else if n == 0 {
            pendingReadMaxLength = nil
            pendingReadCompletion = nil
            cancelReadSourceLocked()
            completion(nil, true, nil)
        } else {
            let err = errno
            if err == EAGAIN || err == EWOULDBLOCK {
                armReadSourceLocked()
            } else {
                pendingReadMaxLength = nil
                pendingReadCompletion = nil
                cancelReadSourceLocked()
                completion(nil, true, NSError(domain: NSPOSIXErrorDomain, code: Int(err)))
            }
        }
    }

    private func attemptWriteLocked() {
        guard !isClosed, fd >= 0 else { return }
        while let request = pendingWrites.first {
            while pendingWriteOffset < request.data.count {
                let remaining = request.data.count - pendingWriteOffset
                let written = request.data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.write(fd, base.advanced(by: pendingWriteOffset), remaining)
                }
                if written > 0 {
                    pendingWriteOffset += written
                    continue
                }
                let err = written == 0 ? EIO : errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK {
                    armWriteSourceLocked()
                    return
                }
                closeLocked(writeError: err)
                return
            }

            pendingWrites.removeFirst()
            pendingWriteOffset = 0
            if request.isComplete {
                _ = Darwin.shutdown(fd, SHUT_WR)
            }
            request.completion(nil)
        }
        cancelWriteSourceLocked()
    }

    private func armReadSourceLocked() {
        guard readSource == nil, !isClosed, fd >= 0 else { return }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            self?.attemptReadLocked()
        }
        source.setCancelHandler { [weak self] in
            self?.onSourceCancelledLocked()
        }
        readSource = source
        source.resume()
    }

    private func armWriteSourceLocked() {
        guard writeSource == nil, !isClosed, fd >= 0 else { return }
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            self?.attemptWriteLocked()
        }
        source.setCancelHandler { [weak self] in
            self?.onSourceCancelledLocked()
        }
        writeSource = source
        source.resume()
    }

    private func cancelReadSourceLocked() {
        guard let src = readSource else { return }
        readSource = nil
        pendingSourceCancels += 1
        src.cancel()
    }

    private func cancelWriteSourceLocked() {
        guard let src = writeSource else { return }
        writeSource = nil
        pendingSourceCancels += 1
        src.cancel()
    }

    private func onSourceCancelledLocked() {
        pendingSourceCancels = max(0, pendingSourceCancels - 1)
        if isClosed && pendingSourceCancels == 0 && fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    private func closeLocked(writeError: Int32 = ECANCELED) {
        if isClosed { return }
        isClosed = true

        let readComp = pendingReadCompletion
        pendingReadCompletion = nil
        pendingReadMaxLength = nil

        let writes = pendingWrites
        pendingWrites = []
        pendingWriteOffset = 0

        cancelReadSourceLocked()
        cancelWriteSourceLocked()

        if pendingSourceCancels == 0 && fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }

        let error = NSError(domain: NSPOSIXErrorDomain, code: Int(writeError))
        for request in writes {
            request.completion(error)
        }
        readComp?(nil, true, nil)
    }

    deinit {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }
}

/// 单次使用的 `127.0.0.1:0` 回环监听抽象，用于出站 AWDL 桥接。
protocol SingleUseLoopbackListener: AnyObject, Sendable {
    var port: UInt16 { get }
    func acceptOnce(
        timeoutSeconds: TimeInterval,
        completion: @escaping @Sendable (Result<LoopbackTcpByteChannel, AwdlBridgeError>) -> Void
    )
    func cancel()
}

/// POSIX `127.0.0.1:0` 单次接受监听器实现；接受单个本地连接后立即停止监听。
final class PosixSingleUseLoopbackListener: SingleUseLoopbackListener, @unchecked Sendable {
    let port: UInt16
    private let queue = DispatchQueue(label: "com.dropcat.awdl.outbound-listener")
    private var listenFd: Int32
    private var acceptSource: DispatchSourceRead?
    private var timeoutWorkItem: DispatchWorkItem?
    private var completion: (@Sendable (Result<LoopbackTcpByteChannel, AwdlBridgeError>) -> Void)?
    private var finished = false
    private var waitingSourceCancel = false

    init(avoidingPort: UInt16 = 0) throws {
        var boundFd: Int32 = -1
        var boundPort: UInt16 = 0

        for _ in 0..<4 {
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw AwdlBridgeError.loopbackBindFailed(errno)
            }
            var one: Int32 = 1
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            let flags = Darwin.fcntl(fd, F_GETFL, 0)
            if flags >= 0 {
                _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")

            let bindRes = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindRes == 0 else {
                let err = errno
                Darwin.close(fd)
                throw AwdlBridgeError.loopbackBindFailed(err)
            }
            guard Darwin.listen(fd, 1) == 0 else {
                let err = errno
                Darwin.close(fd)
                throw AwdlBridgeError.loopbackBindFailed(err)
            }
            let assigned = LoopbackTcpByteChannel.extractLocalPort(fd)
            if assigned > 0 && assigned != avoidingPort {
                boundFd = fd
                boundPort = assigned
                break
            }
            Darwin.close(fd)
        }

        guard boundFd >= 0 && boundPort > 0 else {
            throw AwdlBridgeError.loopbackBindFailed(EADDRINUSE)
        }
        self.listenFd = boundFd
        self.port = boundPort
    }

    func acceptOnce(
        timeoutSeconds: TimeInterval,
        completion: @escaping @Sendable (Result<LoopbackTcpByteChannel, AwdlBridgeError>) -> Void
    ) {
        queue.async { [weak self] in
            guard let self else {
                completion(.failure(.disabled))
                return
            }
            if self.finished || self.listenFd < 0 {
                completion(.failure(.disabled))
                return
            }
            self.completion = completion

            let timeoutItem = DispatchWorkItem { [weak self] in
                self?.finishLocked(with: .failure(.acceptTimedOut))
            }
            self.timeoutWorkItem = timeoutItem
            self.queue.asyncAfter(deadline: .now() + max(0.05, timeoutSeconds), execute: timeoutItem)

            let source = DispatchSource.makeReadSource(fileDescriptor: self.listenFd, queue: self.queue)
            source.setEventHandler { [weak self] in
                self?.tryAcceptLocked()
            }
            source.setCancelHandler { [weak self] in
                guard let self else { return }
                self.waitingSourceCancel = false
                if self.listenFd >= 0 {
                    Darwin.close(self.listenFd)
                    self.listenFd = -1
                }
            }
            self.acceptSource = source
            source.resume()
            self.tryAcceptLocked()
        }
    }

    func cancel() {
        queue.async { [weak self] in
            self?.finishLocked(with: .failure(.disabled))
        }
    }

    private func tryAcceptLocked() {
        guard !finished, listenFd >= 0 else { return }
        var peerAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let clientFd = withUnsafeMutablePointer(to: &peerAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.accept(listenFd, sockPtr, &len)
            }
        }
        if clientFd >= 0 {
            do {
                let channel = try LoopbackTcpByteChannel(fileDescriptor: clientFd)
                finishLocked(with: .success(channel))
            } catch {
                Darwin.close(clientFd)
                finishLocked(with: .failure(.loopbackConnectFailed(errno)))
            }
        } else {
            let err = errno
            if err != EAGAIN && err != EWOULDBLOCK && err != EINTR {
                finishLocked(with: .failure(.loopbackConnectFailed(err)))
            }
        }
    }

    private func finishLocked(with result: Result<LoopbackTcpByteChannel, AwdlBridgeError>) {
        guard !finished else { return }
        finished = true
        timeoutWorkItem?.cancel()
        timeoutWorkItem = nil

        let comp = completion
        completion = nil

        if let src = acceptSource {
            acceptSource = nil
            waitingSourceCancel = true
            src.cancel()
        } else if !waitingSourceCancel && listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }

        comp?(result)
    }

    deinit {
        if listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }
    }
}

/// 有界双向流水线：每方向最多八块（默认 512 KiB），窗口满时才暂停读取。
final class BidirectionalBytePump: @unchecked Sendable {
    private struct Direction {
        var receiving = false
        var inFlight = 0
        var receivedEOF = false

        var finished: Bool { receivedEOF && inFlight == 0 }
    }

    static let maxInFlightChunks = 8
    private let left: AwdlByteChannel
    private let right: AwdlByteChannel
    private let chunkSize: Int
    private let idleTimeout: TimeInterval
    private let halfCloseTimeout: TimeInterval
    private let queue = DispatchQueue(label: "com.dropcat.awdl.pump")

    private var onClosed: (@Sendable () -> Void)?
    private var directions = [Direction(), Direction()]
    private var closed = false
    private var idleTimer: DispatchSourceTimer?
    private var idleDeadline = DispatchTime.now()

    init(
        left: AwdlByteChannel,
        right: AwdlByteChannel,
        chunkSize: Int = 64 * 1024,
        idleTimeout: TimeInterval = 300.0,
        halfCloseTimeout: TimeInterval = 5.0,
        onClosed: (@Sendable () -> Void)? = nil
    ) {
        self.left = left
        self.right = right
        self.chunkSize = max(1024, chunkSize)
        self.idleTimeout = max(0.05, idleTimeout)
        self.halfCloseTimeout = max(0.05, min(self.idleTimeout, halfCloseTimeout))
        self.onClosed = onClosed
    }

    func start() {
        queue.async { [weak self] in
            guard let self, !self.closed, self.idleTimer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.setEventHandler { [weak self] in
                guard let self, !self.closed else { return }
                if .now() >= self.idleDeadline {
                    self.closeBothLocked()
                } else {
                    self.idleTimer?.schedule(deadline: self.idleDeadline)
                }
            }
            self.idleTimer = timer
            self.noteActivityLocked()
            timer.schedule(deadline: self.idleDeadline)
            timer.resume()
            self.pumpStep(0)
            self.pumpStep(1)
        }
    }

    func cancel() {
        queue.async { [weak self] in
            self?.closeBothLocked()
        }
    }

    private func pumpStep(_ index: Int) {
        let direction = directions[index]
        guard !direction.receivedEOF, !direction.receiving,
              direction.inFlight < Self.maxInFlightChunks else { return }
        directions[index].receiving = true
        let source = index == 0 ? left : right

        source.receive(maxLength: chunkSize) { [weak self] data, isComplete, error in
            self?.queue.async { [weak self] in
                guard let self, !self.closed else { return }
                self.directions[index].receiving = false
                if error != nil {
                    self.closeBothLocked()
                    return
                }
                if isComplete || data?.isEmpty == false {
                    self.noteActivityLocked()
                    self.directions[index].receivedEOF = isComplete
                    self.directions[index].inFlight += 1
                    let destination = index == 0 ? self.right : self.left
                    // 按接收顺序提交，包括最后的半关闭；完成回调只释放窗口名额。
                    destination.send(data: data ?? Data(), isComplete: isComplete) { [weak self] sendError in
                        self?.queue.async { [weak self] in
                            guard let self, !self.closed else { return }
                            if sendError != nil {
                                self.closeBothLocked()
                                return
                            }
                            self.directions[index].inFlight -= 1
                            self.noteActivityLocked()
                            if self.directions[0].finished && self.directions[1].finished {
                                self.closeBothLocked()
                            } else {
                                self.pumpStep(index)
                            }
                        }
                    }
                }
                self.pumpStep(index)
            }
        }
    }

    private func noteActivityLocked() {
        let isHalfClosed = directions[0].finished != directions[1].finished
        let timeout = isHalfClosed ? halfCloseTimeout : idleTimeout
        let nextDeadline = DispatchTime.now() + timeout
        idleDeadline = nextDeadline
        if isHalfClosed {
            idleTimer?.schedule(deadline: nextDeadline)
        }
    }

    private func closeBothLocked() {
        guard !closed else { return }
        closed = true
        idleTimer?.cancel()
        idleTimer = nil

        left.cancel()
        right.cancel()

        let callback = onClosed
        onClosed = nil
        callback?()
    }
}

/// 统一管理入站与出站 AWDL 回环字节桥接，维护并发限额、端口映射与优雅关闭边界。
final class AwdlBridgeManager: @unchecked Sendable {
    typealias LoopbackClientFactory = @Sendable (UInt16, TimeInterval) throws -> LoopbackTcpByteChannel
    typealias OutboundListenerFactory = @Sendable (UInt16) throws -> SingleUseLoopbackListener
    typealias RemoteChannelFactory = @Sendable (NWEndpoint, TimeInterval, @escaping @Sendable (Result<AwdlByteChannel, AwdlBridgeError>) -> Void) -> Void

    private struct ActiveBridge {
        let id: UUID
        let pump: BidirectionalBytePump
        let loopbackPort: UInt16
    }

    private struct PendingOutbound {
        let id: UUID
        let peerKey: String
        let listener: SingleUseLoopbackListener
    }

    private let config: AwdlBridgeConfig
    private let loopbackClientFactory: LoopbackClientFactory?
    private let outboundListenerFactory: OutboundListenerFactory
    private let remoteChannelFactory: RemoteChannelFactory

    private let lock = NSLock()
    private let activeGroup = DispatchGroup()
    private var acceptingNewBridges = true
    private var rustListenPort: UInt16 = 0
    private var activeBridges: [UUID: ActiveBridge] = [:]
    private var pendingOutbounds: [UUID: PendingOutbound] = [:]
    /// 记录曾由 AWDL 桥接使用的本地回环端口（含最近已关闭连接端口的短时缓存），供界面把 `127.0.0.1:<port>` 改写为「AWDL 点对点」。
    private var awdlLoopbackPorts: Set<UInt16> = []
    private var onActiveCountChanged: (@Sendable (Int) -> Void)?
    private var onRegisterLoopbackPort: (@Sendable (UInt16, String?) -> Void)?
    private var onUnregisterLoopbackPort: (@Sendable (UInt16) -> Void)?

    init(
        config: AwdlBridgeConfig = AwdlBridgeConfig(),
        loopbackClientFactory: LoopbackClientFactory? = nil,
        outboundListenerFactory: @escaping OutboundListenerFactory = { avoidPort in
            try PosixSingleUseLoopbackListener(avoidingPort: avoidPort)
        },
        remoteChannelFactory: @escaping RemoteChannelFactory = { endpoint, timeout, completion in
            AwdlBridgeManager.defaultRemoteChannelFactory(endpoint: endpoint, timeout: timeout, completion: completion)
        }
    ) {
        self.config = config
        self.loopbackClientFactory = loopbackClientFactory
        self.outboundListenerFactory = outboundListenerFactory
        self.remoteChannelFactory = remoteChannelFactory
    }

    func setOnActiveCountChanged(_ handler: (@Sendable (Int) -> Void)?) {
        lock.lock()
        onActiveCountChanged = handler
        lock.unlock()
    }

    /// 绑定 Rust 核心 `TransportRegistry` 登记/注销回调：
    /// 入站桥接在 `connect` 本机监听端口前预绑定源端口登记，出站桥接在返回监听端口前登记，断开时释放。
    func setLoopbackTransportRegistrationCallbacks(
        register: (@Sendable (UInt16, String?) -> Void)?,
        unregister: (@Sendable (UInt16) -> Void)?
    ) {
        lock.lock()
        onRegisterLoopbackPort = register
        onUnregisterLoopbackPort = unregister
        lock.unlock()
    }

    func configureRustListenPort(_ port: UInt16) {
        lock.lock()
        rustListenPort = port
        lock.unlock()
    }

    /// 控制是否允许新建入站/出站桥接；设为 `false` 时立即清理未连入的等待监听器，但保持已建立连接至自然断开。
    func setAcceptingNewBridges(_ accepting: Bool) {
        lock.lock()
        acceptingNewBridges = accepting
        let toCancel: [SingleUseLoopbackListener]
        let unregister = onUnregisterLoopbackPort
        if !accepting {
            toCancel = pendingOutbounds.values.map(\.listener)
            pendingOutbounds.removeAll()
        } else {
            toCancel = []
        }
        lock.unlock()

        for listener in toCancel {
            let port = listener.port
            listener.cancel()
            if port > 0 {
                unregister?(port)
            }
        }
    }

    var activeBridgeCount: Int {
        lock.lock()
        let count = activeBridges.count
        lock.unlock()
        return count
    }

    var pendingOutboundCount: Int {
        lock.lock()
        let count = pendingOutbounds.count
        lock.unlock()
        return count
    }

    func isKnownAwdlLoopbackPort(_ port: UInt16) -> Bool {
        lock.lock()
        let found = awdlLoopbackPorts.contains(port)
        lock.unlock()
        return found
    }

    func registeredLoopbackPortsSnapshot() -> Set<UInt16> {
        lock.lock()
        let snapshot = awdlLoopbackPorts
        lock.unlock()
        return snapshot
    }

    /// 入站桥接：接受 AWDL 通道，仅连接到本机 `127.0.0.1:<rustListenPort>` 并双向转发字节。
    @discardableResult
    func handleInbound(remoteChannel: AwdlByteChannel) -> Result<UInt16, AwdlBridgeError> {
        lock.lock()
        let allowed = acceptingNewBridges
        let targetPort = rustListenPort
        let currentCount = activeBridges.count
        let registerCb = onRegisterLoopbackPort
        let unregisterCb = onUnregisterLoopbackPort
        lock.unlock()

        guard allowed else {
            remoteChannel.cancel()
            return .failure(.disabled)
        }
        guard targetPort > 0 else {
            remoteChannel.cancel()
            return .failure(.invalidTargetPort)
        }
        guard currentCount < config.maxConcurrentBridges else {
            remoteChannel.cancel()
            return .failure(.concurrencyLimitReached)
        }

        let localChannel: LoopbackTcpByteChannel
        do {
            if let customFactory = loopbackClientFactory {
                localChannel = try customFactory(targetPort, config.handshakeTimeout)
                if localChannel.localPort > 0 {
                    registerCb?(localChannel.localPort, nil)
                }
            } else {
                // 预绑定 127.0.0.1:0 源端口并在 connect 前先向 Rust TransportRegistry 登记为 AWDL，消除竞态。
                localChannel = try LoopbackTcpByteChannel.connectLoopback(
                    port: targetPort,
                    timeoutSeconds: config.handshakeTimeout,
                    onPreBoundLocalPort: { boundPort in
                        registerCb?(boundPort, nil)
                    },
                    onConnectFailed: { boundPort in
                        unregisterCb?(boundPort)
                    }
                )
            }
        } catch let bridgeErr as AwdlBridgeError {
            remoteChannel.cancel()
            return .failure(bridgeErr)
        } catch {
            remoteChannel.cancel()
            return .failure(.loopbackConnectFailed(ECONNREFUSED))
        }

        let loopbackClientPort = localChannel.localPort
        let registered = registerAndStartPump(
            left: remoteChannel,
            right: localChannel,
            loopbackPort: loopbackClientPort
        )
        if !registered {
            if loopbackClientPort > 0 {
                unregisterCb?(loopbackClientPort)
            }
            remoteChannel.cancel()
            localChannel.cancel()
            return .failure(.concurrencyLimitReached)
        }
        return .success(loopbackClientPort)
    }

    /// 出站桥接：创建仅绑定 `127.0.0.1:0` 的临时监听器，待 Rust 连入后建立到对端 AWDL 端点的连接并双向转发。
    func prepareOutboundBridge(
        to endpoint: NWEndpoint,
        peerKey: String
    ) -> Result<ManualEndpoint, AwdlBridgeError> {
        lock.lock()
        let allowed = acceptingNewBridges
        let avoidPort = rustListenPort
        let totalInUse = activeBridges.count + pendingOutbounds.count
        let peerPending = pendingOutbounds.values.filter { $0.peerKey == peerKey }.count
        lock.unlock()

        guard allowed else {
            return .failure(.disabled)
        }
        guard totalInUse < config.maxConcurrentBridges,
              peerPending < config.maxOutboundPendingPerPeer else {
            return .failure(.concurrencyLimitReached)
        }

        let listener: SingleUseLoopbackListener
        do {
            listener = try outboundListenerFactory(avoidPort)
        } catch let err as AwdlBridgeError {
            return .failure(err)
        } catch {
            return .failure(.loopbackBindFailed(EADDRINUSE))
        }

        let bridgePort = listener.port
        if bridgePort == 0 || bridgePort == avoidPort {
            listener.cancel()
            return .failure(.loopbackBindFailed(EADDRINUSE))
        }

        let pendingId = UUID()
        lock.lock()
        if !acceptingNewBridges || (activeBridges.count + pendingOutbounds.count) >= config.maxConcurrentBridges {
            lock.unlock()
            listener.cancel()
            return .failure(!acceptingNewBridges ? .disabled : .concurrencyLimitReached)
        }
        pendingOutbounds[pendingId] = PendingOutbound(id: pendingId, peerKey: peerKey, listener: listener)
        awdlLoopbackPorts.insert(bridgePort)
        let registerCb = onRegisterLoopbackPort
        lock.unlock()

        // 在返回回环端点给 Rust 发起 connect 前，先登记该监听端口为 AWDL。
        registerCb?(bridgePort, peerKey)

        listener.acceptOnce(timeoutSeconds: config.outboundAcceptTimeout) { [weak self] acceptResult in
            guard let self else { return }
            self.lock.lock()
            let removed = self.pendingOutbounds.removeValue(forKey: pendingId)
            let stillAccepting = self.acceptingNewBridges
            let unregisterCb = self.onUnregisterLoopbackPort
            self.lock.unlock()

            guard removed != nil else {
                if case .success(let ch) = acceptResult {
                    ch.cancel()
                }
                unregisterCb?(bridgePort)
                return
            }

            switch acceptResult {
            case .failure:
                unregisterCb?(bridgePort)
                return
            case .success(let localChannel):
                guard stillAccepting else {
                    localChannel.cancel()
                    unregisterCb?(bridgePort)
                    return
                }
                self.remoteChannelFactory(endpoint, self.config.handshakeTimeout) { [weak self] remoteResult in
                    guard let self else {
                        localChannel.cancel()
                        unregisterCb?(bridgePort)
                        return
                    }
                    switch remoteResult {
                    case .failure:
                        localChannel.cancel()
                        unregisterCb?(bridgePort)
                    case .success(let remoteChannel):
                        if !self.registerAndStartPump(
                            left: localChannel,
                            right: remoteChannel,
                            loopbackPort: bridgePort
                        ) {
                            localChannel.cancel()
                            remoteChannel.cancel()
                            unregisterCb?(bridgePort)
                        }
                    }
                }
            }
        }

        return .success(ManualEndpoint(host: "127.0.0.1", port: bridgePort, isIPv6: false))
    }

    /// 停止全部等待与活跃桥接并同步等待回调退出（用于应用关闭或网络运行时停止）。
    func stopAll(drainTimeout: TimeInterval = 2.0) {
        lock.lock()
        acceptingNewBridges = false
        let listeners = pendingOutbounds.values.map(\.listener)
        pendingOutbounds.removeAll()
        let pumps = activeBridges.values.map(\.pump)
        let unregisterCb = onUnregisterLoopbackPort
        lock.unlock()

        for listener in listeners {
            let port = listener.port
            listener.cancel()
            if port > 0 {
                unregisterCb?(port)
            }
        }
        for pump in pumps {
            pump.cancel()
        }
        _ = activeGroup.wait(timeout: .now() + drainTimeout)

        lock.lock()
        activeBridges.removeAll()
        awdlLoopbackPorts.removeAll()
        lock.unlock()
    }

    private func registerAndStartPump(
        left: AwdlByteChannel,
        right: AwdlByteChannel,
        loopbackPort: UInt16
    ) -> Bool {
        let bridgeId = UUID()
        var handler: (@Sendable (Int) -> Void)?
        var newCount = 0

        lock.lock()
        guard acceptingNewBridges, activeBridges.count < config.maxConcurrentBridges else {
            lock.unlock()
            return false
        }
        activeGroup.enter()
        let pump = BidirectionalBytePump(
            left: left,
            right: right,
            chunkSize: config.chunkSize,
            idleTimeout: config.idleTimeout
        ) { [weak self] in
            self?.finishBridge(id: bridgeId)
        }
        activeBridges[bridgeId] = ActiveBridge(id: bridgeId, pump: pump, loopbackPort: loopbackPort)
        if loopbackPort > 0 {
            awdlLoopbackPorts.insert(loopbackPort)
        }
        newCount = activeBridges.count
        handler = onActiveCountChanged
        lock.unlock()

        handler?(newCount)
        pump.start()
        return true
    }

    private func finishBridge(id: UUID) {
        lock.lock()
        let removed = activeBridges.removeValue(forKey: id)
        let newCount = activeBridges.count
        let handler = onActiveCountChanged
        let unregisterCb = onUnregisterLoopbackPort
        lock.unlock()

        if let removed {
            if removed.loopbackPort > 0 {
                unregisterCb?(removed.loopbackPort)
            }
            activeGroup.leave()
            handler?(newCount)
        }
    }

    static func defaultRemoteChannelFactory(
        endpoint: NWEndpoint,
        timeout: TimeInterval,
        completion: @escaping @Sendable (Result<AwdlByteChannel, AwdlBridgeError>) -> Void
    ) {
        let queue = DispatchQueue(label: "com.dropcat.awdl.outbound-conn")
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let connection = NWConnection(to: endpoint, using: parameters)

        final class OnceBox: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            private var timer: DispatchWorkItem?
            func setTimer(_ item: DispatchWorkItem) {
                lock.lock()
                timer = item
                lock.unlock()
            }
            func finish(_ block: () -> Void) {
                lock.lock()
                if done {
                    lock.unlock()
                    return
                }
                done = true
                let t = timer
                timer = nil
                lock.unlock()
                t?.cancel()
                block()
            }
        }

        let once = OnceBox()
        let timer = DispatchWorkItem {
            once.finish {
                connection.stateUpdateHandler = nil
                connection.cancel()
                completion(.failure(.remoteConnectionFailed("连接超时")))
            }
        }
        once.setTimer(timer)
        queue.asyncAfter(deadline: .now() + max(0.5, timeout), execute: timer)

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                once.finish {
                    connection.stateUpdateHandler = nil
                    let channel = NWConnectionByteChannel(connection: connection, queue: queue, startImmediately: false)
                    completion(.success(channel))
                }
            case .failed(let error):
                once.finish {
                    connection.stateUpdateHandler = nil
                    connection.cancel()
                    completion(.failure(.remoteConnectionFailed(error.localizedDescription)))
                }
            case .cancelled:
                once.finish {
                    connection.stateUpdateHandler = nil
                    completion(.failure(.remoteConnectionFailed("连接已取消")))
                }
            default:
                break
            }
        }
        connection.start(queue: queue)
    }
}
