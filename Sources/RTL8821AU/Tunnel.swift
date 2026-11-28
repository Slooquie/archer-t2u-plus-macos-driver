// utun: a virtual point-to-point interface that carries raw IP packets between macOS and this driver.
// Creating it needs root, so the live connection is started with sudo.
import Foundation
import Darwin

public enum TunnelError: Error, CustomStringConvertible {
    case failed(String)
    public var description: String { if case let .failed(m) = self { return m } else { return "" } }
}

public final class Tunnel {
    public let name: String
    let fd: Int32
    /// One receive buffer, reused for every read. The lock matters only when a tunnel outlives a connection: the
    /// reader thread of the old one may still be finishing a read while the next one starts.
    private var readBuffer = [UInt8](repeating: 0, count: 65536)
    private let readLock = NSLock()

    /// Create a new utun interface (kernel picks the unit number). Fails with "Operation not permitted" unless root.
    public init() throws {
        let s = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
        guard s >= 0 else { throw TunnelError.failed("socket: \(String(cString: strerror(errno)))") }
        var info = ctl_info()
        let ctlName = "com.apple.net.utun_control"
        withUnsafeMutableBytes(of: &info.ctl_name) { buf in
            for (i, b) in ctlName.utf8.enumerated() { buf[i] = b }
        }
        // CTLIOCGINFO = _IOWR('N', 3, struct ctl_info)
        guard ioctl(s, 0xC0644E03, &info) == 0 else {
            close(s); throw TunnelError.failed("CTLIOCGINFO: \(String(cString: strerror(errno)))")
        }
        var addr = sockaddr_ctl()
        addr.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size)
        addr.sc_family = UInt8(AF_SYSTEM)
        addr.ss_sysaddr = UInt16(AF_SYS_CONTROL)
        addr.sc_id = info.ctl_id
        addr.sc_unit = 0
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size)) }
        }
        guard rc == 0 else {
            let e = String(cString: strerror(errno)); close(s)
            throw TunnelError.failed("cannot create utun: \(e) (run with sudo)")
        }
        var ifname = [CChar](repeating: 0, count: 32)
        var len = socklen_t(32)
        guard getsockopt(s, SYSPROTO_CONTROL, 2 /* UTUN_OPT_IFNAME */, &ifname, &len) == 0 else {
            close(s); throw TunnelError.failed("utun name: \(String(cString: strerror(errno)))")
        }
        fd = s
        name = String(cString: ifname)
    }

    deinit { close(fd) }


    /// Read one IPv4 packet written by the system to this interface (4 byte address family header removed).
    /// Returns nil after `timeoutMs` without a packet, so callers can check whether they should stop.
    public func readPacket(timeoutMs: Int32 = 200) throws -> [UInt8]? {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = poll(&pfd, 1, timeoutMs)
        if ready == 0 { return nil }
        if ready < 0 { if errno == EINTR { return nil }; throw TunnelError.failed("poll: \(String(cString: strerror(errno)))") }
        readLock.lock(); defer { readLock.unlock() }
        let n = readBuffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        if n < 0 { if errno == EINTR || errno == EAGAIN { return nil }; throw TunnelError.failed("read: \(String(cString: strerror(errno)))") }
        guard n > 4 else { return nil }
        let family = UInt32(readBuffer[0]) << 24 | UInt32(readBuffer[1]) << 16 | UInt32(readBuffer[2]) << 8 | UInt32(readBuffer[3])
        guard family == UInt32(AF_INET) else { return nil }        // IPv4 only for now
        return Array(readBuffer[4..<n])
    }

    /// Hand an IPv4 packet to the system. The 4 byte address family header and the packet go out in one writev,
    /// so the packet is not copied.
    public func writePacket(_ ip: [UInt8]) throws {
        let family = UInt32(AF_INET).bigEndian
        let n = withUnsafeBytes(of: family) { header in
            ip.withUnsafeBytes { packet in
                var parts = [iovec(iov_base: UnsafeMutableRawPointer(mutating: header.baseAddress), iov_len: header.count),
                             iovec(iov_base: UnsafeMutableRawPointer(mutating: packet.baseAddress), iov_len: packet.count)]
                return writev(fd, &parts, 2)
            }
        }
        if n < 0 { throw TunnelError.failed("write: \(String(cString: strerror(errno)))") }
    }

    private static func run(_ path: String, _ args: [String]) throws {
        _ = try output(path, args)
    }

    private static func output(_ path: String, _ args: [String]) throws -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe(); p.standardError = pipe; p.standardOutput = pipe
        try p.run()
        let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        if p.terminationStatus != 0 { throw TunnelError.failed("\(path) \(args.joined(separator: " ")) failed: \(out)") }
        return out
    }

    /// Give the interface its address. `peer` is the gateway (utun is point to point).
    public func configure(address: String, peer: String, netmask: String, mtu: Int = 1400) throws {
        try Self.run("/sbin/ifconfig", [name, "inet", address, peer, "netmask", netmask, "mtu", String(mtu), "up"])
    }

    /// True when the route the system uses for `peer` is a host route through this interface.
    public func ownsPeerRoute(_ peer: String) -> Bool {
        guard let out = try? Self.output("/sbin/route", ["-n", "get", "-host", peer]) else { return false }
        var fields: [String: String] = [:]
        for line in out.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2 { fields[parts[0].trimmingCharacters(in: .whitespaces)] = parts[1].trimmingCharacters(in: .whitespaces) }
        }
        return fields["destination"] == peer && fields["interface"] == name && fields["flags"]?.contains("HOST") == true
    }

    /// Withdraw the host route to the peer that `configure` installs, so traffic for that address goes the normal
    /// way until `restorePeerRoute`. The address stays, so sockets bound to it are not aborted, and the
    /// interface-scoped default route stays too (it applies only to traffic bound to this interface). The route is
    /// deleted only if it is ours (another VPN may own a host route to the same address), and the result is checked.
    public func removePeerRoute(_ peer: String) throws {
        guard ownsPeerRoute(peer) else { throw TunnelError.failed("the host route to \(peer) does not go through \(name)") }
        try Self.run("/sbin/route", ["-n", "delete", "-host", peer, "-interface", name])
        if ownsPeerRoute(peer) { throw TunnelError.failed("the host route to \(peer) through \(name) is still there") }
    }

    /// Put back the route `removePeerRoute` withdrew, leaving the address alone.
    public func restorePeerRoute(_ peer: String) throws {
        try Self.run("/sbin/route", ["-n", "add", "-host", peer, "-interface", name])
        guard ownsPeerRoute(peer) else { throw TunnelError.failed("the host route to \(peer) did not take effect on \(name)") }
    }

    /// A default route that only applies to traffic explicitly bound to this interface (for example
    /// `curl --interface utunN`). It does not change the system's normal default route.
    public func addScopedDefaultRoute(gateway: String) throws {
        try Self.run("/sbin/route", ["-n", "add", "-ifscope", name, "default", gateway])
    }

    public func addRoute(network: String, mask: String) throws {
        try Self.run("/sbin/route", ["-n", "add", "-net", network, "-netmask", mask, "-interface", name])
    }
}
