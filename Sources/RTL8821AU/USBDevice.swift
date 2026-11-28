// Thin wrapper over IOUSBHost for the dongle. Works from a normal, unprivileged
// process as long as no kernel driver has claimed the device.
import Foundation
import IOKit
import IOUSBHost

public enum USBError: Error, CustomStringConvertible {
    case notFound(vid: Int, pid: Int)
    case openFailed(String)
    case transfer(String)

    public var description: String {
        switch self {
        case let .notFound(vid, pid): return "USB device \(String(vid, radix: 16)):\(String(pid, radix: 16)) not found"
        case let .openFailed(m): return "cannot open USB device: \(m)"
        case let .transfer(m): return "USB transfer failed: \(m)"
        }
    }
}

public final class USBDevice {
    public let device: IOUSBHostDevice

    public init(vendorID: Int, productID: Int) throws {
        let matching = IOUSBHostDevice.__createMatchingDictionary(
            withVendorID: NSNumber(value: vendorID), productID: NSNumber(value: productID),
            bcdDevice: nil, deviceClass: nil, deviceSubclass: nil,
            deviceProtocol: nil, speed: nil, productIDArray: nil).takeUnretainedValue()
        // IOServiceGetMatchingService consumes one reference to the dictionary.
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        guard service != 0 else { throw USBError.notFound(vid: vendorID, pid: productID) }
        defer { IOObjectRelease(service) }
        do {
            device = try IOUSBHostDevice(__ioService: service, options: [], queue: nil, interestHandler: nil)
        } catch {
            throw USBError.openFailed("\(error)")
        }
    }

    /// Vendor control transfer, device to host.
    public func vendorRead(request: UInt8, value: UInt16, index: UInt16 = 0, length: Int,
                           timeout: TimeInterval = 0.25) throws -> [UInt8] {
        let data = NSMutableData(length: length)!
        var done = 0
        let req = IOUSBDeviceRequest(bmRequestType: 0xC0, bRequest: request, wValue: value,
                                     wIndex: index, wLength: UInt16(length))
        do {
            try device.__send(req, data: data, bytesTransferred: &done, completionTimeout: timeout)
        } catch {
            throw USBError.transfer("read 0x\(String(value, radix: 16)): \(error)")
        }
        return Array(UnsafeBufferPointer(start: data.bytes.assumingMemoryBound(to: UInt8.self), count: done))
    }

    /// Vendor control transfer, host to device.
    public func vendorWrite(request: UInt8, value: UInt16, index: UInt16 = 0, data bytes: [UInt8],
                            timeout: TimeInterval = 0.25) throws {
        let data = NSMutableData(bytes: bytes, length: bytes.count)
        var done = 0
        let req = IOUSBDeviceRequest(bmRequestType: 0x40, bRequest: request, wValue: value,
                                     wIndex: index, wLength: UInt16(bytes.count))
        do {
            try device.__send(req, data: data, bytesTransferred: &done, completionTimeout: timeout)
        } catch {
            throw USBError.transfer("write 0x\(String(value, radix: 16)): \(error)")
        }
    }

    /// Raw configuration descriptor bytes (all interfaces and endpoints).
    public func configurationDescriptorBytes() -> [UInt8] {
        guard let cfg = device.configurationDescriptor else { return [] }
        let total = Int(cfg.pointee.wTotalLength)
        let raw = UnsafeRawPointer(cfg).assumingMemoryBound(to: UInt8.self)
        return Array(UnsafeBufferPointer(start: raw, count: total))
    }

    public var deviceDescriptor: IOUSBDeviceDescriptor? { device.deviceDescriptor?.pointee }

    /// Release the device now instead of waiting for deallocation. The object is unusable afterwards.
    public func close() { device.destroy() }
}

// MARK: - Interface and bulk pipes

public final class USBPipe {
    let pipe: IOUSBHostPipe
    public let address: UInt8
    // Asynchronous writes: up to `maxQueued` requests are in flight at once, completions are counted under `cond`.
    static let maxQueued = 32
    private let slots = DispatchSemaphore(value: USBPipe.maxQueued)
    private let cond = NSCondition()
    private var queued = 0
    private var failure: Error?
    public private(set) var writesQueued = 0
    init(pipe: IOUSBHostPipe, address: UInt8) {
        self.pipe = pipe
        self.address = address
        // A previous process that was stopped in the middle of a transfer can leave the endpoint halted.
        try? pipe.clearStall()
    }

    /// Blocking bulk IN read. Returns the bytes received (empty on timeout).
    public func read(maxLength: Int, timeout: TimeInterval) throws -> [UInt8] {
        let data = NSMutableData(length: maxLength)!
        var done = 0
        do {
            try pipe.__sendIORequest(with: data, bytesTransferred: &done, completionTimeout: timeout)
        } catch let e as NSError {
            // kIOReturnTimeout (0xe00002d6) / kIOUSBTransactionTimeout (0xe0004051): nothing arrived in time.
            let code = UInt32(truncatingIfNeeded: e.code)
            if code == 0xe00002d6 || code == 0xe0004051 { return [] }
            throw USBError.transfer("bulk read 0x\(String(address, radix: 16)): \(e)")
        }
        return Array(UnsafeBufferPointer(start: data.bytes.assumingMemoryBound(to: UInt8.self), count: done))
    }

    /// Queue a bulk IN read into `buffer`. `completion` runs on the USB completion queue (serial, in submission
    /// order) with the IOReturn status and the byte count. Several can be outstanding at once.
    public func readAsync(into buffer: NSMutableData, timeout: TimeInterval = 0, completion: @escaping (IOReturn, Int) -> Void) throws {
        do {
            try pipe.enqueueIORequest(with: buffer, completionTimeout: timeout, completionHandler: { status, n in completion(status, Int(n)) })
        } catch {
            throw USBError.transfer("bulk read 0x\(String(address, radix: 16)): \(error)")
        }
    }

    /// Abort any pending requests (used to stop a reader thread blocked in `read`).
    public func abort() {
        try? pipe.__abort(with: .synchronous)
    }

    /// Queue a bulk OUT write and return as soon as it is submitted, so many frames can be in the controller's
    /// queue at once (the chip builds A-MPDUs from frames that are waiting together). Writes complete in order.
    /// Blocks only while `maxQueued` writes are already in flight. A failure of an earlier write is thrown here.
    public func writeAsync(_ bytes: [UInt8], timeout: TimeInterval = 2.0) throws {
        cond.lock(); let f = failure; cond.unlock()
        if let f { throw f }
        slots.wait()
        let data: NSMutableData? = bytes.isEmpty ? nil : NSMutableData(bytes: bytes, length: bytes.count)
        cond.lock(); queued += 1; writesQueued += 1; cond.unlock()
        do {
            try pipe.enqueueIORequest(with: data, completionTimeout: timeout, completionHandler: { [weak self] status, _ in
                guard let self else { return }
                self.cond.lock()
                if status != 0 && self.failure == nil {
                    self.failure = USBError.transfer("bulk write 0x\(String(self.address, radix: 16)): IOReturn 0x\(String(UInt32(bitPattern: status), radix: 16))")
                }
                self.queued -= 1
                self.cond.broadcast()
                self.cond.unlock()
                self.slots.signal()
            })
        } catch {
            cond.lock(); queued -= 1; cond.unlock()
            slots.signal()
            throw USBError.transfer("bulk write 0x\(String(address, radix: 16)): \(error)")
        }
    }

    /// Wait (up to `timeout`) until a write can be queued without blocking, without taking the slot. Lets a caller
    /// wait for the USB queue before it takes its own lock, so other threads are not held up behind a full queue.
    public func waitForRoom(timeout: TimeInterval = 2.0) {
        let end = Date().addingTimeInterval(timeout)
        cond.lock(); defer { cond.unlock() }
        while queued >= Self.maxQueued && Date() < end { _ = cond.wait(until: end) }
    }

    /// Wait until every queued write has completed (or `timeout` passes). Returns true if the queue is empty.
    @discardableResult
    public func drain(timeout: TimeInterval = 2.0) -> Bool {
        let end = Date().addingTimeInterval(timeout)
        cond.lock(); defer { cond.unlock() }
        while queued > 0 && Date() < end { _ = cond.wait(until: end) }
        return queued == 0
    }

    /// Blocking bulk OUT write.
    public func write(_ bytes: [UInt8], timeout: TimeInterval = 1.0) throws {
        let data = NSMutableData(bytes: bytes, length: bytes.count)
        var done = 0
        do {
            try pipe.__sendIORequest(with: data, bytesTransferred: &done, completionTimeout: timeout)
        } catch {
            throw USBError.transfer("bulk write 0x\(String(address, radix: 16)): \(error)")
        }
    }
}

public final class USBInterface {
    let iface: IOUSBHostInterface
    init(_ i: IOUSBHostInterface) { iface = i }

    func close() { iface.destroy() }

    public func pipe(address: UInt8) throws -> USBPipe {
        do { return USBPipe(pipe: try iface.copyPipe(withAddress: Int(address)), address: address) }
        catch { throw USBError.openFailed("pipe 0x\(String(address, radix: 16)): \(error)") }
    }
}

extension USBDevice {
    /// Open interface `number`. The device is configured (configuration 1) if the system has not done so yet.
    public func openInterface(_ number: Int = 0) throws -> USBInterface {
        func findInterfaceService() -> io_service_t? {
            var iter: io_iterator_t = 0
            guard IORegistryEntryGetChildIterator(device.ioService, kIOServicePlane, &iter) == KERN_SUCCESS else { return nil }
            defer { IOObjectRelease(iter) }
            while case let child = IOIteratorNext(iter), child != 0 {
                if IOObjectConformsTo(child, "IOUSBHostInterface") != 0 {
                    let num = IORegistryEntryCreateCFProperty(child, "bInterfaceNumber" as CFString, kCFAllocatorDefault, 0)?
                        .takeRetainedValue() as? Int
                    if num == number { return child }
                }
                IOObjectRelease(child)
            }
            return nil
        }
        var svc = findInterfaceService()
        if svc == nil {
            do { try device.__configure(withValue: 1, matchInterfaces: true) }
            catch { throw USBError.openFailed("configure: \(error)") }
            for _ in 0..<20 where svc == nil { usleep(50_000); svc = findInterfaceService() }
        }
        guard let service = svc else { throw USBError.openFailed("interface \(number) not found") }
        defer { IOObjectRelease(service) }
        do {
            return USBInterface(try IOUSBHostInterface(__ioService: service, options: [], queue: nil, interestHandler: nil))
        } catch { throw USBError.openFailed("interface \(number): \(error)") }
    }
}
