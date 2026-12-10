// SPDX-License-Identifier: GPL-3.0-only
import CoreGraphics
import Darwin
import Foundation
import Testing
@testable import VerificatorCore

@Suite("Event Tap And Open Files Tests")
struct EventTapAndOpenFilesTests {

    // MARK: - Event taps

    @Test("Keyboard mask helper recognises keyDown, keyUp and flagsChanged only")
    func keyboardMaskCoverage() {
        let keyDown = UInt64(1) << 10
        let keyUp = UInt64(1) << 11
        let flagsChanged = UInt64(1) << 12
        #expect(EventTapList.keyboardEventMask == keyDown | keyUp | flagsChanged)

        #expect(EventTapList.coversKeyboardEvents(keyDown))
        #expect(EventTapList.coversKeyboardEvents(keyUp))
        #expect(EventTapList.coversKeyboardEvents(flagsChanged))
        #expect(EventTapList.coversKeyboardEvents(UInt64.max))

        // Fare ve kaydırma olayları klavye sayılmaz.
        let leftMouseDown = UInt64(1) << 1
        let mouseMoved = UInt64(1) << 5
        let scrollWheel = UInt64(1) << 22
        #expect(!EventTapList.coversKeyboardEvents(0))
        #expect(!EventTapList.coversKeyboardEvents(leftMouseDown | mouseMoved | scrollWheel))
        #expect(!EventTapList.coversKeyboardEvents(UInt64.max & ~EventTapList.keyboardEventMask))
    }

    @Test("Raw option and location values map to enums and unknown values degrade safely")
    func rawValueMapping() {
        #expect(EventTapMode(rawOptions: 0) == .activeFilter)
        #expect(EventTapMode(rawOptions: 1) == .listenOnly)
        #expect(EventTapMode(rawOptions: 99) == .unknown)

        #expect(EventTapLocation(rawLocation: 0) == .hid)
        #expect(EventTapLocation(rawLocation: 1) == .session)
        #expect(EventTapLocation(rawLocation: 2) == .annotatedSession)
        #expect(EventTapLocation(rawLocation: 99) == .unknown)
    }

    @Test("Synthetic CGEventTapInformation maps to EventTapInfo without the live API")
    func syntheticStructMapping() throws {
        var raw = CGEventTapInformation()
        raw.eventTapID = 4242
        raw.tapPoint = .cgSessionEventTap
        raw.options = .listenOnly
        raw.eventsOfInterest = UInt64(1) << 10
        raw.tappingProcess = 111
        raw.processBeingTapped = 0
        raw.enabled = true

        let passive = EventTapInfo(raw)
        #expect(passive.tapID == 4242)
        #expect(passive.id == 4242)
        #expect(passive.tappingPID == 111)
        #expect(passive.targetPID == 0)
        #expect(passive.isSystemWide)
        #expect(passive.isEnabled)
        #expect(passive.mode == .listenOnly)
        #expect(passive.location == .session)
        #expect(passive.coversKeyboardEvents)

        raw.tapPoint = .cghidEventTap
        raw.options = .defaultTap
        raw.eventsOfInterest = UInt64(1) << 1
        raw.processBeingTapped = 222
        raw.enabled = false

        let active = EventTapInfo(raw)
        #expect(active.targetPID == 222)
        #expect(!active.isSystemWide)
        #expect(!active.isEnabled)
        #expect(active.mode == .activeFilter)
        #expect(active.location == .hid)
        #expect(!active.coversKeyboardEvents)

        let decoded = try JSONDecoder().decode(EventTapInfo.self, from: JSONEncoder().encode(passive))
        #expect(decoded == passive)
    }

    @Test("Live event tap read never crashes and returns internally consistent values")
    func liveEventTapSmoke() {
        switch EventTapList.read() {
        case .taps(let taps):
            #expect(Set(taps.map(\.tapID)).count == taps.count)
            for tap in taps {
                #expect(tap.coversKeyboardEvents == EventTapList.coversKeyboardEvents(tap.eventsOfInterest))
            }
        case .unavailable:
            // Grafik oturumu olmayan ortamlarda beklenen, çökmeyen sonuç.
            break
        }
    }

    // MARK: - Open files

    /// Geçici bir dosya açar ve çekirdeğin bildirdiği kanonik yolu (`F_GETPATH`) döndürür.
    private func openTemporaryFile(in directory: URL, name: String) throws -> (fd: Int32, path: String) {
        let url = directory.appendingPathComponent(name)
        try Data("fixture".utf8).write(to: url)
        let fd = open(url.path, O_RDONLY)
        try #require(fd >= 0)
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        try #require(fcntl(fd, F_GETPATH, &buffer) == 0)
        let path = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return (fd, path)
    }

    private func makeTemporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("OpenFiles-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    @Test("Open file of the current process is listed once even when opened twice")
    func ownOpenFileIsListedAndDeduplicated() throws {
        let directory = try makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let first = try openTemporaryFile(in: directory, name: "probe.txt")
        defer { close(first.fd) }
        let second = open(first.path, O_RDONLY)
        try #require(second >= 0)
        defer { close(second) }

        // Sınır yüksek tutulur; koşut testlerin açtığı dosyalar aranan yolu dışarıda bırakmamalı.
        guard case .files(let listing) = ProcessOpenFiles.read(pid: getpid(), limit: 100_000) else {
            Issue.record("Own process must be readable")
            return
        }
        #expect(listing.paths.filter { $0 == first.path }.count == 1)
        #expect(Set(listing.paths).count == listing.paths.count)
        #expect(!listing.paths.contains(""))
        #expect(!listing.isTruncated)
    }

    @Test("Entry cap is honoured and reported as truncation")
    func capIsHonoured() throws {
        let directory = try makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        var descriptors: [Int32] = []
        defer { descriptors.forEach { close($0) } }
        for index in 0..<3 {
            descriptors.append(try openTemporaryFile(in: directory, name: "cap-\(index).txt").fd)
        }

        guard case .files(let capped) = ProcessOpenFiles.read(pid: getpid(), limit: 2) else {
            Issue.record("Own process must be readable")
            return
        }
        #expect(capped.paths.count == 2)
        #expect(capped.isTruncated)

        guard case .files(let none) = ProcessOpenFiles.read(pid: getpid(), limit: 0) else {
            Issue.record("Own process must be readable")
            return
        }
        #expect(none.paths.isEmpty)
        #expect(none.isTruncated)
    }

    @Test("Absent and foreign processes are reported as unreadable, not as empty")
    func unreadableProcesses() {
        // macOS PID üst sınırının çok üzerinde; böyle bir süreç var olamaz.
        #expect(ProcessOpenFiles.read(pid: Int32.max) == .unreadable(.processNotFound, errno: ESRCH))
        if case .files = ProcessOpenFiles.read(pid: -1) {
            Issue.record("A negative PID must never be reported as readable")
        }

        // launchd (PID 1) root'a aittir; root olmayan test süreci onu okuyamaz.
        if getuid() != 0 {
            #expect(ProcessOpenFiles.read(pid: 1) == .unreadable(.permissionDenied, errno: EPERM))
        }
    }

    @Test("errno values classify into stable failure kinds")
    func failureClassification() {
        #expect(ProcessOpenFiles.failure(forErrno: EPERM) == .permissionDenied)
        #expect(ProcessOpenFiles.failure(forErrno: EACCES) == .permissionDenied)
        #expect(ProcessOpenFiles.failure(forErrno: ESRCH) == .processNotFound)
        #expect(ProcessOpenFiles.failure(forErrno: EINVAL) == .other)
        #expect(ProcessOpenFiles.failure(forErrno: 0) == .other)
    }

    @Test("Reading a child process while it exits never crashes and ends as not found")
    func exitingChildProcess() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        let pid = child.processIdentifier

        // Süreç çalışırken ve sonlanırken art arda okunur; her sonuç geçerli bir durumdur.
        while child.isRunning {
            _ = ProcessOpenFiles.read(pid: pid)
        }
        child.waitUntilExit()
        #expect(ProcessOpenFiles.read(pid: pid) == .unreadable(.processNotFound, errno: ESRCH))
    }
}
