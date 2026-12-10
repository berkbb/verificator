// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation
import Testing
@testable import VerificatorCore

@Suite("Kernel Extension Inventory Tests")
struct KernelExtensionInventoryTests {

    // MARK: - Yardımcılar

    private static let sampleUUID = "11111111-2222-3333-4444-555555555555"
    private static let otherUUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"

    private func makeTempDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("KextInventory-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func plistData(_ object: Any, format: PropertyListSerialization.PropertyListFormat = .xml) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: object, format: format, options: 0)
    }

    private func writeInfoPlist(_ info: [String: Any], to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try plistData(info).write(to: url)
    }

    private func systemExtensionEntry(
        identifier: String,
        state: String,
        category: String,
        uniqueID: String
    ) -> [String: Any] {
        [
            "identifier": identifier,
            "teamID": "EXAMPLE123",
            "bundleVersion": ["CFBundleShortVersionString": "2.5", "CFBundleVersion": "42"],
            "state": state,
            "categories": [category],
            "originPath": "/Applications/Example.app/Contents/Library/SystemExtensions/\(identifier).systemextension",
            "container": ["bundlePath": "/Applications/Example.app"],
            "stagedBundleURL": ["relative": "file:///Library/SystemExtensions/\(uniqueID)/\(identifier).systemextension/"],
            "stagedCdhashes": [
                "00112233445566778899aabbccddeeff00112233": ["cputype": 16_777_228, "cpusubtype": 0],
                "not-a-hash": ["cputype": 1, "cpusubtype": 1],
            ],
            "uniqueID": uniqueID,
            "additionalLaunchdPlistEntries": Data([0x01, 0x02]),
            "references": [["appIdentifier": "com.example.app", "teamID": "EXAMPLE123"]],
        ]
    }

    // MARK: - kmutil showloaded

    @Test("showloaded parser keeps third-party rows, drops Apple rows and tolerates tool noise")
    func showLoadedNormalOutput() {
        let sample = """
        No variant specified, falling back to release
        Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
            3  207 0                  0          0          com.apple.kpi.bsd (27.0.0) \(Self.sampleUUID) <>
           10    6 0xfffffe0007130000 0xab0c     0xab0c     com.apple.kec.Example (1) \(Self.sampleUUID) <6>
          201    0 0xfffffe0008000000 0x4000     0x4000     com.example.driver (3.2.1) \(Self.otherUUID) <10 6 5 3>
          202    1 0xfffffe0008010000 0x8000     0x2000     org.example.filter (1.0b2)
          203  abc 0xfffffe0008020000 0x8000     0x2000     com.example.broken (1.0) \(Self.otherUUID) <3>
          204
        """
        let result = KernelExtensionInventory.parseLoadedKernelExtensions(sample)

        #expect(result.outcome.status == .ok)
        #expect(result.outcome.source == .kmutilShowLoaded)
        #expect(result.outcome.failure == nil)
        #expect(result.outcome.skippedEntryCount == 2)
        #expect(result.totalLoadedCount == 4)
        #expect(result.extensions.map(\.bundleIdentifier) == ["com.example.driver", "org.example.filter"])

        let driver = result.extensions[0]
        #expect(driver.index == 201)
        #expect(driver.referenceCount == 0)
        #expect(driver.loadAddress == "0xfffffe0008000000")
        #expect(driver.size == 0x4000)
        #expect(driver.wiredSize == 0x4000)
        #expect(driver.version == "3.2.1")
        #expect(driver.uuid == Self.otherUUID)
        #expect(driver.linkedAgainst == [10, 6, 5, 3])

        let filter = result.extensions[1]
        #expect(filter.version == "1.0b2")
        #expect(filter.uuid == nil)
        #expect(filter.linkedAgainst.isEmpty)
        #expect(filter.wiredSize == 0x2000)
    }

    @Test("showloaded parser separates empty, header-only and garbage output")
    func showLoadedDegenerateOutput() {
        let empty = KernelExtensionInventory.parseLoadedKernelExtensions("")
        #expect(empty.outcome.status == .unparseable)
        #expect(empty.outcome.failure == .malformed)
        #expect(empty.extensions.isEmpty)

        let whitespace = KernelExtensionInventory.parseLoadedKernelExtensions(" \n\t\n")
        #expect(whitespace.outcome.status == .unparseable)

        let headerOnly = KernelExtensionInventory.parseLoadedKernelExtensions(
            "No variant specified, falling back to release\nIndex Refs Address Size Wired Name (Version) UUID <Linked Against>\n"
        )
        #expect(headerOnly.outcome.status == .ok)
        #expect(headerOnly.extensions.isEmpty)
        #expect(headerOnly.totalLoadedCount == 0)
        #expect(headerOnly.outcome.skippedEntryCount == 0)

        let garbage = KernelExtensionInventory.parseLoadedKernelExtensions("kmutil: permission denied\n\u{1B}[31m???\n")
        #expect(garbage.outcome.status == .unparseable)
        #expect(garbage.outcome.skippedEntryCount == 0)

        let malformedRowsOnly = KernelExtensionInventory.parseLoadedKernelExtensions("12 not a row\n7\n")
        #expect(malformedRowsOnly.outcome.status == .unparseable)
        #expect(malformedRowsOnly.outcome.skippedEntryCount == 2)

        // Başlıksız (`--list-only` biçimi) geçerli satırlar yine kabul edilir.
        let rowsWithoutHeader = KernelExtensionInventory.parseLoadedKernelExtensions(
            "  5 1 0x10 0x20 0x20 com.example.driver (1.0) \(Self.sampleUUID) <3>\n"
        )
        #expect(rowsWithoutHeader.outcome.status == .ok)
        #expect(rowsWithoutHeader.extensions.count == 1)
    }

    @Test("showloaded line parser tolerates optional and unexpected columns")
    func showLoadedLineVariants() {
        let extraColumns = KernelExtensionInventory.parseShowLoadedLine(
            "42 3 0x1000 0x200 0x100 com.example.driver (9.9) \(Self.sampleUUID) <7 5 x 3> arm64e extra"
        )
        #expect(extraColumns?.bundleIdentifier == "com.example.driver")
        #expect(extraColumns?.linkedAgainst == [7, 5, 3])
        #expect(extraColumns?.uuid == Self.sampleUUID)

        let noVersion = KernelExtensionInventory.parseShowLoadedLine("42\t3\t0\t0\t0\tcom.example.driver")
        #expect(noVersion?.version == "")
        #expect(noVersion?.loadAddress == "0")
        #expect(noVersion?.size == 0)

        let unterminated = KernelExtensionInventory.parseShowLoadedLine("42 3 0x1 0x2 0x3 com.example.driver (1.0 <3")
        #expect(unterminated?.bundleIdentifier == "com.example.driver")
        #expect(unterminated?.version == "")
        #expect(unterminated?.linkedAgainst.isEmpty == true)

        #expect(KernelExtensionInventory.parseShowLoadedLine("") == nil)
        #expect(KernelExtensionInventory.parseShowLoadedLine("42 3 0x1 0x2 0x3") == nil)
        #expect(KernelExtensionInventory.parseShowLoadedLine("42 3 0x1 0x2 0x3 (1.0) <3>") == nil)
        #expect(KernelExtensionInventory.parseShowLoadedLine("-1 3 0x1 0x2 0x3 com.example.driver (1.0)") == nil)
        #expect(KernelExtensionInventory.parseShowLoadedLine("42 3 0xZZ 0x2 0x3 com.example.driver (1.0)") == nil)
        #expect(KernelExtensionInventory.parseShowLoadedLine("42 3 0x1 0x2 0x99999999999999999 com.example.driver (1.0)") == nil)

        let overlongIdentifier = "42 3 0x1 0x2 0x3 " + String(repeating: "a", count: KernelExtensionInventory.maxFieldLength + 1)
        #expect(KernelExtensionInventory.parseShowLoadedLine(overlongIdentifier) == nil)

        #expect(KernelExtensionInventory.isAppleKernelIdentifier("com.apple.kpi.bsd"))
        #expect(KernelExtensionInventory.isAppleKernelIdentifier("__kernel__"))
        #expect(!KernelExtensionInventory.isAppleKernelIdentifier("com.Apple.driver"))
        #expect(!KernelExtensionInventory.isAppleKernelIdentifier("com.applesauce.driver"))
        #expect(!KernelExtensionInventory.isAppleKernelIdentifier("com.example.com.apple.driver"))
    }

    @Test("showloaded parser caps row count and line length")
    func showLoadedCaps() {
        let longLine = "9 1 0x1 0x2 0x3 com.example.driver (1.0) "
            + String(repeating: "x", count: KernelExtensionInventory.maxLineLength)
        let longResult = KernelExtensionInventory.parseLoadedKernelExtensions(
            "Index Refs Address Size Wired Name (Version) UUID <Linked Against>\n\(longLine)\n"
        )
        #expect(longResult.outcome.status == .ok)
        #expect(longResult.extensions.isEmpty)
        #expect(longResult.outcome.skippedEntryCount == 1)

        let overflow = 5
        let rows = (0..<(KernelExtensionInventory.maxLoadedRows + overflow))
            .map { "\($0) 0 0x1 0x2 0x3 com.example.driver\($0) (1.0)" }
            .joined(separator: "\n")
        let capped = KernelExtensionInventory.parseLoadedKernelExtensions(rows)
        #expect(capped.outcome.status == .ok)
        #expect(capped.totalLoadedCount == KernelExtensionInventory.maxLoadedRows)
        #expect(capped.outcome.skippedEntryCount == overflow)
    }

    @Test("Loaded collector reports an explicit unavailable result instead of hanging")
    func loadedCollectorUnavailable() throws {
        let missing = KernelExtensionInventory.loadedKernelExtensions(toolPath: "/nonexistent/\(UUID().uuidString)/kmutil")
        #expect(missing.outcome.status == .unavailable)
        #expect(missing.outcome.failure == .toolMissing)
        #expect(missing.extensions.isEmpty)

        let token = ScanCancellationToken()
        token.cancel()
        let cancelled = KernelExtensionInventory.loadedKernelExtensions(cancellation: token)
        #expect(cancelled.outcome.status == .unavailable)
        #expect(cancelled.outcome.failure == .cancelled)

        // Sıfırdan farklı çıkış kodu (ör. yetki hatası) "kullanılamıyor" sayılır, çıktısı ayrıştırılmaz.
        let failing = KernelExtensionInventory.loadedKernelExtensions(toolPath: "/usr/bin/false")
        #expect(failing.outcome.status == .unavailable)
        #expect(failing.outcome.failure == .toolFailed)
    }

    @Test("Loaded collector enforces its timeout", .timeLimit(.minutes(1)))
    func loadedCollectorTimeout() throws {
        let tmp = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tmp) }
        // Bağımsız değişkeni yok sayıp bekleyen sahte araç.
        let script = tmp.appendingPathComponent("slow-tool")
        try "#!/bin/sh\nexec /bin/sleep 30\n".write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)

        let clock = ContinuousClock()
        let start = clock.now
        let result = KernelExtensionInventory.loadedKernelExtensions(toolPath: script.path, timeoutSeconds: 1)
        #expect(result.outcome.status == .unavailable)
        #expect(result.outcome.failure == .timedOut)
        #expect(clock.now - start < .seconds(20))
    }

    // MARK: - Kurulu kext'ler

    @Test("Info.plist parser extracts raw fields and rejects malformed or oversized data")
    func infoPlistParser() throws {
        let valid: [String: Any] = [
            "CFBundleIdentifier": " com.example.driver ",
            "CFBundleVersion": "1.2.3",
            "CFBundleShortVersionString": "1.2",
            "CFBundleExecutable": "ExampleDriver",
            "IOKitPersonalities": ["Example": ["IOClass": "ExampleDriver"]],
        ]
        for format in [PropertyListSerialization.PropertyListFormat.xml, .binary] {
            let parsed = KernelExtensionInventory.parseKernelExtensionInfoPlist(try plistData(valid, format: format))
            #expect(parsed == KernelExtensionInfoPlist(
                bundleIdentifier: "com.example.driver",
                version: "1.2.3",
                shortVersion: "1.2",
                executableName: "ExampleDriver"
            ))
        }

        let codeless = KernelExtensionInventory.parseKernelExtensionInfoPlist(
            try plistData(["CFBundleIdentifier": "com.example.codeless", "CFBundleVersion": 7])
        )
        #expect(codeless?.bundleIdentifier == "com.example.codeless")
        #expect(codeless?.version == nil)
        #expect(codeless?.executableName == nil)

        for unsafeName in ["../../../bin/sh", "/bin/sh", "..", ".", "MacOS/Driver"] {
            let parsed = KernelExtensionInventory.parseKernelExtensionInfoPlist(
                try plistData(["CFBundleIdentifier": "com.example.driver", "CFBundleExecutable": unsafeName])
            )
            #expect(parsed?.bundleIdentifier == "com.example.driver")
            #expect(parsed?.executableName == nil)
        }

        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(Data()) == nil)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(Data("<plist><dict><key>".utf8)) == nil)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(Data([0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0xFF])) == nil)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(try plistData(["com.example.driver"])) == nil)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(try plistData(["CFBundleVersion": "1"])) == nil)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(try plistData(["CFBundleIdentifier": 12])) == nil)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(try plistData(["CFBundleIdentifier": "  "])) == nil)
        let overlong = String(repeating: "a", count: KernelExtensionInventory.maxFieldLength + 1)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(try plistData(["CFBundleIdentifier": overlong])) == nil)

        let oversized = Data(count: KernelExtensionInventory.maxInfoPlistBytes + 1)
        #expect(KernelExtensionInventory.parseKernelExtensionInfoPlist(oversized) == nil)
    }

    @Test("Installed collector lists kext bundles, nested plug-ins and unreadable bundles", .timeLimit(.minutes(1)))
    func installedCollectorFixtures() throws {
        let root = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let fm = FileManager.default

        // Standart düzen + iç içe PlugIns kext'i.
        let standard = root.appendingPathComponent("Alpha.kext", isDirectory: true)
        try writeInfoPlist(
            [
                "CFBundleIdentifier": "com.example.alpha",
                "CFBundleVersion": "10.1",
                "CFBundleShortVersionString": "10",
                "CFBundleExecutable": "Alpha",
            ],
            to: standard.appendingPathComponent("Contents/Info.plist")
        )
        let plugIn = standard.appendingPathComponent("Contents/PlugIns/AlphaHelper.kext", isDirectory: true)
        try writeInfoPlist(
            ["CFBundleIdentifier": "com.example.alpha.helper", "CFBundleVersion": "10.1"],
            to: plugIn.appendingPathComponent("Contents/Info.plist")
        )

        // Eski düz düzen.
        let flat = root.appendingPathComponent("Bravo.KEXT", isDirectory: true)
        try writeInfoPlist(
            ["CFBundleIdentifier": "com.example.bravo", "CFBundleVersion": "2", "CFBundleExecutable": "Bravo"],
            to: flat.appendingPathComponent("Info.plist")
        )

        // Info.plist yok.
        let missingInfo = root.appendingPathComponent("Charlie.kext", isDirectory: true)
        try fm.createDirectory(at: missingInfo.appendingPathComponent("Contents"), withIntermediateDirectories: true)

        // Bozuk Info.plist.
        let broken = root.appendingPathComponent("Delta.kext", isDirectory: true)
        try fm.createDirectory(at: broken.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try Data("not a plist".utf8).write(to: broken.appendingPathComponent("Contents/Info.plist"))

        // Info.plist yerine FIFO: okuma kilitlenmemeli.
        let fifo = root.appendingPathComponent("Echo.kext", isDirectory: true)
        try fm.createDirectory(at: fifo.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        #expect(mkfifo(fifo.appendingPathComponent("Contents/Info.plist").path, 0o600) == 0)

        // Gizli kext de listelenir.
        let hidden = root.appendingPathComponent(".Foxtrot.kext", isDirectory: true)
        try writeInfoPlist(["CFBundleIdentifier": "com.example.foxtrot"], to: hidden.appendingPathComponent("Contents/Info.plist"))

        // Kext olmayan girdiler.
        try fm.createDirectory(at: root.appendingPathComponent("Other.bundle/Contents"), withIntermediateDirectories: true)
        try fm.createDirectory(at: root.appendingPathComponent("kext"), withIntermediateDirectories: true)
        try Data("x".utf8).write(to: root.appendingPathComponent("readme.txt"))
        try Data("x".utf8).write(to: root.appendingPathComponent("Plain.kext"))

        let result = KernelExtensionInventory.installedKernelExtensions(in: root)
        #expect(result.outcome.status == .ok)
        #expect(result.outcome.source == .extensionsDirectory)
        #expect(result.outcome.skippedEntryCount == 0)

        let byName = Dictionary(uniqueKeysWithValues: result.extensions.map { (($0.bundlePath as NSString).lastPathComponent, $0) })
        #expect(Set(byName.keys) == ["Alpha.kext", "AlphaHelper.kext", "Bravo.KEXT", "Charlie.kext", "Delta.kext", "Echo.kext", ".Foxtrot.kext"])

        let alpha = try #require(byName["Alpha.kext"])
        #expect(alpha.bundlePath == standard.path)
        #expect(alpha.bundleIdentifier == "com.example.alpha")
        #expect(alpha.version == "10.1")
        #expect(alpha.shortVersion == "10")
        #expect(alpha.executablePath == standard.appendingPathComponent("Contents/MacOS/Alpha").path)
        #expect(alpha.infoPlistPath == standard.appendingPathComponent("Contents/Info.plist").path)
        #expect(alpha.infoPlistFailure == nil)
        #expect(alpha.parentBundlePath == nil)

        let helper = try #require(byName["AlphaHelper.kext"])
        #expect(helper.bundleIdentifier == "com.example.alpha.helper")
        #expect(helper.executablePath == nil)
        #expect(helper.parentBundlePath == standard.path)

        let bravo = try #require(byName["Bravo.KEXT"])
        #expect(bravo.bundleIdentifier == "com.example.bravo")
        #expect(bravo.executablePath == flat.appendingPathComponent("Bravo").path)
        #expect(bravo.infoPlistPath == flat.appendingPathComponent("Info.plist").path)

        let charlie = try #require(byName["Charlie.kext"])
        #expect(charlie.bundleIdentifier == nil)
        #expect(charlie.infoPlistPath == nil)
        #expect(charlie.infoPlistFailure == .missing)

        let delta = try #require(byName["Delta.kext"])
        #expect(delta.bundleIdentifier == nil)
        #expect(delta.infoPlistFailure == .malformed)
        #expect(delta.infoPlistPath != nil)

        #expect(byName["Echo.kext"]?.infoPlistFailure == .unreadable)
        #expect(byName[".Foxtrot.kext"]?.bundleIdentifier == "com.example.foxtrot")
    }

    @Test("Installed collector distinguishes empty, missing and non-directory roots")
    func installedCollectorRootStates() throws {
        let root = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let empty = KernelExtensionInventory.installedKernelExtensions(in: root)
        #expect(empty.outcome.status == .ok)
        #expect(empty.extensions.isEmpty)

        let missing = KernelExtensionInventory.installedKernelExtensions(in: root.appendingPathComponent("absent", isDirectory: true))
        #expect(missing.outcome.status == .unavailable)
        #expect(missing.outcome.failure == .missing)

        let file = root.appendingPathComponent("file")
        try Data("x".utf8).write(to: file)
        let notDirectory = KernelExtensionInventory.installedKernelExtensions(in: file)
        #expect(notDirectory.outcome.status == .unavailable)
        #expect(notDirectory.outcome.failure == .unreadable)

        let token = ScanCancellationToken()
        token.cancel()
        try FileManager.default.createDirectory(at: root.appendingPathComponent("Alpha.kext"), withIntermediateDirectories: true)
        let cancelled = KernelExtensionInventory.installedKernelExtensions(in: root, cancellation: token)
        #expect(cancelled.outcome.status == .unavailable)
        #expect(cancelled.outcome.failure == .cancelled)
    }

    // MARK: - Sistem uzantıları

    @Test("System extension database parser extracts records and skips malformed entries")
    func systemExtensionDatabaseParser() throws {
        let database: [String: Any] = [
            "version": 1,
            "bootUUID": Self.sampleUUID,
            "developerMode": true,
            "extensionPolicies": [Any](),
            "extensions": [
                systemExtensionEntry(
                    identifier: "com.example.app.network-extension",
                    state: "activated_enabled",
                    category: "com.apple.system_extension.network_extension",
                    uniqueID: Self.sampleUUID
                ),
                systemExtensionEntry(
                    identifier: "com.example.app.endpoint",
                    state: "activated_waiting_for_user",
                    category: "com.apple.system_extension.endpoint_security",
                    uniqueID: Self.otherUUID
                ),
                [
                    "identifier": "com.example.minimal",
                    "state": "some_future_state",
                    "categories": ["com.example.future", 7] as [Any],
                ] as [String: Any],
                ["state": "activated_enabled"],
                "not a dictionary",
                ["identifier": 99],
            ] as [Any],
        ]

        for format in [PropertyListSerialization.PropertyListFormat.binary, .xml] {
            let result = KernelExtensionInventory.parseSystemExtensionDatabase(try plistData(database, format: format))
            #expect(result.outcome.status == .ok)
            #expect(result.outcome.source == .systemExtensionsDatabase)
            #expect(result.outcome.skippedEntryCount == 3)
            #expect(result.developerModeEnabled == true)
            #expect(result.extensions.count == 3)

            let network = result.extensions[0]
            #expect(network.identifier == "com.example.app.network-extension")
            #expect(network.teamIdentifier == "EXAMPLE123")
            #expect(network.shortVersion == "2.5")
            #expect(network.buildVersion == "42")
            #expect(network.state == .activatedEnabled)
            #expect(network.rawState == "activated_enabled")
            #expect(network.categories == [.networkExtension])
            #expect(network.rawCategories == ["com.apple.system_extension.network_extension"])
            #expect(network.containerAppPath == "/Applications/Example.app")
            #expect(network.originPath?.hasSuffix(".systemextension") == true)
            #expect(network.stagedBundlePath == "/Library/SystemExtensions/\(Self.sampleUUID)/com.example.app.network-extension.systemextension")
            #expect(network.uniqueID == Self.sampleUUID)
            #expect(network.id == Self.sampleUUID)
            #expect(network.stagedCDHashes == ["00112233445566778899aabbccddeeff00112233"])
            #expect(network.displayName == nil)

            #expect(result.extensions[1].state == .activatedWaitingForUser)
            #expect(result.extensions[1].categories == [.endpointSecurity])

            let minimal = result.extensions[2]
            #expect(minimal.state == .unknown)
            #expect(minimal.rawState == "some_future_state")
            #expect(minimal.categories == [.unknown])
            #expect(minimal.rawCategories == ["com.example.future"])
            #expect(minimal.teamIdentifier == nil)
            #expect(minimal.originPath == nil)
            #expect(minimal.stagedBundlePath == nil)
            #expect(minimal.stagedCDHashes.isEmpty)
        }
    }

    @Test("System extension database parser separates empty, malformed and oversized input")
    func systemExtensionDatabaseDegenerateInput() throws {
        let empty = KernelExtensionInventory.parseSystemExtensionDatabase(try plistData(["extensions": [Any]()], format: .binary))
        #expect(empty.outcome.status == .ok)
        #expect(empty.extensions.isEmpty)
        #expect(empty.developerModeEnabled == nil)

        let malformedInputs: [Data] = try [
            Data(),
            Data("garbage".utf8),
            Data([0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0x00, 0xFF, 0xFF]),
            plistData(["a", "b"]),
            plistData(["version": 1]),
            plistData(["extensions": ["not": "an array"]]),
        ]
        for input in malformedInputs {
            let result = KernelExtensionInventory.parseSystemExtensionDatabase(input)
            #expect(result.outcome.status == .unparseable)
            #expect(result.outcome.failure == .malformed)
            #expect(result.extensions.isEmpty)
        }

        let oversized = KernelExtensionInventory.parseSystemExtensionDatabase(Data(count: KernelExtensionInventory.maxDatabaseBytes + 1))
        #expect(oversized.outcome.status == .unparseable)
        #expect(oversized.outcome.failure == .oversized)

        // Aşırı uzun alanlar ve dosya olmayan URL'ler yok sayılır; kayıt yine de alınır.
        let hostile: [String: Any] = [
            "extensions": [[
                "identifier": "com.example.hostile",
                "teamID": String(repeating: "T", count: KernelExtensionInventory.maxFieldLength + 1),
                "stagedBundleURL": ["relative": "https://example.com/payload.systemextension/"],
                "categories": "com.apple.system_extension.driver_extension",
                "bundleVersion": "1.0",
                "container": ["bundlePath": 5],
            ] as [String: Any]],
        ]
        let tolerated = KernelExtensionInventory.parseSystemExtensionDatabase(try plistData(hostile))
        #expect(tolerated.outcome.status == .ok)
        #expect(tolerated.extensions.count == 1)
        #expect(tolerated.extensions.first?.teamIdentifier == nil)
        #expect(tolerated.extensions.first?.stagedBundlePath == nil)
        #expect(tolerated.extensions.first?.categories.isEmpty == true)
        #expect(tolerated.extensions.first?.shortVersion == nil)
        #expect(tolerated.extensions.first?.containerAppPath == nil)
    }

    @Test("systemextensionsctl parser reads sections, rows and normalizes states")
    func systemExtensionsctlParser() {
        let sample = [
            "3 extension(s)",
            "--- com.apple.system_extension.network_extension (Go to 'System Settings > General > Login Items & Extensions > Network Extensions' to modify these system extension(s))",
            "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]",
            "\t*\tEXAMPLE123\tcom.example.app.network-extension (2.5/42)\tExample Network Filter\t[activated waiting for user]",
            "*\t*\tEXAMPLE456\tcom.example.vpn.tunnel (1.0 (beta)/7)\tExampleTunnel\t[activated enabled]",
            "--- com.apple.system_extension.driver_extension (Go to 'System Settings' to modify these system extension(s))",
            "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]",
            "*\t*\tEXAMPLE789\tcom.example.driver (3)\tExample Driver\t[terminated waiting to uninstall on reboot]",
            "*\t*\tEXAMPLE789\tcom.example.short-row",
            "*\t*\tEXAMPLE789\tcom.example.nostate (1/1)\tName\tactivated enabled",
            "unexpected trailing text",
        ].joined(separator: "\n")

        let result = KernelExtensionInventory.parseSystemExtensionsctlList(sample)
        #expect(result.outcome.status == .ok)
        #expect(result.outcome.source == .systemextensionsctlList)
        #expect(result.outcome.skippedEntryCount == 3)
        #expect(result.developerModeEnabled == nil)
        #expect(result.extensions.map(\.identifier) == ["com.example.app.network-extension", "com.example.vpn.tunnel", "com.example.driver"])

        let filter = result.extensions[0]
        #expect(filter.teamIdentifier == "EXAMPLE123")
        #expect(filter.shortVersion == "2.5")
        #expect(filter.buildVersion == "42")
        #expect(filter.state == .activatedWaitingForUser)
        #expect(filter.rawState == "activated waiting for user")
        #expect(filter.categories == [.networkExtension])
        #expect(filter.displayName == "Example Network Filter")
        #expect(filter.originPath == nil)
        #expect(filter.containerAppPath == nil)
        #expect(filter.uniqueID == nil)

        let tunnel = result.extensions[1]
        #expect(tunnel.shortVersion == "1.0 (beta)")
        #expect(tunnel.buildVersion == "7")
        #expect(tunnel.state == .activatedEnabled)

        let driver = result.extensions[2]
        #expect(driver.shortVersion == "3")
        #expect(driver.buildVersion == nil)
        #expect(driver.state == .terminatedWaitingToUninstallOnReboot)
        #expect(driver.categories == [.driverExtension])
        #expect(driver.rawCategories == ["com.apple.system_extension.driver_extension"])
    }

    @Test("systemextensionsctl parser separates empty, header-only and garbage output")
    func systemExtensionsctlDegenerateOutput() {
        let empty = KernelExtensionInventory.parseSystemExtensionsctlList("")
        #expect(empty.outcome.status == .unparseable)
        #expect(empty.outcome.failure == .malformed)

        let none = KernelExtensionInventory.parseSystemExtensionsctlList("0 extension(s)\n")
        #expect(none.outcome.status == .ok)
        #expect(none.extensions.isEmpty)

        let headerOnly = KernelExtensionInventory.parseSystemExtensionsctlList(
            "--- com.apple.system_extension.endpoint_security (hint)\nenabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
        )
        #expect(headerOnly.outcome.status == .ok)
        #expect(headerOnly.extensions.isEmpty)
        #expect(headerOnly.outcome.skippedEntryCount == 0)

        let garbage = KernelExtensionInventory.parseSystemExtensionsctlList("usage: something else\n\u{0}\u{1}binary\n")
        #expect(garbage.outcome.status == .unparseable)
        #expect(garbage.outcome.skippedEntryCount == 2)

        // Bölüm başlığı olmadan gelen satırın kategorisi boş kalır.
        let orphanRow = KernelExtensionInventory.parseSystemExtensionsctlList(
            "*\t*\tEXAMPLE123\tcom.example.orphan (1/2)\tOrphan\t[activated disabled]\textra\t[activated disabled]"
        )
        #expect(orphanRow.outcome.status == .ok)
        #expect(orphanRow.extensions.first?.categories.isEmpty == true)
        #expect(orphanRow.extensions.first?.state == .activatedDisabled)
    }

    @Test("State and category mapping accepts both source spellings")
    func stateAndCategoryMapping() {
        #expect(SystemExtensionState(sourceValue: "activated_enabled") == .activatedEnabled)
        #expect(SystemExtensionState(sourceValue: " Activated  Enabled ") == .activatedEnabled)
        #expect(SystemExtensionState(sourceValue: "terminating for uninstall but still running") == .terminatingForUninstallButStillRunning)
        #expect(SystemExtensionState(sourceValue: "uninstalled") == .uninstalled)
        #expect(SystemExtensionState(sourceValue: "") == .unknown)
        #expect(SystemExtensionState(sourceValue: "unknown") == .unknown)
        #expect(SystemExtensionState(sourceValue: "activated_enabled; rm -rf") == .unknown)

        #expect(SystemExtensionCategory(sourceValue: "com.apple.system_extension.cmio") == .mediaExtension)
        #expect(SystemExtensionCategory(sourceValue: "com.apple.system_extension.driver_extension") == .driverExtension)
        #expect(SystemExtensionCategory(sourceValue: "com.example.other") == .unknown)
    }

    @Test("System extension collector prefers the database and reports failures explicitly")
    func systemExtensionCollectorSources() throws {
        let tmp = try makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: tmp) }
        let absentTool = tmp.appendingPathComponent("absent-tool").path

        let goodDatabase = tmp.appendingPathComponent("db.plist")
        try plistData(
            [
                "developerMode": false,
                "extensions": [
                    systemExtensionEntry(
                        identifier: "com.example.app.endpoint",
                        state: "activated_enabled",
                        category: "com.apple.system_extension.endpoint_security",
                        uniqueID: Self.sampleUUID
                    ),
                ],
            ],
            format: .binary
        ).write(to: goodDatabase)
        let fromDatabase = KernelExtensionInventory.systemExtensions(databaseURL: goodDatabase, toolPath: absentTool)
        #expect(fromDatabase.outcome.status == .ok)
        #expect(fromDatabase.outcome.source == .systemExtensionsDatabase)
        #expect(fromDatabase.extensions.map(\.identifier) == ["com.example.app.endpoint"])
        #expect(fromDatabase.developerModeEnabled == false)

        let missing = KernelExtensionInventory.systemExtensions(databaseURL: tmp.appendingPathComponent("absent.plist"), toolPath: absentTool)
        #expect(missing.outcome.status == .unavailable)
        #expect(missing.outcome.failure == .missing)
        #expect(missing.outcome.source == .systemExtensionsDatabase)

        let brokenDatabase = tmp.appendingPathComponent("broken.plist")
        try Data("garbage".utf8).write(to: brokenDatabase)
        let broken = KernelExtensionInventory.systemExtensions(databaseURL: brokenDatabase, toolPath: absentTool)
        #expect(broken.outcome.status == .unparseable)
        #expect(broken.outcome.failure == .malformed)

        let hugeDatabase = tmp.appendingPathComponent("huge.plist")
        try Data(count: KernelExtensionInventory.maxDatabaseBytes + 1).write(to: hugeDatabase)
        let huge = KernelExtensionInventory.systemExtensions(databaseURL: hugeDatabase, toolPath: absentTool)
        #expect(huge.outcome.status == .unparseable)
        #expect(huge.outcome.failure == .oversized)

        let directory = KernelExtensionInventory.systemExtensions(databaseURL: tmp, toolPath: absentTool)
        #expect(directory.outcome.status == .unavailable)
        #expect(directory.outcome.failure == .unreadable)

        // Veritabanı yokken yedek araç çıktısı kullanılır.
        let fakeTool = tmp.appendingPathComponent("fake-ctl")
        let script = "#!/bin/sh\nprintf '1 extension(s)\\n--- com.apple.system_extension.network_extension (hint)\\n"
            + "enabled\\tactive\\tteamID\\tbundleID (version)\\tname\\t[state]\\n"
            + "*\\t*\\tEXAMPLE123\\tcom.example.fallback (1.0/1)\\tFallback\\t[activated enabled]\\n'\n"
        try script.write(to: fakeTool, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeTool.path)
        let fallback = KernelExtensionInventory.systemExtensions(databaseURL: brokenDatabase, toolPath: fakeTool.path)
        #expect(fallback.outcome.status == .ok)
        #expect(fallback.outcome.source == .systemextensionsctlList)
        #expect(fallback.extensions.map(\.identifier) == ["com.example.fallback"])
        #expect(fallback.extensions.first?.state == .activatedEnabled)
    }

    // MARK: - Dayanıklılık ve canlı duman testi

    @Test("Parsers never crash on mutated input")
    func parsersSurviveMutatedInput() throws {
        // Sabit tohumlu üreteç: test her çalıştırmada aynı girdileri üretir.
        var state: UInt64 = 0x9E37_79B9_7F4A_7C15
        func next() -> UInt64 {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return state >> 33
        }
        let alphabet = Array("0123456789abcdefx ()<>[]\t\n-./*com.example.driver\u{0}\u{202E}é🚀")
        let seedPlist = try plistData(
            ["extensions": [systemExtensionEntry(identifier: "com.example.fuzz", state: "activated_enabled", category: "x", uniqueID: Self.sampleUUID)]],
            format: .binary
        )

        for _ in 0..<300 {
            let text = String((0..<Int(next() % 200)).map { _ in alphabet[Int(next() % UInt64(alphabet.count))] })
            _ = KernelExtensionInventory.parseLoadedKernelExtensions(text)
            _ = KernelExtensionInventory.parseShowLoadedLine(text)
            _ = KernelExtensionInventory.parseSystemExtensionsctlList(text)

            var mutated = seedPlist
            for _ in 0..<(1 + Int(next() % 4)) {
                mutated[Int(next() % UInt64(mutated.count))] = UInt8(truncatingIfNeeded: next())
            }
            let truncated = mutated.prefix(Int(next() % UInt64(mutated.count + 1)))
            for candidate in [mutated, Data(truncated)] {
                let database = KernelExtensionInventory.parseSystemExtensionDatabase(candidate)
                #expect(database.outcome.status != .unavailable)
                _ = KernelExtensionInventory.parseKernelExtensionInfoPlist(candidate)
            }
        }
    }

    @Test("Snapshot round-trips through JSON")
    func snapshotCodableRoundTrip() throws {
        let snapshot = KernelExtensionInventorySnapshot(
            installed: InstalledKernelExtensionInventory(
                outcome: KernelInventoryOutcome(status: .ok, source: .extensionsDirectory),
                extensions: [
                    InstalledKernelExtension(
                        bundlePath: "/Library/Extensions/Example.kext",
                        bundleIdentifier: "com.example.driver",
                        version: "1",
                        shortVersion: nil,
                        executablePath: "/Library/Extensions/Example.kext/Contents/MacOS/Example",
                        infoPlistPath: "/Library/Extensions/Example.kext/Contents/Info.plist",
                        infoPlistFailure: nil
                    ),
                ]
            ),
            loaded: LoadedKernelExtensionInventory(
                outcome: KernelInventoryOutcome(status: .unavailable, source: .kmutilShowLoaded, failure: .timedOut),
                extensions: [],
                totalLoadedCount: 0
            ),
            systemExtensions: KernelExtensionInventory.parseSystemExtensionsctlList(
                "*\t*\tEXAMPLE123\tcom.example.orphan (1/2)\tOrphan\t[activated enabled]"
            )
        )
        let decoded = try JSONDecoder().decode(KernelExtensionInventorySnapshot.self, from: JSONEncoder().encode(snapshot))
        #expect(decoded == snapshot)
    }

    @Test("Live collectors finish within bounded time without crashing", .timeLimit(.minutes(1)))
    func liveCollectorsSmoke() {
        let clock = ContinuousClock()
        let start = clock.now
        let snapshot = KernelExtensionInventory.collect()
        #expect(clock.now - start < .seconds(40))

        // Sonuç makineye bağlıdır; yalnızca iç tutarlılık denetlenir.
        for outcome in [snapshot.installed.outcome, snapshot.loaded.outcome, snapshot.systemExtensions.outcome] {
            #expect((outcome.status == .ok) == (outcome.failure == nil))
            #expect(outcome.skippedEntryCount >= 0)
        }
        if snapshot.installed.outcome.status != .ok { #expect(snapshot.installed.extensions.isEmpty) }
        if snapshot.loaded.outcome.status != .ok { #expect(snapshot.loaded.extensions.isEmpty) }
        if snapshot.systemExtensions.outcome.status != .ok { #expect(snapshot.systemExtensions.extensions.isEmpty) }

        #expect(snapshot.loaded.extensions.count <= snapshot.loaded.totalLoadedCount)
        #expect(snapshot.loaded.extensions.allSatisfy { !KernelExtensionInventory.isAppleKernelIdentifier($0.bundleIdentifier) })
        #expect(snapshot.installed.extensions.allSatisfy { $0.bundlePath.hasPrefix(KernelExtensionInventory.extensionsDirectory.path) })
        #expect(snapshot.systemExtensions.extensions.allSatisfy { !$0.identifier.isEmpty })
    }
}
