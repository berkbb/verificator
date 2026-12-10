// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation
import Testing
@testable import VerificatorCore
@testable import VerificatorKit

@Suite("Dylib Hijack Exposure and App Store Receipt Audit Integration Tests")
struct DylibHijackReceiptIntegrationTests {

    // MARK: - Sentetik Mach-O ve paket

    private static let weakLoadPath = "@executable_path/../Frameworks/Missing.framework/Missing"
    private static let rpathLoadPath = "@rpath/libPresent.dylib"

    /// Yalnızca başlık ve yükleme komutlarından oluşan arm64 Mach-O; `otool` için yeterlidir, çalıştırılamaz.
    private static func machOImage(fileType: UInt32) -> Data {
        func word(_ value: UInt32) -> Data { withUnsafeBytes(of: value.littleEndian) { Data($0) } }
        func padded(_ text: String, headerSize: Int) -> Data {
            var bytes = Data(text.utf8) + Data([0])
            while (headerSize + bytes.count) % 8 != 0 { bytes.append(0) }
            return bytes
        }
        func dylib(_ command: UInt32, _ path: String) -> Data {
            let name = padded(path, headerSize: 24)
            return word(command) + word(UInt32(24 + name.count)) + word(24) + word(2) + word(0x10000) + word(0x10000) + name
        }
        func rpath(_ path: String) -> Data {
            let name = padded(path, headerSize: 12)
            return word(UInt32(LC_RPATH)) + word(UInt32(12 + name.count)) + word(12) + name
        }
        let commands = [
            dylib(UInt32(LC_LOAD_DYLIB), "/usr/lib/libSystem.B.dylib"),
            dylib(LC_LOAD_WEAK_DYLIB, weakLoadPath),
            dylib(UInt32(LC_LOAD_DYLIB), rpathLoadPath),
            rpath("@executable_path/../Early"),
            rpath("@executable_path/../Frameworks"),
        ]
        let body = commands.reduce(Data(), +)
        let header = word(MH_MAGIC_64) + word(UInt32(bitPattern: CPU_TYPE_ARM64)) + word(0) + word(fileType)
            + word(UInt32(commands.count)) + word(UInt32(body.count)) + word(0) + word(0)
        return header + body
    }

    private static let wellFormedReceipt = Data([0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])
        + Data(repeating: 0, count: 51)

    private static func makeApp(named name: String, in root: URL, fileType: UInt32, receipt: Data?) throws -> URL {
        let fm = FileManager.default
        let app = root.appendingPathComponent("\(name).app", isDirectory: true)
        let contents = app.appendingPathComponent("Contents", isDirectory: true)
        try fm.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try fm.createDirectory(at: contents.appendingPathComponent("Frameworks"), withIntermediateDirectories: true)
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>CFBundleExecutable</key><string>\(name)</string>
        <key>CFBundleIdentifier</key><string>com.example.hijackfixture</string>
        </dict></plist>
        """
        try plist.write(to: contents.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)
        try machOImage(fileType: fileType).write(to: contents.appendingPathComponent("MacOS/\(name)"))
        try Data("placeholder".utf8).write(to: contents.appendingPathComponent("Frameworks/libPresent.dylib"))
        if let receipt {
            try fm.createDirectory(at: contents.appendingPathComponent("_MASReceipt"), withIntermediateDirectories: true)
            try receipt.write(to: contents.appendingPathComponent("_MASReceipt/receipt"))
        }
        return app
    }

    private static func makeRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("VerificatorHijackIntegration-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private static let fastOptions = ScanOptions(
        deepFrameworkSignatureCheck: false,
        extractTargetStrings: false,
        checkApplicationFirewall: false
    )

    private struct FindingShape: Equatable {
        let severity: FindingSeverity
        let titleKey: LKey
        let descKey: LKey
        let detailSuffix: String
    }

    private static func shapes(_ report: BundleAuditReport) -> [FindingShape] {
        report.findings.map {
            FindingShape(severity: $0.severity, titleKey: $0.titleKey, descKey: $0.descKey, detailSuffix: $0.detailSuffix)
        }
    }

    // MARK: - Motor

    @Test("Mach-O file type gate accepts only MH_EXECUTE images")
    func executableGate() throws {
        let root = try Self.makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let executable = root.appendingPathComponent("exec")
        let bundleImage = root.appendingPathComponent("bundle")
        let fat = root.appendingPathComponent("fat")
        let script = root.appendingPathComponent("script")
        try Self.machOImage(fileType: UInt32(MH_EXECUTE)).write(to: executable)
        try Self.machOImage(fileType: UInt32(MH_BUNDLE)).write(to: bundleImage)
        try Data("#!/bin/sh\necho ok\n".utf8).write(to: script)

        func bigEndian(_ value: UInt32) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }
        let slice = Self.machOImage(fileType: UInt32(MH_EXECUTE))
        let fatHeader = bigEndian(FAT_MAGIC) + bigEndian(1)
            + bigEndian(UInt32(bitPattern: CPU_TYPE_ARM64)) + bigEndian(0) + bigEndian(64) + bigEndian(UInt32(slice.count)) + bigEndian(3)
        try (fatHeader + Data(repeating: 0, count: 64 - fatHeader.count) + slice).write(to: fat)

        #expect(ForensicScanner.isMachOExecutable(at: executable))
        #expect(ForensicScanner.isMachOExecutable(at: fat))
        #expect(!ForensicScanner.isMachOExecutable(at: bundleImage))
        #expect(!ForensicScanner.isMachOExecutable(at: script))
        #expect(!ForensicScanner.isMachOExecutable(at: root.appendingPathComponent("absent")))
    }

    @Test("App bundle audit carries main-executable exposures and the receipt without touching verdict or findings")
    func bundleAuditCarriesExposuresAndReceipt() throws {
        let root = try Self.makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let app = try Self.makeApp(named: "Demo", in: root, fileType: UInt32(MH_EXECUTE), receipt: Self.wellFormedReceipt)
        let report = ForensicScanner.auditTarget(at: app, options: Self.fastOptions)

        #expect(report.targetKind == .appBundle)
        #expect(report.dylibHijackExposures.count == 2)
        let weak = try #require(report.dylibHijackExposures.first { $0.kind == .weakMissing })
        #expect(weak.loadPath == Self.weakLoadPath)
        #expect(weak.resolvedPath == nil)
        #expect(weak.hijackPath.hasSuffix("/Demo.app/Contents/Frameworks/Missing.framework/Missing"))
        let ordered = try #require(report.dylibHijackExposures.first { $0.kind == .rpathOrder })
        #expect(ordered.loadPath == Self.rpathLoadPath)
        #expect(ordered.hijackPath.hasSuffix("/Demo.app/Contents/Early/libPresent.dylib"))
        #expect(ordered.resolvedPath?.hasSuffix("/Demo.app/Contents/Frameworks/libPresent.dylib") == true)

        let receipt = try #require(report.appStoreReceipt)
        #expect(receipt.exists)
        #expect(receipt.looksLikePKCS7)
        #expect(receipt.byteSize == Int64(Self.wellFormedReceipt.count))

        // Kontrol: aynı paket, ana imaj MH_BUNDLE olduğundan analiz hiç çalışmaz; hüküm ve bulgular aynı kalmalıdır.
        let controlRoot = root.appendingPathComponent("control", isDirectory: true)
        let control = try Self.makeApp(named: "Demo", in: controlRoot, fileType: UInt32(MH_BUNDLE), receipt: nil)
        let controlReport = ForensicScanner.auditTarget(at: control, options: Self.fastOptions)
        #expect(controlReport.dylibHijackExposures.isEmpty)
        #expect(controlReport.appStoreReceipt?.exists == false)
        #expect(report.verdict == controlReport.verdict)
        #expect(Self.shapes(report) == Self.shapes(controlReport))
    }

    @Test("Standalone executable gets exposures but no receipt; a cancelled audit yields none")
    func standaloneAndCancelledAudit() throws {
        let root = try Self.makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }

        let app = try Self.makeApp(named: "Tool", in: root, fileType: UInt32(MH_EXECUTE), receipt: Self.wellFormedReceipt)
        let executable = app.appendingPathComponent("Contents/MacOS/Tool")

        let standalone = ForensicScanner.auditTarget(at: executable, options: Self.fastOptions)
        #expect(standalone.targetKind == .standaloneMachO)
        #expect(standalone.dylibHijackExposures.map(\.kind) == [.weakMissing, .rpathOrder])
        #expect(standalone.appStoreReceipt == nil)

        let cancellation = ScanCancellationToken()
        cancellation.cancel()
        let cancelled = ForensicScanner.auditTarget(at: app, options: Self.fastOptions, cancellation: cancellation)
        #expect(cancelled.dylibHijackExposures.isEmpty)
    }

    // MARK: - Model

    private static func sampleReport(
        bundlePath: String = "/Applications/Sample.app",
        exposures: [DylibHijackExposure] = [],
        receipt: AppStoreReceiptInfo? = nil
    ) -> BundleAuditReport {
        BundleAuditReport(
            bundlePath: bundlePath,
            bundleName: "Sample",
            bundleId: "com.example.sample",
            shortVersion: "1.0",
            buildVersion: "1",
            executableName: "Sample",
            executableModDate: "-",
            plistModDate: "-",
            teamIdentifier: "not set",
            authorities: [],
            signedTimestamp: "-",
            hasHardenedRuntime: false,
            isNotarized: false,
            gatekeeperStatus: "-",
            cdHash: "-",
            scanDurationMs: 1,
            verdict: .clean,
            findings: [ForensicFinding(severity: .info, titleKey: .findingCleanTitle, descKey: .findingCleanDesc)],
            linkedDylibs: [],
            bundledLibraries: [],
            hookCategories: [],
            rawCodesignOutput: "",
            rawOtoolOutput: "",
            dylibHijackExposures: exposures,
            appStoreReceipt: receipt
        )
    }

    private static func sampleExposures(bundlePath: String) -> [DylibHijackExposure] {
        let pure = DylibHijackAnalyzer.exposures(
            imagePath: "\(bundlePath)/Contents/MacOS/Sample",
            executableDirectory: "\(bundlePath)/Contents/MacOS",
            dependencies: [
                DylibDependency(loadPath: weakLoadPath, isWeak: true),
                DylibDependency(loadPath: rpathLoadPath, isWeak: false),
            ],
            rpaths: ["@executable_path/../Early", "@executable_path/../Frameworks"],
            probe: DylibHijackAnalyzer.Probe(pathExists: { $0.hasSuffix("/Contents/Frameworks/libPresent.dylib") })
        )
        return pure
    }

    @Test("New report fields survive a JSON round trip and legacy JSON decodes to empty and absent")
    func codableRoundTripAndLegacyDecoding() throws {
        let bundlePath = "/Applications/Sample.app"
        let exposures = Self.sampleExposures(bundlePath: bundlePath)
        #expect(exposures.map(\.kind) == [.weakMissing, .rpathOrder])
        let receipt = AppStoreReceiptInfo(
            receiptPath: "\(bundlePath)/Contents/_MASReceipt/receipt", exists: true, byteSize: 4810, looksLikePKCS7: true
        )
        let report = Self.sampleReport(bundlePath: bundlePath, exposures: exposures, receipt: receipt)

        let data = try report.jsonData()
        let decoded = try JSONDecoder().decode(BundleAuditReport.self, from: data)
        #expect(decoded == report)
        #expect(decoded.dylibHijackExposures == exposures)
        #expect(decoded.appStoreReceipt == receipt)
        #expect(report.withSpctlAssessment("accepted").dylibHijackExposures == exposures)
        #expect(report.withSpctlAssessment("accepted").appStoreReceipt == receipt)

        var object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["dylibHijackExposures"] != nil)
        #expect(object["appStoreReceipt"] != nil)
        object.removeValue(forKey: "dylibHijackExposures")
        object.removeValue(forKey: "appStoreReceipt")
        let legacy = try JSONDecoder().decode(BundleAuditReport.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(legacy.dylibHijackExposures.isEmpty)
        #expect(legacy.appStoreReceipt == nil)
        #expect(legacy.verdict == report.verdict)
        #expect(legacy.findings == report.findings)
    }

    // MARK: - Dışa aktarma ve maskeleme

    @MainActor
    private func makeModel(language: AppLanguage) throws -> (model: AppModel, settings: AppSettings, cleanup: () -> Void) {
        let (suiteName, defaults) = makeTestDefaults("VerificatorHijackExport-\(language.rawValue)")
        let storeRoot = try Self.makeRoot()
        let settings = AppSettings(defaults: defaults)
        settings.language = language
        let model = AppModel(
            settings: settings,
            signatureStore: SignatureTrackerStore(fileURL: storeRoot.appendingPathComponent("signatures.json"))
        )
        return (model, settings, {
            defaults.removePersistentDomain(forName: suiteName)
            try? FileManager.default.removeItem(at: storeRoot)
        })
    }

    @Test("Markdown export includes the exposure section only when there are exposures", arguments: [AppLanguage.tr, .en, .ro])
    @MainActor
    func markdownExposureSection(language: AppLanguage) throws {
        let (model, settings, cleanup) = try makeModel(language: language)
        defer { cleanup() }

        let bundlePath = "/Applications/Sample.app"
        let exposures = Self.sampleExposures(bundlePath: bundlePath)
        let receipt = AppStoreReceiptInfo(
            receiptPath: "\(bundlePath)/Contents/_MASReceipt/receipt", exists: true, byteSize: 4810, looksLikePKCS7: true
        )
        let section = settings.t(.sectionDylibHijack)
        #expect(section != LKey.sectionDylibHijack.rawValue)

        let with = model.markdownReport(for: Self.sampleReport(bundlePath: bundlePath, exposures: exposures, receipt: receipt), redacted: false)
        #expect(with.contains("## \(section)"))
        #expect(with.contains(settings.t(.dylibHijackGroupCount, 2)))
        #expect(with.contains(settings.t(.dylibHijackKindWeakMissing)))
        #expect(with.contains(settings.t(.dylibHijackKindRpathOrder)))
        #expect(with.contains("`\(Self.weakLoadPath)`"))
        #expect(with.contains("`\(bundlePath)/Contents/Early/libPresent.dylib`"))
        #expect(with.contains("`\(bundlePath)/Contents/Frameworks/libPresent.dylib`"))
        #expect(with.contains(settings.t(.fieldAppStoreReceipt)))
        #expect(with.contains(settings.t(.appStoreReceiptWellFormed, 4810)))
        #expect(!with.contains("%1$"))

        let absentReceipt = AppStoreReceiptInfo(
            receiptPath: "\(bundlePath)/Contents/_MASReceipt/receipt", exists: false, byteSize: 0, looksLikePKCS7: false
        )
        let without = model.markdownReport(for: Self.sampleReport(bundlePath: bundlePath, receipt: absentReceipt), redacted: false)
        #expect(!without.contains(section))
        #expect(without.contains(settings.t(.appStoreReceiptAbsent)))

        let uninspected = model.markdownReport(for: Self.sampleReport(bundlePath: bundlePath), redacted: false)
        #expect(!uninspected.contains(settings.t(.fieldAppStoreReceipt)))
    }

    @Test("Redaction masks exposure and receipt paths in the model, JSON and Markdown")
    @MainActor
    func redactionMasksNewPaths() throws {
        let masker = DiagnosticMasker(homePath: "/Users/tester", userName: "tester", salt: Data([1, 2, 3, 4]))
        let bundlePath = "/Users/tester/Documents/ClientName/Internal Tool.app"
        let exposures = Self.sampleExposures(bundlePath: bundlePath)
        let receipt = AppStoreReceiptInfo(
            receiptPath: "\(bundlePath)/Contents/_MASReceipt/receipt", exists: true, byteSize: 4810, looksLikePKCS7: false
        )
        let report = Self.sampleReport(bundlePath: bundlePath, exposures: exposures, receipt: receipt)

        let redacted = report.redacted(using: masker)
        #expect(redacted.dylibHijackExposures.count == exposures.count)
        for (masked, raw) in zip(redacted.dylibHijackExposures, exposures) {
            #expect(masked.kind == raw.kind)
            #expect(masked.isWeak == raw.isWeak)
            #expect(masked.hijackPath == masker.maskPath(raw.hijackPath))
            #expect(masked.resolvedPath == raw.resolvedPath.map { masker.maskPath($0) })
            #expect(masked.candidatePaths == raw.candidatePaths.map { masker.maskPath($0) })
        }
        #expect(redacted.appStoreReceipt?.receiptPath == masker.maskPath(receipt.receiptPath))
        #expect(redacted.appStoreReceipt?.byteSize == 4810)
        #expect(redacted.verdict == report.verdict)

        let exported = try redacted.jsonString()
        for leaked in ["ClientName", "Internal Tool", "tester"] {
            #expect(!exported.contains(leaked), "redacted JSON leaks \"\(leaked)\"")
        }

        let (model, _, cleanup) = try makeModel(language: .en)
        defer { cleanup() }
        let markdown = model.markdownReport(for: report, redacted: true)
        #expect(markdown.contains(".app/Contents/Frameworks/"))
        for leaked in ["ClientName", "Internal Tool"] {
            #expect(!markdown.contains(leaked), "redacted Markdown leaks \"\(leaked)\"")
        }
    }
}
