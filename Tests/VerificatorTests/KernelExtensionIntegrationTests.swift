// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Testing
@testable import VerificatorCore

/// Envanter her testte enjekte edilir; hiçbir test bu Mac'in gerçek kext ya da sistem uzantılarına bakmaz.
@Suite("Kernel & System Extension Integration Tests")
struct KernelExtensionIntegrationTests {
    // MARK: - Fixtures

    private static func now() -> String {
        ISO8601DateFormatter().string(from: Date())
    }

    private static func outcome(
        _ source: KernelInventorySource,
        _ status: KernelInventoryStatus = .ok,
        failure: KernelInventoryFailure? = nil
    ) -> KernelInventoryOutcome {
        KernelInventoryOutcome(status: status, source: source, failure: failure)
    }

    private static func snapshot(
        kexts: [InstalledKernelExtension] = [],
        installedOutcome: KernelInventoryOutcome? = nil,
        loaded: [LoadedKernelExtension] = [],
        totalLoaded: Int = 0,
        loadedOutcome: KernelInventoryOutcome? = nil,
        systemExtensions: [SystemExtensionRecord] = [],
        systemOutcome: KernelInventoryOutcome? = nil
    ) -> KernelExtensionInventorySnapshot {
        KernelExtensionInventorySnapshot(
            installed: InstalledKernelExtensionInventory(
                outcome: installedOutcome ?? outcome(.extensionsDirectory),
                extensions: kexts
            ),
            loaded: LoadedKernelExtensionInventory(
                outcome: loadedOutcome ?? outcome(.kmutilShowLoaded),
                extensions: loaded,
                totalLoadedCount: totalLoaded
            ),
            systemExtensions: SystemExtensionInventory(
                outcome: systemOutcome ?? outcome(.systemExtensionsDatabase),
                extensions: systemExtensions,
                developerModeEnabled: false
            )
        )
    }

    private static func kext(bundlePath: String, identifier: String, executablePath: String?) -> InstalledKernelExtension {
        InstalledKernelExtension(
            bundlePath: bundlePath,
            bundleIdentifier: identifier,
            version: "42",
            shortVersion: "1.2.3",
            executablePath: executablePath,
            infoPlistPath: nil,
            infoPlistFailure: nil
        )
    }

    private static func systemExtension(
        identifier: String,
        state: SystemExtensionState = .activatedEnabled,
        stagedBundlePath: String?,
        uniqueID: String = UUID().uuidString
    ) -> SystemExtensionRecord {
        SystemExtensionRecord(
            identifier: identifier,
            teamIdentifier: "EXAMPLETEAM",
            shortVersion: "2.0",
            buildVersion: "200",
            state: state,
            rawState: state.rawValue,
            categories: [.networkExtension],
            rawCategories: [SystemExtensionCategory.networkExtension.rawValue],
            originPath: stagedBundlePath,
            containerAppPath: nil,
            stagedBundlePath: stagedBundlePath,
            uniqueID: uniqueID,
            stagedCDHashes: [],
            displayName: nil
        )
    }

    private static func loadedKext(_ identifier: String) -> LoadedKernelExtension {
        LoadedKernelExtension(
            index: 201,
            referenceCount: 0,
            loadAddress: "0",
            size: 0,
            wiredSize: 0,
            bundleIdentifier: identifier,
            version: "1.2.3",
            uuid: nil,
            linkedAgainst: []
        )
    }

    private func makeTempDirectory(prefix: String) throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    /// Apple imzalı `/usr/bin/true` kopyası (imza kopyada da geçerlidir).
    @discardableResult
    private func copyAppleSignedBinary(to url: URL) throws -> URL {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: url)
        return url
    }

    /// Her mimari diliminin imzalı ilk kod sayfasında bir baytı yerinde değiştirir; gömülü imza aynı kalır.
    private func patchCodePagesInPlace(at url: URL) throws {
        var data = try Data(contentsOf: url)
        func bigEndian32(_ offset: Int) -> Int {
            Int(data[offset]) << 24 | Int(data[offset + 1]) << 16 | Int(data[offset + 2]) << 8 | Int(data[offset + 3])
        }
        var sliceOffsets = [0]
        if data.count > 8, bigEndian32(0) == 0xCAFE_BABE {
            sliceOffsets = (0..<bigEndian32(4)).map { bigEndian32(8 + $0 * 20 + 8) }
        }
        for offset in sliceOffsets where offset + 0x2000 < data.count {
            data[offset + 0x2000] ^= 0xFF
        }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.write(contentsOf: data)
    }

    private func writeLaunchAgent(label: String, program: String, in directory: URL) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let plist: [String: Any] = ["Label": label, "ProgramArguments": [program], "RunAtLoad": true]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try data.write(to: directory.appendingPathComponent("\(label).plist"))
    }

    /// `Contents/Info.plist` + `Contents/MacOS/<ad>` düzeninde, Apple imzalı ikili taşıyan hazırlanmış uzantı paketi.
    private func makeStagedSystemExtension(named name: String, in root: URL) throws -> (bundle: URL, executable: URL) {
        let bundle = root.appendingPathComponent("\(name).systemextension", isDirectory: true)
        let executable = try copyAppleSignedBinary(to: bundle.appendingPathComponent("Contents/MacOS/\(name)"))
        let info: [String: Any] = ["CFBundleIdentifier": "com.example.\(name)", "CFBundleExecutable": name]
        let data = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        try data.write(to: bundle.appendingPathComponent("Contents/Info.plist"))
        return (bundle, executable)
    }

    private static func samplePosture(inventory: KernelExtensionInventorySnapshot?) -> SystemSecurityPosture {
        SystemSecurityPosture(
            scannedAt: now(),
            macOSVersion: "Version 0.0",
            kernelRelease: "0.0.0",
            hardwareModel: "Mac0,0",
            cpuArchitecture: "arm64",
            sipStatus: .enabled,
            sipDetail: "enabled",
            ssvStatus: .enabled,
            ssvDetail: "enabled",
            gatekeeperMasterStatus: .enabled,
            gatekeeperDetail: "assessments enabled",
            fileVaultBootEncrypted: true,
            bootVolumeName: "Macintosh HD",
            bootVolumeFormat: "APFS",
            firewallEnabled: true,
            firewallStealthMode: false,
            smartHealthStatus: .verified,
            smartDetail: "Verified",
            fullDiskAccessGranted: false,
            orphanedReceipts: [],
            receiptsAuditedCount: 3,
            kernelExtensionInventory: inventory
        )
    }

    /// JSON nesnesinden (iç içe dahil) verilen anahtarları siler; bu alanlardan önce yazılmış dosyayı taklit eder.
    private func strippingKeys(_ keys: Set<String>, from data: Data) throws -> Data {
        func strip(_ value: Any) -> Any {
            if let dict = value as? [String: Any] {
                return dict.filter { !keys.contains($0.key) }.mapValues(strip)
            }
            if let array = value as? [Any] {
                return array.map(strip)
            }
            return value
        }
        return try JSONSerialization.data(withJSONObject: strip(try JSONSerialization.jsonObject(with: data)))
    }

    // MARK: - Posture

    @Test("An injected snapshot is carried into the posture model, and never changes the posture status")
    func postureCarriesInjectedSnapshot() {
        let populated = Self.snapshot(
            kexts: [Self.kext(bundlePath: "/Library/Extensions/Fixture.kext", identifier: "com.example.kext.fixture", executablePath: nil)],
            loaded: [Self.loadedKext("com.example.kext.fixture")],
            totalLoaded: 240,
            systemExtensions: [Self.systemExtension(identifier: "com.example.sysext.fixture", stagedBundlePath: nil)]
        )
        let empty = Self.snapshot()

        let withExtensions = SystemSecurityPostureAuditor.collect(includeOrphanReceipts: false, kernelInventory: populated)
        let withoutExtensions = SystemSecurityPostureAuditor.collect(includeOrphanReceipts: false, kernelInventory: empty)

        #expect(withExtensions.kernelExtensionInventory == populated)
        #expect(withExtensions.kernelExtensionInventory?.installed.extensions.count == 1)
        #expect(withExtensions.kernelExtensionInventory?.loaded.extensions.count == 1)
        #expect(withExtensions.kernelExtensionInventory?.loaded.totalLoadedCount == 240)
        #expect(withExtensions.kernelExtensionInventory?.systemExtensions.extensions.count == 1)
        #expect(withoutExtensions.kernelExtensionInventory == empty)

        #expect(withExtensions.sipStatus == withoutExtensions.sipStatus)
        #expect(withExtensions.ssvStatus == withoutExtensions.ssvStatus)
        #expect(withExtensions.gatekeeperMasterStatus == withoutExtensions.gatekeeperMasterStatus)
        #expect(withExtensions.fileVaultBootEncrypted == withoutExtensions.fileVaultBootEncrypted)
        #expect(withExtensions.firewallEnabled == withoutExtensions.firewallEnabled)
        #expect(withExtensions.smartHealthStatus == withoutExtensions.smartHealthStatus)
        #expect(withExtensions.orphanedReceipts == withoutExtensions.orphanedReceipts)
    }

    @Test("An unavailable source stays unavailable in the posture model and its exports, not zero")
    func postureKeepsUnavailableSource() throws {
        let unavailable = Self.snapshot(
            installedOutcome: Self.outcome(.extensionsDirectory, .unavailable, failure: .unreadable),
            loadedOutcome: Self.outcome(.kmutilShowLoaded, .unavailable, failure: .toolFailed),
            systemOutcome: Self.outcome(.systemExtensionsDatabase, .unparseable, failure: .malformed)
        )
        let posture = SystemSecurityPostureAuditor.collect(includeOrphanReceipts: false, kernelInventory: unavailable)
        let inventory = try #require(posture.kernelExtensionInventory)
        #expect(inventory.installed.outcome.status == .unavailable)
        #expect(inventory.installed.outcome.failure == .unreadable)
        #expect(inventory.loaded.outcome.status == .unavailable)
        #expect(inventory.systemExtensions.outcome.status == .unparseable)

        let decoded = try JSONDecoder().decode(SystemSecurityPosture.self, from: posture.jsonData())
        #expect(decoded.kernelExtensionInventory?.installed.outcome.status == .unavailable)
        #expect(decoded.kernelExtensionInventory?.systemExtensions.outcome.failure == .malformed)

        let markdown = DiagnosticReportBuilder.buildMarkdown(from: DiagnosticReportInput(systemPosture: posture))
        #expect(markdown.contains("installed third-party unreadable"))
        #expect(markdown.contains("System Extensions (informational): unreadable"))

        let readable = DiagnosticReportBuilder.buildMarkdown(
            from: DiagnosticReportInput(systemPosture: Self.samplePosture(inventory: Self.snapshot(totalLoaded: 240)))
        )
        #expect(readable.contains("installed third-party 0, loaded non-Apple 0 of 240"))
        #expect(readable.contains("System Extensions (informational): 0"))

        let uncollected = DiagnosticReportBuilder.buildMarkdown(
            from: DiagnosticReportInput(systemPosture: Self.samplePosture(inventory: nil))
        )
        #expect(!uncollected.contains("Kernel Extensions"))
    }

    @Test("Posture JSON written before the inventory field still decodes, and the field survives a round trip")
    func postureLegacyDecodeAndRoundTrip() throws {
        let inventory = Self.snapshot(
            kexts: [Self.kext(bundlePath: "/Library/Extensions/Fixture.kext", identifier: "com.example.kext.fixture", executablePath: nil)],
            totalLoaded: 240,
            systemExtensions: [Self.systemExtension(identifier: "com.example.sysext.fixture", stagedBundlePath: "/Library/SystemExtensions/fixture")]
        )
        let posture = Self.samplePosture(inventory: inventory)
        let encoded = try posture.jsonData()

        let roundTripped = try JSONDecoder().decode(SystemSecurityPosture.self, from: encoded)
        #expect(roundTripped == posture)
        #expect(roundTripped.withFullDiskAccess(true).kernelExtensionInventory == inventory)

        let legacy = try strippingKeys(["kernelExtensionInventory"], from: encoded)
        #expect(!String(decoding: legacy, as: UTF8.self).contains("kernelExtensionInventory"))
        let decodedLegacy = try JSONDecoder().decode(SystemSecurityPosture.self, from: legacy)
        #expect(decodedLegacy.kernelExtensionInventory == nil)
        #expect(decodedLegacy.sipStatus == posture.sipStatus)
        #expect(decodedLegacy.receiptsAuditedCount == posture.receiptsAuditedCount)
    }

    // MARK: - Persistence

    @Test("Injected kexts and system extensions become persistence items whose verdict comes only from the signature inspection")
    func persistenceListsExtensionsWithInspectionVerdicts() throws {
        let root = try makeTempDirectory(prefix: "verificator-kext-items")
        defer { try? FileManager.default.removeItem(at: root) }
        let agents = root.appendingPathComponent("LaunchAgents", isDirectory: true)

        let intactKext = try copyAppleSignedBinary(to: root.appendingPathComponent("Extensions/Intact.kext/Intact"))
        let patchedKext = try copyAppleSignedBinary(to: root.appendingPathComponent("Extensions/Patched.kext/Patched"))
        try patchCodePagesInPlace(at: patchedKext)
        let staged = try makeStagedSystemExtension(named: "StagedFixture", in: root)

        // Aynı ikililere işaret eden launchd öğeleri: uzantı hükmü bunlarınkiyle birebir aynı olmalıdır.
        try writeLaunchAgent(label: "com.example.twin.intact", program: intactKext.path, in: agents)
        try writeLaunchAgent(label: "com.example.twin.patched", program: patchedKext.path, in: agents)
        try writeLaunchAgent(label: "com.example.twin.staged", program: staged.executable.path, in: agents)

        let inventory = Self.snapshot(
            kexts: [
                Self.kext(bundlePath: intactKext.deletingLastPathComponent().path, identifier: "com.example.kext.intact", executablePath: intactKext.path),
                Self.kext(bundlePath: patchedKext.deletingLastPathComponent().path, identifier: "com.example.kext.patched", executablePath: patchedKext.path),
            ],
            systemExtensions: [Self.systemExtension(identifier: "com.example.sysext.staged", stagedBundlePath: staged.bundle.path)]
        )
        let summary = SystemAudit.auditPersistence(directories: [(.userAgent, agents)], kernelInventory: inventory)
        func item(_ label: String) throws -> PersistenceAuditItem {
            try #require(summary.items.first { $0.label == label })
        }

        let intactItem = try item("com.example.kext.intact")
        let patchedItem = try item("com.example.kext.patched")
        let stagedItem = try item("com.example.sysext.staged")
        #expect(intactItem.scope == .kernelExtension)
        #expect(patchedItem.scope == .kernelExtension)
        #expect(stagedItem.scope == .systemExtension)
        #expect(summary.items.filter { $0.scope == .kernelExtension }.count == 2)
        #expect(summary.items.filter { $0.scope == .systemExtension }.count == 1)
        #expect(summary.totalCount == 6)
        #expect(summary.kernelExtensionOutcome?.status == .ok)
        #expect(summary.systemExtensionOutcome?.status == .ok)

        #expect(intactItem.verdict == .clean)
        #expect(!intactItem.isInformational)
        #expect(intactItem.executableExists)
        #expect(intactItem.findings.isEmpty)
        #expect(patchedItem.verdict == .tampered)
        #expect(patchedItem.findings.contains { $0.titleKey == .findingVerifyFailedTitle && $0.severity == .critical })

        for (extensionItem, twinLabel) in [
            (intactItem, "com.example.twin.intact"),
            (patchedItem, "com.example.twin.patched"),
            (stagedItem, "com.example.twin.staged"),
        ] {
            let twin = try item(twinLabel)
            #expect(extensionItem.verdict == twin.verdict)
            #expect(extensionItem.findings == twin.findings)
            #expect(extensionItem.teamIdentifier == twin.teamIdentifier)
            #expect(extensionItem.authorities == twin.authorities)
        }
        #expect(stagedItem.informationalReason == nil)
        #expect(stagedItem.systemExtensionState == .activatedEnabled)
        #expect(stagedItem.programPath == staged.executable.path)
    }

    @Test("Verdicts and findings of pre-existing persistence items are identical with and without the snapshot")
    func extensionsDoNotChangeExistingItems() throws {
        let root = try makeTempDirectory(prefix: "verificator-kext-invariant")
        defer { try? FileManager.default.removeItem(at: root) }
        let agents = root.appendingPathComponent("LaunchAgents", isDirectory: true)

        let intact = try copyAppleSignedBinary(to: root.appendingPathComponent("bin/intact-helper"))
        let patched = try copyAppleSignedBinary(to: root.appendingPathComponent("bin/patched-helper"))
        try patchCodePagesInPlace(at: patched)
        try writeLaunchAgent(label: "com.example.intact", program: intact.path, in: agents)
        try writeLaunchAgent(label: "com.example.patched", program: patched.path, in: agents)
        try writeLaunchAgent(label: "com.example.missing", program: root.appendingPathComponent("bin/absent").path, in: agents)

        // Uzantılar aynı ikilileri paylaşır; ortak önbellek mevcut öğelerin sonucunu değiştirmemelidir.
        let inventory = Self.snapshot(
            kexts: [
                Self.kext(bundlePath: root.appendingPathComponent("bin").path, identifier: "com.example.kext.shared", executablePath: patched.path),
                Self.kext(bundlePath: root.appendingPathComponent("Codeless.kext").path, identifier: "com.example.kext.codeless", executablePath: nil),
            ],
            systemExtensions: [
                Self.systemExtension(identifier: "com.example.sysext.inactive", state: .terminatedWaitingToUninstallOnReboot, stagedBundlePath: nil),
            ]
        )

        let baseline = SystemAudit.auditPersistence(directories: [(.userAgent, agents)])
        let extended = SystemAudit.auditPersistence(directories: [(.userAgent, agents)], kernelInventory: inventory)

        #expect(baseline.totalCount == 3)
        #expect(baseline.kernelExtensionOutcome == nil)
        #expect(baseline.systemExtensionOutcome == nil)
        #expect(baseline.informationalCount == 0)
        #expect(!baseline.items.contains { $0.scope == .kernelExtension || $0.scope == .systemExtension })

        let launchdItems = extended.items.filter { $0.scope == .userAgent }
        #expect(launchdItems.count == 3)
        // Bulgu kimlikleri her turda yeniden üretilir; karşılaştırma kimlik dışındaki alanlarla yapılır.
        func signature(_ findings: [ForensicFinding]) -> [String] {
            findings.map { "\($0.severity.rawValue)|\($0.titleKey.rawValue)|\($0.descKey.rawValue)|\($0.detailSuffix)" }
        }
        for original in baseline.items {
            let counterpart = try #require(launchdItems.first { $0.id == original.id })
            #expect(counterpart.verdict == original.verdict)
            #expect(signature(counterpart.findings) == signature(original.findings))
            #expect(counterpart.executableExists == original.executableExists)
            #expect(counterpart.teamIdentifier == original.teamIdentifier)
            #expect(counterpart.authorities == original.authorities)
            #expect(counterpart.hasOfficialAppleChain == original.hasOfficialAppleChain)
            #expect(counterpart.isQuarantined == original.isQuarantined)
            #expect(counterpart.informationalReason == nil)
        }
        #expect(Set(baseline.items.map(\.verdict)) == [.clean, .warning, .tampered])
        #expect(extended.totalCount == 6)
        #expect(extended.missingExecutableCount == baseline.missingExecutableCount)
        #expect(extended.informationalCount == 2)
        #expect(extended.warningCount == baseline.warningCount)
        #expect(extended.cleanCount == baseline.cleanCount)
    }

    @Test("An inactive system extension and one with a missing staged path are informational, without a signature verdict")
    func inactiveAndUnstagedSystemExtensionsAreInformational() throws {
        let root = try makeTempDirectory(prefix: "verificator-sysext-info")
        defer { try? FileManager.default.removeItem(at: root) }
        let staged = try makeStagedSystemExtension(named: "InactiveFixture", in: root)
        try patchCodePagesInPlace(at: staged.executable)
        let absentPath = root.appendingPathComponent("Gone.systemextension", isDirectory: true).path

        let inventory = Self.snapshot(
            kexts: [Self.kext(bundlePath: root.appendingPathComponent("Codeless.kext").path, identifier: "com.example.kext.codeless", executablePath: nil)],
            systemExtensions: [
                // Etkin olmayan uzantının imzası bozuk olsa bile incelenmez.
                Self.systemExtension(identifier: "com.example.sysext.inactive", state: .terminatedWaitingToUninstallOnReboot, stagedBundlePath: staged.bundle.path),
                Self.systemExtension(identifier: "com.example.sysext.uninstalled", state: .uninstalled, stagedBundlePath: nil),
                Self.systemExtension(identifier: "com.example.sysext.unstaged", state: .activatedEnabled, stagedBundlePath: absentPath),
                Self.systemExtension(identifier: "com.example.sysext.nopath", state: .activatedWaitingForUser, stagedBundlePath: nil),
            ]
        )
        let summary = SystemAudit.auditPersistence(directories: [], kernelInventory: inventory)
        func item(_ label: String) throws -> PersistenceAuditItem {
            try #require(summary.items.first { $0.label == label })
        }

        #expect(try item("com.example.sysext.inactive").informationalReason == .notActivated)
        #expect(try item("com.example.sysext.uninstalled").informationalReason == .notActivated)
        #expect(try item("com.example.sysext.unstaged").informationalReason == .stagedBundleMissing)
        #expect(try item("com.example.sysext.nopath").informationalReason == .stagedBundleMissing)
        #expect(try item("com.example.kext.codeless").informationalReason == .noExecutable)
        #expect(try item("com.example.sysext.unstaged").programPath == absentPath)
        #expect(try item("com.example.sysext.inactive").teamIdentifier == "EXAMPLETEAM")

        #expect(summary.totalCount == 5)
        for entry in summary.items {
            #expect(entry.isInformational)
            #expect(entry.verdict == .clean)
            #expect(entry.findings.isEmpty)
            #expect(!entry.findings.contains { $0.titleKey == .persistenceExecutableMissing })
        }
        #expect(summary.informationalCount == 5)
        #expect(summary.cleanCount == 0)
        #expect(summary.warningCount == 0)
        #expect(summary.tamperedCount == 0)
        #expect(summary.missingExecutableCount == 0)
    }

    @Test("An unavailable extension source is reported as unavailable by the persistence audit, not as zero items")
    func persistenceKeepsUnavailableSource() throws {
        let inventory = Self.snapshot(
            installedOutcome: Self.outcome(.extensionsDirectory, .unavailable, failure: .missing),
            systemOutcome: Self.outcome(.systemExtensionsDatabase, .unavailable, failure: .unreadable)
        )
        let summary = SystemAudit.auditPersistence(directories: [], kernelInventory: inventory)
        #expect(summary.totalCount == 0)
        #expect(summary.kernelExtensionOutcome?.status == .unavailable)
        #expect(summary.kernelExtensionOutcome?.failure == .missing)
        #expect(summary.systemExtensionOutcome?.status == .unavailable)

        let decoded = try JSONDecoder().decode(PersistenceAuditSummary.self, from: summary.jsonData())
        #expect(decoded.kernelExtensionOutcome?.status == .unavailable)
        #expect(decoded.systemExtensionOutcome?.failure == .unreadable)
    }

    @Test("Persistence JSON written before the extension fields still decodes, and the new fields survive a round trip")
    func persistenceLegacyDecodeAndRoundTrip() throws {
        let root = try makeTempDirectory(prefix: "verificator-kext-json")
        defer { try? FileManager.default.removeItem(at: root) }
        let agents = root.appendingPathComponent("LaunchAgents", isDirectory: true)
        let helper = try copyAppleSignedBinary(to: root.appendingPathComponent("bin/helper"))
        try writeLaunchAgent(label: "com.example.helper", program: helper.path, in: agents)

        let inventory = Self.snapshot(
            kexts: [Self.kext(bundlePath: root.appendingPathComponent("bin").path, identifier: "com.example.kext.helper", executablePath: helper.path)],
            systemExtensions: [Self.systemExtension(identifier: "com.example.sysext.unstaged", stagedBundlePath: nil)]
        )
        let summary = SystemAudit.auditPersistence(directories: [(.userAgent, agents)], kernelInventory: inventory)
        let encoded = try summary.jsonData()

        let roundTripped = try JSONDecoder().decode(PersistenceAuditSummary.self, from: encoded)
        #expect(roundTripped == summary)
        #expect(roundTripped.items.first { $0.scope == .systemExtension }?.informationalReason == .stagedBundleMissing)
        #expect(roundTripped.items.first { $0.scope == .systemExtension }?.systemExtensionState == .activatedEnabled)
        #expect(roundTripped.informationalCount == 1)

        // Eski biçim: yalnızca launchd öğeleri, yeni alanların hiçbiri yok.
        let legacySummary = SystemAudit.auditPersistence(directories: [(.userAgent, agents)])
        let legacy = try strippingKeys(
            ["kernelExtensionOutcome", "systemExtensionOutcome", "informationalReason", "systemExtensionState"],
            from: legacySummary.jsonData()
        )
        let decodedLegacy = try JSONDecoder().decode(PersistenceAuditSummary.self, from: legacy)
        #expect(decodedLegacy.totalCount == 1)
        #expect(decodedLegacy.kernelExtensionOutcome == nil)
        #expect(decodedLegacy.systemExtensionOutcome == nil)
        let legacyItem = try #require(decodedLegacy.items.first)
        #expect(legacyItem.informationalReason == nil)
        #expect(legacyItem.systemExtensionState == nil)
        #expect(!legacyItem.isInformational)
        #expect(legacyItem.verdict == legacySummary.items.first?.verdict)
    }

    // MARK: - Redaction

    @Test("Redaction masks the new extension paths in the posture model, its JSON and the persistence output")
    func redactionMasksExtensionPaths() throws {
        let masker = DiagnosticMasker(homePath: "/Users/tester", userName: "tester", salt: Data([1, 2, 3, 4]))
        let kextPath = "/Users/tester/Documents/ClientName/Fixture.kext"
        let stagedPath = "/Users/tester/Documents/ClientName/Staged.systemextension"
        let inventory = Self.snapshot(
            kexts: [
                InstalledKernelExtension(
                    bundlePath: kextPath,
                    bundleIdentifier: "com.example.kext.fixture",
                    version: "42",
                    shortVersion: "1.2.3",
                    executablePath: "\(kextPath)/Contents/MacOS/Fixture",
                    infoPlistPath: "\(kextPath)/Contents/Info.plist",
                    infoPlistFailure: nil,
                    parentBundlePath: "/Users/tester/Documents/ClientName/Parent.kext"
                ),
            ],
            systemExtensions: [
                SystemExtensionRecord(
                    identifier: "com.example.sysext.fixture",
                    teamIdentifier: "EXAMPLETEAM",
                    shortVersion: "2.0",
                    buildVersion: "200",
                    state: .activatedEnabled,
                    rawState: SystemExtensionState.activatedEnabled.rawValue,
                    categories: [.endpointSecurity],
                    rawCategories: [SystemExtensionCategory.endpointSecurity.rawValue],
                    originPath: "/Users/tester/Documents/ClientName/Host.app/Contents/Library/SystemExtensions/Staged.systemextension",
                    containerAppPath: "/Users/tester/Documents/ClientName/Host.app",
                    stagedBundlePath: stagedPath
                ),
            ]
        )

        let redacted = Self.samplePosture(inventory: inventory).redacted(using: masker)
        let masked = try #require(redacted.kernelExtensionInventory)
        let rawKext = try #require(inventory.installed.extensions.first)
        let maskedKext = try #require(masked.installed.extensions.first)
        #expect(maskedKext.bundlePath == masker.maskPath(rawKext.bundlePath))
        #expect(maskedKext.executablePath == rawKext.executablePath.map { masker.maskPath($0) })
        #expect(maskedKext.infoPlistPath == rawKext.infoPlistPath.map { masker.maskPath($0) })
        #expect(maskedKext.parentBundlePath == rawKext.parentBundlePath.map { masker.maskPath($0) })
        #expect(maskedKext.bundleIdentifier == rawKext.bundleIdentifier)
        let rawRecord = try #require(inventory.systemExtensions.extensions.first)
        let maskedRecord = try #require(masked.systemExtensions.extensions.first)
        #expect(maskedRecord.stagedBundlePath == masker.maskPath(stagedPath))
        #expect(maskedRecord.originPath == rawRecord.originPath.map { masker.maskPath($0) })
        #expect(maskedRecord.containerAppPath == rawRecord.containerAppPath.map { masker.maskPath($0) })
        #expect(maskedRecord.identifier == rawRecord.identifier)
        #expect(maskedRecord.state == rawRecord.state)
        #expect(masked.installed.outcome == inventory.installed.outcome)
        #expect(masked.loaded == inventory.loaded)

        let exported = String(decoding: try redacted.jsonData(), as: UTF8.self)
        let diagnostic = DiagnosticReportBuilder.buildMarkdown(
            from: DiagnosticReportInput(systemPosture: Self.samplePosture(inventory: inventory)),
            masker: masker
        )
        // CLI `--persistence --redact` çıktısı özet JSON'unu metin düzeyinde maskeler.
        let persistence = SystemAudit.auditPersistence(directories: [], kernelInventory: inventory)
        let persistenceJSON = masker.redact(text: String(decoding: try persistence.jsonData(), as: UTF8.self))
        #expect(persistence.totalCount == 2)
        for leaked in ["tester", "ClientName"] {
            #expect(!exported.contains(leaked), "redacted posture JSON leaks \"\(leaked)\"")
            #expect(!diagnostic.contains(leaked), "diagnostic report leaks \"\(leaked)\"")
        }
        #expect(!persistenceJSON.contains("tester"), "redacted persistence JSON leaks the user name")
    }

    // MARK: - Localization

    @Test("Every scope, state, category and informational reason has a non-empty label in all three languages")
    func extensionLabelsAreLocalized() {
        let table = StringTable(bundle: .main)
        let states: [SystemExtensionState] = [
            .activatedEnabled, .activatedEnabling, .activatedDisabled, .activatedWaitingForUser,
            .activatedWaitingToUpgrade, .activatedWaitingToUpgradeOnReboot, .terminatedWaitingToUninstallOnReboot,
            .terminatingForDisable, .terminatingForDisableButStillRunning, .terminatingForUninstall,
            .terminatingForUninstallButStillRunning, .terminatingForUninstallViaDelegate,
            .terminatingForUpgradeViaDelegate, .uninstalled, .unknown,
        ]
        let categories: [SystemExtensionCategory] = [.driverExtension, .networkExtension, .endpointSecurity, .mediaExtension, .unknown]
        let reasons: [PersistenceInformationalReason] = [.notActivated, .stagedBundleMissing, .noExecutable]
        let keys = PersistenceScope.allCases.map(\.labelKey) + states.map(\.labelKey)
            + categories.map(\.labelKey) + reasons.map(\.labelKey)
        for language in ["tr", "en", "ro"] {
            for key in keys {
                let text = table.string(key, language: language)
                #expect(!text.isEmpty && text != key.rawValue, "\(key.rawValue) is not localized in \(language)")
            }
            let loaded = table.format(.postureExtLoadedOfTotal, language: language, 2, 240)
            #expect(loaded.contains("2") && loaded.contains("240") && !loaded.contains("%"))
            #expect(table.format(.postureExtInstalledLine, language: language, "7").contains("7"))
        }
        #expect(states.filter(\.isActivated).count == 6)
        #expect(!SystemExtensionState.uninstalled.isActivated)
        #expect(!SystemExtensionState.unknown.isActivated)
    }
}
