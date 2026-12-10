// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation
import Testing
@testable import VerificatorCore

/// Tüm sistemi taramak pahalıdır (~10 sn) ve paralel testleri yavaşlatır; turlar `onlyPIDs` ile
/// test sürecinin kendisi ve `launchd` (PID 1) ile sınırlanır ve testler arasında paylaşılır.
/// Denetim eşzamanlı olarak bekler; işbirlikçi iş parçacığı havuzunu tıkayıp diğer testlerin
/// zamanlayıcılarını geciktirmemesi için GCD kuyruğunda çalıştırılır.
private enum LiveRunningAudits {
    static func offPool<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: work()) }
        }
    }

    static let ownPID = ProcessInfo.processInfo.processIdentifier
    static let launchdPID: Int32 = 1
    static let scope: Set<Int32> = [ownPID, launchdPID]
    /// macOS PID üst sınırının (99999) çok üzerinde; hiçbir canlı süreçle eşleşmez.
    static let absentPID: Int32 = 2_000_000_000

    static let keyboardMask = EventTapList.keyboardEventMask
    static let mouseOnlyMask = UInt64(1) << 1

    static func tap(_ id: UInt32, pid: Int32, target: Int32 = 0, mask: UInt64, enabled: Bool, mode: EventTapMode = .listenOnly) -> EventTapInfo {
        EventTapInfo(tapID: id, tappingPID: pid, targetPID: target, eventsOfInterest: mask, isEnabled: enabled, mode: mode, location: .session)
    }

    static let injectedTaps: [EventTapInfo] = [
        tap(9001, pid: ownPID, mask: keyboardMask, enabled: true),
        tap(9002, pid: ownPID, target: 1, mask: mouseOnlyMask, enabled: true, mode: .activeFilter),
        tap(9003, pid: ownPID, mask: keyboardMask, enabled: false),
        tap(9004, pid: absentPID, mask: keyboardMask, enabled: true),
    ]

    /// Dinleyici listesi enjekte edilmiş, açık dosyalar istenmemiş (varsayılan) tur.
    static let withTaps = Task {
        await offPool { SystemAudit.auditRunningProcesses(eventTapSnapshot: .taps(injectedTaps), onlyPIDs: scope) }
    }

    /// Dinleyici listesi okunamamış, açık dosyalar istenmiş tur; tur boyunca açık tutulan işaret dosyasının adını da taşır.
    static let unavailableWithOpenFiles = Task {
        await offPool { () -> (summary: RunningProcessesAuditSummary, markerName: String) in
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("verificator-openfiles-\(UUID().uuidString).txt")
            FileManager.default.createFile(atPath: url.path, contents: Data("marker".utf8))
            let handle = FileHandle(forReadingAtPath: url.path)
            defer {
                try? handle?.close()
                try? FileManager.default.removeItem(at: url)
            }
            let summary = SystemAudit.auditRunningProcesses(
                includeOpenFiles: true,
                eventTapSnapshot: .unavailable(cgError: 1000),
                onlyPIDs: scope
            )
            return (summary, url.lastPathComponent)
        }
    }
}

@Suite("Running Process Event Taps And Open Files Tests")
struct RunningProcessTapsAndOpenFilesTests {

    private func sampleItem(
        pid: Int32 = 4242,
        executablePath: String = "/usr/bin/true",
        eventTaps: [EventTapInfo] = [],
        openFiles: ProcessOpenFiles.Listing? = nil,
        openFilesFailure: ProcessOpenFiles.Failure? = nil
    ) -> RunningProcessItem {
        RunningProcessItem(
            pid: pid,
            name: "SampleProc",
            executablePath: executablePath,
            bundlePath: nil,
            teamIdentifier: "not set",
            authorities: [],
            hasOfficialAppleChain: false,
            isQuarantined: false,
            dyldInsertLibraries: [],
            envReadable: true,
            eventTaps: eventTaps,
            openFiles: openFiles,
            openFilesFailure: openFilesFailure,
            verdict: .clean,
            findings: []
        )
    }

    /// Bulgu kimlikleri (UUID) her turda yeniden üretilir; karşılaştırma içerik üzerinden yapılır.
    private func signature(of findings: [ForensicFinding]) -> [String] {
        findings.map { "\($0.severity.rawValue)|\($0.titleKey.rawValue)|\($0.descKey.rawValue)|\($0.detailSuffix)" }
    }

    // MARK: - Olay dinleyicileri

    @Test("Injected event taps attach to the installing process only and are counted")
    func tapsAttachToInstallerAndAreCounted() async throws {
        let summary = await LiveRunningAudits.withTaps.value
        let own = try #require(summary.items.first { $0.pid == LiveRunningAudits.ownPID })

        #expect(own.eventTaps.map(\.tapID).sorted() == [9001, 9002, 9003])
        #expect(own.hasEnabledKeyboardTap)
        #expect(summary.eventTapsAvailable)
        #expect(summary.keyboardTapProcessCount == 1)

        // Var olmayan PID'e ait dinleyici hiçbir sürece iliştirilmez; diğer süreçler dinleyicisiz kalır.
        #expect(summary.totalCount == 2)
        let launchd = try #require(summary.items.first { $0.pid == LiveRunningAudits.launchdPID })
        #expect(launchd.eventTaps.isEmpty)
        #expect(!launchd.hasEnabledKeyboardTap)
    }

    @Test("Only an enabled keyboard-covering tap counts as a keyboard tap")
    func keyboardTapCountingRules() {
        let enabledKeyboard = LiveRunningAudits.tap(1, pid: 10, mask: LiveRunningAudits.keyboardMask, enabled: true)
        let disabledKeyboard = LiveRunningAudits.tap(2, pid: 11, mask: LiveRunningAudits.keyboardMask, enabled: false)
        let enabledMouse = LiveRunningAudits.tap(3, pid: 12, mask: LiveRunningAudits.mouseOnlyMask, enabled: true)

        let items = [
            sampleItem(pid: 10, eventTaps: [enabledKeyboard, enabledMouse]),
            sampleItem(pid: 11, eventTaps: [disabledKeyboard]),
            sampleItem(pid: 12, eventTaps: [enabledMouse]),
            sampleItem(pid: 13),
        ]
        #expect(items.map(\.hasEnabledKeyboardTap) == [true, false, false, false])

        let summary = RunningProcessesAuditSummary(scannedAt: "fixture", items: items, uniqueBinariesCount: 1)
        #expect(summary.keyboardTapProcessCount == 1)
        #expect(summary.eventTapsAvailable)
        // Dinleyiciler bilgi amaçlıdır: hüküm sayaçlarını değiştirmez.
        #expect(summary.cleanCount == 4)
        #expect(summary.warningCount == 0)
        #expect(summary.tamperedCount == 0)
    }

    @Test("An unavailable tap list is carried through as unavailable while the audit still completes")
    func unavailableTapListIsCarriedThrough() async {
        let summary = await LiveRunningAudits.unavailableWithOpenFiles.value.summary
        #expect(summary.totalCount == 2)
        #expect(!summary.eventTapsAvailable)
        #expect(summary.keyboardTapProcessCount == 0)
        #expect(summary.items.allSatisfy { $0.eventTaps.isEmpty })
    }

    @Test("Verdict and findings of a process are identical with and without event taps")
    func tapsNeverChangeVerdictOrFindings() async throws {
        let withTaps = try #require(await LiveRunningAudits.withTaps.value.items.first { $0.pid == LiveRunningAudits.ownPID })
        let withoutTaps = try #require(
            await LiveRunningAudits.unavailableWithOpenFiles.value.summary.items.first { $0.pid == LiveRunningAudits.ownPID }
        )
        #expect(withTaps.hasEnabledKeyboardTap)
        #expect(withoutTaps.eventTaps.isEmpty)
        #expect(withTaps.executablePath == withoutTaps.executablePath)
        #expect(withTaps.verdict == withoutTaps.verdict)
        #expect(signature(of: withTaps.findings) == signature(of: withoutTaps.findings))
    }

    // MARK: - Açık dosyalar

    @Test("Open files are absent by default and collected per process only when requested")
    func openFilesAreOptIn() async throws {
        let defaultRun = await LiveRunningAudits.withTaps.value
        #expect(defaultRun.items.allSatisfy { $0.openFiles == nil && $0.openFilesFailure == nil })
        let defaultJSON = String(decoding: try defaultRun.jsonData(prettyPrinted: false), as: UTF8.self)
        #expect(!defaultJSON.contains("\"openFiles\""))
        #expect(!defaultJSON.contains("\"openFilesFailure\""))

        let requested = await LiveRunningAudits.unavailableWithOpenFiles.value
        // İstendiğinde her süreç ya bir liste ya da okunamama nedeni taşır; ikisi birden olmaz.
        #expect(requested.summary.items.allSatisfy { ($0.openFiles == nil) != ($0.openFilesFailure == nil) })
        let own = try #require(requested.summary.items.first { $0.pid == LiveRunningAudits.ownPID })
        let listing = try #require(own.openFiles)
        #expect(listing.paths.contains { ($0 as NSString).lastPathComponent == requested.markerName })
        #expect(listing.paths.count <= ProcessOpenFiles.defaultLimit)
    }

    @Test("On-demand read lists the scanned process and refuses a reused PID")
    func onDemandReadGuardsAgainstPidReuse() throws {
        let ownPID = ProcessInfo.processInfo.processIdentifier
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(ownPID, &buffer, UInt32(buffer.count))
        try #require(length > 0)
        let ownPath = String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("verificator-ondemand-\(UUID().uuidString).txt")
        FileManager.default.createFile(atPath: url.path, contents: Data("marker".utf8))
        let handle = try #require(FileHandle(forReadingAtPath: url.path))
        defer {
            try? handle.close()
            try? FileManager.default.removeItem(at: url)
        }

        guard case .files(let listing) = SystemAudit.readOpenFiles(for: sampleItem(pid: ownPID, executablePath: ownPath)) else {
            Issue.record("Own process must be readable on demand")
            return
        }
        #expect(listing.paths.contains { ($0 as NSString).lastPathComponent == url.lastPathComponent })

        // Aynı PID, tarama anındakinden farklı bir yürütülebilir dosya: başka sürecin dosyaları gösterilmez.
        let reused = SystemAudit.readOpenFiles(for: sampleItem(pid: ownPID, executablePath: "/usr/bin/true"))
        #expect(reused == .unreadable(.processNotFound, errno: ESRCH))

        let absent = SystemAudit.readOpenFiles(for: sampleItem(pid: LiveRunningAudits.absentPID))
        #expect(absent == .unreadable(.processNotFound, errno: ESRCH))
    }

    @Test("Redaction masks collected open-file paths and leaves every other field untouched")
    func redactionMasksOpenFilePaths() throws {
        let masker = DiagnosticMasker(homePath: "/Users/sampleuser", userName: "sampleuser", salt: Data(repeating: 7, count: 32))
        let paths = [
            "/Users/sampleuser/Documents/Secret Plan.txt",
            "/Users/otherperson/Notes/diary.md",
            "/usr/lib/libSystem.B.dylib",
        ]
        let tap = LiveRunningAudits.tap(1, pid: 4242, mask: LiveRunningAudits.keyboardMask, enabled: true)
        let collected = sampleItem(eventTaps: [tap], openFiles: ProcessOpenFiles.Listing(paths: paths, isTruncated: true))
        let denied = sampleItem(pid: 4243, openFilesFailure: .permissionDenied)
        let notCollected = sampleItem(pid: 4244)
        let summary = RunningProcessesAuditSummary(
            scannedAt: "fixture",
            items: [collected, denied, notCollected],
            uniqueBinariesCount: 1,
            eventTapsAvailable: false
        )

        let redacted = summary.redactingOpenFiles(using: masker)
        let masked = try #require(redacted.items[0].openFiles)
        #expect(masked.paths.count == 3)
        #expect(masked.isTruncated)
        #expect(masked.paths[0].hasPrefix("~/‹item-"))
        #expect(masked.paths[0].hasSuffix(".txt"))
        #expect(masked.paths[2] == "/usr/lib/libSystem.B.dylib")

        let json = String(decoding: try redacted.jsonData(prettyPrinted: false), as: UTF8.self)
        for leaked in ["sampleuser", "Secret Plan", "otherperson", "diary"] {
            #expect(!json.contains(leaked), "Redacted output still contains '\(leaked)'")
        }

        // Açık dosya dışındaki alanlar ve toplanmamış süreçler aynen korunur.
        #expect(redacted.items[0].executablePath == collected.executablePath)
        #expect(redacted.items[0].eventTaps == collected.eventTaps)
        #expect(redacted.items[0].verdict == collected.verdict)
        #expect(redacted.items[1] == denied)
        #expect(redacted.items[2] == notCollected)
        #expect(redacted.eventTapsAvailable == summary.eventTapsAvailable)
        #expect(redacted.keyboardTapProcessCount == summary.keyboardTapProcessCount)
        #expect(redacted.scannedAt == summary.scannedAt)
    }

    // MARK: - Geriye dönük uyumluluk

    @Test("JSON written before event taps and open files existed still decodes")
    func legacyJSONDecodes() throws {
        let legacyItem = #"{"authorities":[],"dyldInsertLibraries":[],"dynamicSignatureMismatch":false,"envReadable":true,"executablePath":"/usr/bin/true","findings":[],"hasOfficialAppleChain":false,"id":42,"isQuarantined":false,"name":"TestProc","networkSockets":[],"parentName":"launchd","parentPid":1,"pid":42,"teamIdentifier":"not set","unsignedMappedLibraries":[],"verdict":"clean"}"#
        let item = try JSONDecoder().decode(RunningProcessItem.self, from: Data(legacyItem.utf8))
        #expect(item.eventTaps.isEmpty)
        #expect(!item.hasEnabledKeyboardTap)
        #expect(item.openFiles == nil)
        #expect(item.openFilesFailure == nil)

        let legacySummary = #"{"cleanCount":1,"dyldEnvCount":0,"items":[\#(legacyItem)],"scannedAt":"fixture","tamperedCount":0,"totalCount":1,"uniqueBinariesCount":1,"warningCount":0,"wasCancelled":false}"#
        let summary = try JSONDecoder().decode(RunningProcessesAuditSummary.self, from: Data(legacySummary.utf8))
        #expect(summary.totalCount == 1)
        #expect(summary.items.first?.pid == 42)
        // Eski özetlerde dinleyici bilgisi toplanmamıştır: "yok" değil "okunamadı" olarak okunur.
        #expect(!summary.eventTapsAvailable)
        #expect(summary.keyboardTapProcessCount == 0)
    }

    @Test("New fields survive a JSON round trip")
    func newFieldsRoundTrip() throws {
        let tap = LiveRunningAudits.tap(7, pid: 4242, target: 99, mask: LiveRunningAudits.keyboardMask, enabled: true, mode: .activeFilter)
        let items = [
            sampleItem(eventTaps: [tap], openFiles: ProcessOpenFiles.Listing(paths: ["/usr/lib/dyld"], isTruncated: true)),
            sampleItem(pid: 4243, openFilesFailure: .permissionDenied),
        ]
        let summary = RunningProcessesAuditSummary(scannedAt: "fixture", items: items, uniqueBinariesCount: 1)
        let decoded = try JSONDecoder().decode(RunningProcessesAuditSummary.self, from: try summary.jsonData())
        #expect(decoded == summary)
        #expect(decoded.items[0].eventTaps == [tap])
        #expect(decoded.items[0].openFiles?.isTruncated == true)
        #expect(decoded.items[1].openFilesFailure == .permissionDenied)
        #expect(decoded.keyboardTapProcessCount == 1)
    }

    // MARK: - CLI

    @Test("--open-files is accepted only together with --running")
    func openFilesFlagRequiresRunningMode() {
        #expect(CLIUsageRules.openFilesFlag == "--open-files")
        #expect(CLIUsageRules.runningFlag == "--running")

        #expect(CLIUsageRules.openFilesUsageError(openFilesRequested: true, isRunningMode: true) == nil)
        #expect(CLIUsageRules.openFilesUsageError(openFilesRequested: false, isRunningMode: true) == nil)
        #expect(CLIUsageRules.openFilesUsageError(openFilesRequested: false, isRunningMode: false) == nil)

        let error = CLIUsageRules.openFilesUsageError(openFilesRequested: true, isRunningMode: false)
        #expect(error?.contains("--open-files") == true)
        #expect(error?.contains("--running") == true)
    }
}
