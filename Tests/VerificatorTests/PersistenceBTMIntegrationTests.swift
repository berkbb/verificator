// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Testing
@testable import VerificatorCore

@Suite("Persistence BTM Integration Tests")
struct PersistenceBTMIntegrationTests {
    private func tempDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("PersistenceBTMIntegrationTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func database(items: [BTMItem]) -> BTMDatabase {
        BTMDatabase(
            schemaVersion: 18,
            layout: .perUser,
            users: [BTMUserRecords(userIdentifier: "fixture-user", uid: 501, items: items)]
        )
    }

    private func btmItem(
        kind: Int = 0x8,
        url: URL? = nil,
        executablePath: String? = "/usr/bin/true",
        disposition: BTMDisposition = [.enabled, .allowed]
    ) -> BTMItem {
        BTMItem(
            userIdentifier: "fixture-user",
            uid: 501,
            identifier: "42.com.example.fixture",
            name: "Fixture Item",
            developerName: "Fixture Developer",
            teamIdentifier: "EXAMPLETEAM",
            type: BTMItemType(rawValue: kind),
            disposition: disposition,
            url: url?.absoluteString,
            executablePath: executablePath
        )
    }

    @Test("A matching launchd record annotates without changing the row or verdict")
    func matchingRecordOnlyAnnotates() throws {
        let root = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let plistURL = root.appendingPathComponent("com.example.fixture.plist")
        let plist: [String: Any] = [
            "Label": "com.example.fixture",
            "Program": "/usr/bin/true",
            "RunAtLoad": true,
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: plistURL)

        let directories: [(scope: PersistenceScope, url: URL)] = [(.userAgent, root)]
        let baseline = SystemAudit.auditPersistence(directories: directories)
        let summary = SystemAudit.auditPersistence(
            directories: directories,
            btmResult: .ok(database(items: [
                btmItem(url: plistURL, executablePath: "/usr/bin/true"),
            ]))
        )

        #expect(baseline.totalCount == 1)
        #expect(summary.totalCount == baseline.totalCount)
        #expect(summary.btmOutcome == .ok)
        let original = try #require(baseline.items.first)
        let annotated = try #require(summary.items.first)
        #expect(annotated.id == original.id)
        #expect(annotated.verdict == original.verdict)
        #expect(annotated.findings == original.findings)
        #expect(annotated.btmDetail?.enabled == true)
        #expect(annotated.btmDetail?.allowed == true)
    }

    @Test("An unmatched login item is listed once as a BTM item")
    func unmatchedRecordBecomesItem() throws {
        let root = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let record = btmItem(kind: 0x4, url: nil, executablePath: "/usr/bin/true")
        let summary = SystemAudit.auditPersistence(
            directories: [(.userAgent, root)],
            btmResult: .ok(database(items: [record]))
        )

        #expect(summary.totalCount == 1)
        let item = try #require(summary.items.first)
        #expect(item.scope == .backgroundTask)
        #expect(item.btmDetail?.kind == .loginItem)
        #expect(item.btmDetail?.managed == false)
        #expect(item.programPath == "/usr/bin/true")
    }

    @Test("Distinct BTM read outcomes are retained")
    func carriesReadOutcomes() throws {
        let root = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let directories: [(scope: PersistenceScope, url: URL)] = [(.userAgent, root)]

        #expect(SystemAudit.auditPersistence(directories: directories, btmResult: .databaseNotFound).btmOutcome == .databaseNotFound)
        #expect(SystemAudit.auditPersistence(directories: directories, btmResult: .accessDenied).btmOutcome == .accessDenied)
        #expect(SystemAudit.auditPersistence(directories: directories, btmResult: .unsupportedFormat(.malformedPropertyList)).btmOutcome == .unsupportedFormat)
    }

    @Test("Legacy persistence JSON decodes without BTM fields")
    func legacyDecodeAndRoundTrip() throws {
        let summary = PersistenceAuditSummary(scannedAt: "2026-01-01T00:00:00Z", items: [], locationStatuses: [])
        var object = try #require(try JSONSerialization.jsonObject(with: summary.jsonData()) as? [String: Any])
        object.removeValue(forKey: "btmOutcome")
        let legacy = try JSONSerialization.data(withJSONObject: object)
        let decoded = try JSONDecoder().decode(PersistenceAuditSummary.self, from: legacy)
        #expect(decoded.btmOutcome == nil)
        #expect(decoded.items.isEmpty)

        let withBTM = PersistenceAuditSummary(
            scannedAt: "2026-01-01T00:00:00Z",
            items: [],
            btmOutcome: .accessDenied
        )
        let roundTrip = try JSONDecoder().decode(PersistenceAuditSummary.self, from: withBTM.jsonData())
        #expect(roundTrip.btmOutcome == .accessDenied)
    }

    @Test("Redaction masks unmatched BTM executable paths")
    func redactionMasksBTMPaths() throws {
        let root = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let executable = root.appendingPathComponent("Private Helper")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: executable)
        let summary = SystemAudit.auditPersistence(
            directories: [(.userAgent, root)],
            btmResult: .ok(database(items: [btmItem(kind: 0x4, executablePath: executable.path)]))
        )
        let masker = DiagnosticMasker(homePath: root.path, userName: "fixture-user", salt: Data(repeating: 7, count: 32))
        let redacted = summary.redacted(using: masker)

        let item = try #require(redacted.items.first)
        #expect(item.programPath?.contains(root.path) == false)
        #expect(item.programPath != executable.path)
    }
}
