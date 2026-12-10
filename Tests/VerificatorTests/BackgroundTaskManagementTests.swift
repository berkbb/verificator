// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Darwin.membership
import Foundation
import Testing
@testable import VerificatorCore

// MARK: - Sentetik arşiv üreticileri (gerçek `NSKeyedArchiver` çıktısı, daemon ile aynı anahtarlar)

/// Tek bir `ItemRecord` için sentetik değerler; `overrides` bir anahtarı kasıtlı olarak yanlış türle yazar.
private struct RecordFixture {
    var uuid: UUID? = UUID()
    var identifier: String?
    var name: String?
    var developerName: String?
    var teamIdentifier: String?
    var type = 0
    var flags = 0
    var disposition = 0
    var url: URL?
    var executablePath: String?
    var programArguments: [String]?
    var bundleIdentifier: String?
    var container: String?
    var items: [String]?
    var associatedBundleIdentifiers: [String]?
    var generation = 0
    var designatedRequirement: String?
    var lightweightRequirement: Data?
    var sha256: Data?
    var modificationDate: Date?
    var executableModificationDate: Date?
    var lastUseDate: Date?
    var overrides: [String: Any] = [:]

    func expected(userIdentifier: String, uid: uid_t?) -> BTMItem {
        BTMItem(
            userIdentifier: userIdentifier,
            uid: uid,
            uuid: uuid,
            identifier: identifier,
            name: name,
            developerName: developerName,
            teamIdentifier: teamIdentifier,
            type: BTMItemType(rawValue: type),
            flags: BTMItemFlags(rawValue: flags),
            disposition: BTMDisposition(rawValue: disposition),
            url: url?.absoluteString,
            executablePath: executablePath,
            programArguments: programArguments ?? [],
            bundleIdentifier: bundleIdentifier,
            containerIdentifier: container,
            embeddedItemIdentifiers: items ?? [],
            associatedBundleIdentifiers: associatedBundleIdentifiers ?? [],
            generation: generation,
            designatedRequirement: designatedRequirement,
            lightweightRequirement: lightweightRequirement,
            sha256: sha256,
            modificationDate: modificationDate,
            executableModificationDate: executableModificationDate,
            lastUseDate: lastUseDate
        )
    }
}

@objc(VerificatorTestsBTMArchivedRecord)
private final class ArchivedRecord: NSObject, NSCoding {
    let fixture: RecordFixture

    init(_ fixture: RecordFixture) {
        self.fixture = fixture
    }

    required init?(coder: NSCoder) { nil }

    func encode(with coder: NSCoder) {
        func object(_ value: Any?, _ key: String) {
            coder.encode(fixture.overrides[key] ?? value, forKey: key)
        }
        object(fixture.uuid.map { $0 as NSUUID }, "uuid")
        object(fixture.identifier, "identifier")
        coder.encode(fixture.generation, forKey: "generation")
        coder.encode(fixture.flags, forKey: "flags")
        object(fixture.url.map { $0 as NSURL }, "url")
        coder.encode(fixture.modificationDate?.timeIntervalSinceReferenceDate ?? 0, forKey: "modificationDate")
        object(fixture.sha256, "sha256")
        object(fixture.executablePath, "executablePath")
        coder.encode(fixture.executableModificationDate?.timeIntervalSinceReferenceDate ?? 0, forKey: "executableModificationDate")
        object(fixture.programArguments, "programArguments")
        object(fixture.name, "name")
        object(fixture.developerName, "developerName")
        object(fixture.teamIdentifier, "teamIdentifier")
        object(fixture.designatedRequirement, "designatedRequirement")
        object(fixture.lightweightRequirement, "lightweightRequirement")
        coder.encode(fixture.type, forKey: "type")
        coder.encode(fixture.disposition, forKey: "disposition")
        object(Data([0x62, 0x6F, 0x6F, 0x6B]), "bookmark")
        object(fixture.bundleIdentifier, "bundleIdentifier")
        object(fixture.associatedBundleIdentifiers, "associatedBundleIdentifiers")
        object(fixture.lastUseDate.map { $0 as NSDate }, "lastUseDate")
        object(fixture.container, "container")
        object(fixture.items, "items")
    }
}

/// Şema v16 ve öncesi: `store` anahtarındaki `Storage`.
@objc(VerificatorTestsBTMArchivedStorage)
private final class ArchivedStorage: NSObject, NSCoding {
    let itemsByUserIdentifier: NSMutableDictionary

    init(_ itemsByUser: [String: [RecordFixture]]) {
        itemsByUserIdentifier = NSMutableDictionary()
        for (user, records) in itemsByUser {
            itemsByUserIdentifier[user] = NSMutableArray(array: records.map(ArchivedRecord.init))
        }
    }

    required init?(coder: NSCoder) { nil }

    func encode(with coder: NSCoder) {
        coder.encode(itemsByUserIdentifier, forKey: "itemsByUserIdentifier")
        coder.encode(NSMutableDictionary(), forKey: "userSettingsByUserIdentifier")
        coder.encode(NSDictionary(), forKey: "mdmPaloadsByIdentifier")
    }
}

/// Şema v18: kullanıcı dosyasının `userStore` anahtarındaki `BTMUserStore`.
@objc(VerificatorTestsBTMArchivedUserStore)
private final class ArchivedUserStore: NSObject, NSCoding {
    let userIdentifier: String?
    let records: Any?

    init(userIdentifier: String?, records: Any?) {
        self.userIdentifier = userIdentifier
        self.records = records
    }

    required init?(coder: NSCoder) { nil }

    func encode(with coder: NSCoder) {
        coder.encode(userIdentifier, forKey: "userIdentifier")
        coder.encode(records, forKey: "records")
        coder.encode(nil as NSObject?, forKey: "userSettings")
        coder.encode(NSDate(), forKey: "lastUsedDate")
    }
}

/// `NSURL` sınıf adıyla arşivlenen, tabanı kendisine başvuran döngüsel nesne.
@objc(VerificatorTestsBTMSelfReferentialURL)
private final class SelfReferentialURL: NSObject, NSCoding {
    override init() {}

    required init?(coder: NSCoder) { nil }

    func encode(with coder: NSCoder) {
        coder.encode("relative/path", forKey: "NS.relative")
        coder.encode(self, forKey: "NS.base")
    }
}

private struct ArchiveClassNames {
    var storage = "Storage"
    var userStore = "BTMUserStore"
    var record = "ItemRecord"
}

private func makeArchive(classNames: ArchiveClassNames = ArchiveClassNames(), _ body: (NSKeyedArchiver) -> Void) -> Data {
    let archiver = NSKeyedArchiver(requiringSecureCoding: false)
    archiver.setClassName(classNames.storage, for: ArchivedStorage.self)
    archiver.setClassName(classNames.userStore, for: ArchivedUserStore.self)
    archiver.setClassName(classNames.record, for: ArchivedRecord.self)
    archiver.setClassName("NSURL", for: SelfReferentialURL.self)
    body(archiver)
    archiver.finishEncoding()
    return archiver.encodedData
}

private func singleFileStore(
    version: Int,
    _ itemsByUser: [String: [RecordFixture]],
    classNames: ArchiveClassNames = ArchiveClassNames()
) -> Data {
    makeArchive(classNames: classNames) { archiver in
        archiver.encode(version, forKey: "version")
        archiver.encode(ArchivedStorage(itemsByUser), forKey: "store")
    }
}

private func mainStore(version: Int, userIdentifiers: [String]) -> Data {
    makeArchive { archiver in
        let info = NSMutableDictionary()
        for identifier in userIdentifiers {
            info[identifier] = NSDictionary(dictionary: ["lastUsedDate": NSDate()])
        }
        archiver.encode(version, forKey: "version")
        archiver.encode(NSDictionary(), forKey: "mdmPayloadsByIdentifier")
        archiver.encode(info, forKey: "infoByUserIdentifier")
    }
}

private func userStore(
    userIdentifier: String?,
    _ records: [RecordFixture],
    classNames: ArchiveClassNames = ArchiveClassNames()
) -> Data {
    makeArchive(classNames: classNames) { archiver in
        let archived = NSMutableArray(array: records.map(ArchivedRecord.init))
        archiver.encode(ArchivedUserStore(userIdentifier: userIdentifier, records: archived), forKey: "userStore")
    }
}

/// Her alanı dolu, türleri birbirinden farklı sentetik kayıtlar.
private func sampleRecords() -> (daemon: RecordFixture, agent: RecordFixture, loginItem: RecordFixture, app: RecordFixture, developer: RecordFixture) {
    let now = Date()
    let daemon = RecordFixture(
        identifier: "16.com.example.helper",
        name: "Example Helper",
        developerName: "Example Developer",
        teamIdentifier: "EXAMPLE123",
        type: 0x90010,
        flags: 0x45,
        disposition: 0x0B,
        url: URL(fileURLWithPath: "/Library/LaunchDaemons/com.example.helper.plist"),
        executablePath: "/Library/PrivilegedHelperTools/com.example.helper",
        programArguments: ["/Library/PrivilegedHelperTools/com.example.helper", "--daemon"],
        bundleIdentifier: "com.example.helper",
        container: "2.com.example.app",
        associatedBundleIdentifiers: ["com.example.app", "com.example.app.beta"],
        generation: 3,
        designatedRequirement: "identifier \"com.example.helper\" and anchor apple generic",
        lightweightRequirement: Data((0..<24).map { UInt8($0) }),
        sha256: Data((0..<32).map { UInt8(255 - $0) }),
        modificationDate: now.addingTimeInterval(-86_400),
        executableModificationDate: now.addingTimeInterval(-172_800),
        lastUseDate: now.addingTimeInterval(-3_600)
    )
    let agent = RecordFixture(
        identifier: "8.com.example.agent",
        name: "Ünïcödé Ajan 🚀",
        type: 0x10008,
        flags: 0x1,
        disposition: 0x02,
        url: URL(fileURLWithPath: "/Library/LaunchAgents/com.example agent.plist"),
        executablePath: "/usr/local/bin/example-agent",
        programArguments: ["/usr/local/bin/example-agent"],
        generation: 1
    )
    let loginItem = RecordFixture(
        identifier: "4.com.example.app.loginitem",
        name: "Example Login Item",
        developerName: "Example Developer",
        teamIdentifier: "EXAMPLE123",
        type: 0x4,
        disposition: 0x2B,
        url: URL(
            string: "Contents/Library/LoginItems/Helper.app",
            relativeTo: URL(fileURLWithPath: "/Applications/Example.app", isDirectory: true)
        ),
        bundleIdentifier: "com.example.app.loginitem",
        container: "2.com.example.app",
        generation: 2
    )
    let app = RecordFixture(
        identifier: "2.com.example.app",
        name: "Example",
        developerName: "Example Developer",
        teamIdentifier: "EXAMPLE123",
        type: 0x2,
        disposition: 0x1F,
        url: URL(fileURLWithPath: "/Applications/Example.app", isDirectory: true),
        bundleIdentifier: "com.example.app",
        items: ["16.com.example.helper", "4.com.example.app.loginitem"],
        generation: 5
    )
    let developer = RecordFixture(
        uuid: nil,
        identifier: "Example Developer",
        name: "Example Developer",
        type: 0x20,
        disposition: 0x04,
        items: ["8.com.example.agent"],
        // 8 baytlık işaretli tamsayı yolu.
        generation: -7
    )
    return (daemon, agent, loginItem, app, developer)
}

/// Geçici dizin oluşturur, `body` bitince siler.
private func withTemporaryDirectory<T>(_ body: (URL) throws -> T) throws -> T {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("BTM-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    return try body(directory)
}

private func storeName(_ version: Int, user: String? = nil) -> String {
    user.map { "BackgroundItems-v\(version)-\($0).btm" } ?? "BackgroundItems-v\(version).btm"
}

// MARK: - Testler

@Suite("Background Task Management Reader Tests")
struct BackgroundTaskManagementTests {
    private let globalUser = BackgroundTaskManagement.globalUserIdentifier

    @Test("Per-user layout (schema v18 shape) round-trips every field and resolves uids")
    func perUserLayoutRoundTrip() throws {
        let records = sampleRecords()
        let localUser = UUID().uuidString
        let localUID: uid_t = 612
        let resolver: (String) -> uid_t? = { $0 == localUser ? localUID : BackgroundTaskManagement.uid(forUserIdentifier: $0) }

        let result = try withTemporaryDirectory { directory in
            try mainStore(version: 18, userIdentifiers: [globalUser, localUser])
                .write(to: directory.appendingPathComponent(storeName(18)))
            try userStore(userIdentifier: globalUser, [records.daemon, records.developer])
                .write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            try userStore(userIdentifier: localUser, [records.agent, records.loginItem, records.app])
                .write(to: directory.appendingPathComponent(storeName(18, user: localUser)))
            return BackgroundTaskManagement.read(directory: directory, uidResolver: resolver)
        }

        guard case .ok(let database) = result else {
            Issue.record("unexpected result: \(result)")
            return
        }
        #expect(database.schemaVersion == 18)
        #expect(database.layout == .perUser)
        #expect(database.unexpectedFieldKeys.isEmpty)
        #expect(database.users.map(\.userIdentifier) == [globalUser, localUser].sorted())

        let global = try #require(database.users.first { $0.isGlobal })
        #expect(global.uid == uid_t(bitPattern: -2))
        #expect(global.items == [
            records.daemon.expected(userIdentifier: globalUser, uid: uid_t(bitPattern: -2)),
            records.developer.expected(userIdentifier: globalUser, uid: uid_t(bitPattern: -2)),
        ])

        let local = try #require(database.users.first { !$0.isGlobal })
        #expect(local.uid == localUID)
        #expect(local.items == [
            records.agent.expected(userIdentifier: localUser, uid: localUID),
            records.loginItem.expected(userIdentifier: localUser, uid: localUID),
            records.app.expected(userIdentifier: localUser, uid: localUID),
        ])
        #expect(database.items.count == 5)

        // Tür bilgili görünümler ham değerlerle tutarlı.
        let daemon = global.items[0]
        #expect(daemon.type.kind == .launchDaemon)
        #expect(daemon.type.modifiers == [.legacy, .curated])
        #expect(daemon.flags == [.legacy, .curated, .sandboxed])
        #expect(daemon.disposition == [.enabled, .allowed, .notified])
        #expect(daemon.filePath == "/Library/LaunchDaemons/com.example.helper.plist")
        #expect(local.items[0].filePath == "/Library/LaunchAgents/com.example agent.plist")
        #expect(local.items[1].url == "file:///Applications/Example.app/Contents/Library/LoginItems/Helper.app")
        #expect(local.items[1].disposition.contains(.alerted))
        #expect(local.items[2].disposition.contains(.pendingAuthorization))
    }

    @Test("Single-file layout (schema v16 shape) decodes Storage.itemsByUserIdentifier")
    func singleFileLayoutRoundTrip() throws {
        let records = sampleRecords()
        let localUser = UUID().uuidString
        let result = try withTemporaryDirectory { directory in
            try singleFileStore(version: 16, [globalUser: [records.daemon], localUser: [records.agent, records.app]])
                .write(to: directory.appendingPathComponent(storeName(16)))
            return BackgroundTaskManagement.read(directory: directory, uidResolver: { _ in nil })
        }
        let expected = BTMDatabase(
            schemaVersion: 16,
            layout: .singleFile,
            users: [
                BTMUserRecords(userIdentifier: globalUser, uid: nil, items: [
                    records.daemon.expected(userIdentifier: globalUser, uid: nil),
                ]),
                BTMUserRecords(userIdentifier: localUser, uid: nil, items: [
                    records.agent.expected(userIdentifier: localUser, uid: nil),
                    records.app.expected(userIdentifier: localUser, uid: nil),
                ]),
            ].sorted { $0.userIdentifier < $1.userIdentifier }
        )
        #expect(result == .ok(expected))
    }

    @Test("Large stores with multi-byte object references and offsets decode completely")
    func largeStoreRoundTrip() throws {
        // On binlerce nesne: başvuru ve ofset genişlikleri 1 baytı aşar.
        let fixtures = (0..<3_000).map { index in
            RecordFixture(
                identifier: "8.com.example.agent\(index)",
                name: "Agent \(index)",
                type: 0x8,
                disposition: index % 16,
                url: URL(fileURLWithPath: "/Library/LaunchAgents/com.example.agent\(index).plist"),
                programArguments: ["/usr/local/bin/agent\(index)", "--index", "\(index)"],
                generation: index
            )
        }
        let result = try withTemporaryDirectory { directory in
            try userStore(userIdentifier: globalUser, fixtures).write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            return BackgroundTaskManagement.read(directory: directory, uidResolver: { _ in nil })
        }
        guard case .ok(let database) = result else {
            Issue.record("unexpected result: \(result)")
            return
        }
        #expect(database.unexpectedFieldKeys.isEmpty)
        #expect(database.items == fixtures.map { $0.expected(userIdentifier: globalUser, uid: nil) })
    }

    @Test("Decoded database survives a Codable round trip")
    func codableRoundTrip() throws {
        let records = sampleRecords()
        let database = BTMDatabase(
            schemaVersion: 18,
            layout: .perUser,
            users: [BTMUserRecords(userIdentifier: globalUser, uid: 7, items: [
                records.daemon.expected(userIdentifier: globalUser, uid: 7),
                records.developer.expected(userIdentifier: globalUser, uid: 7),
            ])],
            unexpectedFieldKeys: ["name"]
        )
        let decoded = try JSONDecoder().decode(BTMDatabase.self, from: JSONEncoder().encode(database))
        #expect(decoded == database)
    }

    @Test("Type, flag and disposition values stay typed while preserving unknown raw bits")
    func typedValuesPreserveRawBits() {
        let kinds: [(Int, BTMItemKind)] = [
            (0x1, .userItem), (0x2, .app), (0x4, .loginItem), (0x8, .launchAgent), (0x10, .launchDaemon),
            (0x20, .developer), (0x40, .spotlight), (0x80, .dockTile), (0x100, .inputMethod), (0x200, .smartCard),
            (0x400, .colorPicker), (0x800, .quickLook), (0x1000, .backgroundAppRefresh), (0x2000, .backgroundTasks),
            (0x4000, .userXPCService), (0x8000, .systemXPCService), (0x0, .unknown), (0x18, .unknown),
        ]
        for (raw, kind) in kinds {
            #expect(BTMItemType(rawValue: raw).kind == kind)
            #expect(BTMItemType(rawValue: raw | 0x10000).kind == kind)
        }

        let type = BTMItemType(rawValue: 0x4B_0008)
        #expect(type.rawValue == 0x4B_0008)
        #expect(type.kind == .launchAgent)
        #expect(type.modifiers.isSuperset(of: [.legacy, .managed, .curated]))
        #expect(type.modifiers.rawValue == 0x4B_0000)
        #expect(BTMItemType(rawValue: 0x30_0010).modifiers == [.profileAdded, .global])

        let flags = BTMItemFlags(rawValue: 0x1FF)
        #expect(flags.isSuperset(of: [.legacy, .global, .curated, .managed, .profileAdded, .ddmAdded, .sandboxed]))
        #expect(flags.rawValue == 0x1FF)

        let disposition = BTMDisposition(rawValue: 0x4B)
        #expect(disposition.isSuperset(of: [.enabled, .allowed, .notified]))
        #expect(!disposition.contains(.hidden))
        #expect(disposition.rawValue == 0x4B)
    }

    @Test("User identifiers map to uids locally: compatibility pattern or the current user")
    func uidResolution() {
        var current = [UInt8](repeating: 0, count: 16)
        if mbr_uid_to_uuid(getuid(), &current) == 0 {
            let identifier = current.withUnsafeBufferPointer { NSUUID(uuidBytes: $0.baseAddress).uuidString }
            #expect(BackgroundTaskManagement.uid(forUserIdentifier: identifier) == getuid())
        }
        #expect(BackgroundTaskManagement.uid(forUserIdentifier: UUID().uuidString) == nil)
        #expect(BackgroundTaskManagement.uid(forUserIdentifier: globalUser) == uid_t(bitPattern: -2))
        #expect(BackgroundTaskManagement.uid(forUserIdentifier: "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000") == 0)
        #expect(BackgroundTaskManagement.uid(forUserIdentifier: "ffffeeee-dddd-cccc-bbbb-aaaa000001f5") == 501)
        #expect(BackgroundTaskManagement.uid(forUserIdentifier: "not-a-uuid") == nil)
        #expect(BackgroundTaskManagement.uid(forUserIdentifier: "") == nil)
    }

    @Test("Store file names are parsed strictly")
    func storeFileNames() {
        let main = BackgroundTaskManagement.StoreFile(name: "BackgroundItems-v18.btm")
        #expect(main?.version == 18)
        #expect(main?.userIdentifier == nil)
        let user = BackgroundTaskManagement.StoreFile(name: "BackgroundItems-v18-\(globalUser).btm")
        #expect(user?.version == 18)
        #expect(user?.userIdentifier == globalUser)
        for name in [
            "BackgroundItems-v.btm", "BackgroundItems-vX.btm", "BackgroundItems-v18x.btm", "BackgroundItems-v18-.btm",
            "BackgroundItems-v18.btm.bak", "BackgroundItems-v-1.btm", "BackgroundItems-v99999999999999999999.btm",
            "backgrounditems-v18.btm", ".btm", "",
        ] {
            #expect(BackgroundTaskManagement.StoreFile(name: name) == nil)
        }
    }

    @Test("Missing directory or a directory without store files reports databaseNotFound")
    func missingDatabase() throws {
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent("BTM-missing-\(UUID().uuidString)")
        #expect(BackgroundTaskManagement.read(directory: missing) == .databaseNotFound)

        try withTemporaryDirectory { directory in
            #expect(BackgroundTaskManagement.read(directory: directory) == .databaseNotFound)
            try Data("x".utf8).write(to: directory.appendingPathComponent("unrelated.plist"))
            try Data("x".utf8).write(to: directory.appendingPathComponent("BackgroundItems-vX.btm"))
            #expect(BackgroundTaskManagement.read(directory: directory) == .databaseNotFound)
            // Dizin yerine dosya yolu verilirse de bulunamadı.
            #expect(BackgroundTaskManagement.read(directory: directory.appendingPathComponent("unrelated.plist")) == .databaseNotFound)
        }
    }

    @Test("Empty, garbage and non-archive files report an unsupported format")
    func malformedFiles() throws {
        let plain: [String: Any] = ["version": 18, "store": ["itemsByUserIdentifier": [String: Any]()]]
        let cases: [(Data, BTMFormatIssue)] = [
            (Data(), .notBinaryPropertyList),
            (Data("bplist00".utf8), .notBinaryPropertyList),
            (Data((0..<4096).map { UInt8(truncatingIfNeeded: $0 &* 131 &+ 7) }), .notBinaryPropertyList),
            (Data("bplist00".utf8) + Data(repeating: 0xFF, count: 64), .malformedPropertyList),
            (try PropertyListSerialization.data(fromPropertyList: plain, format: .xml, options: 0), .notBinaryPropertyList),
            (try PropertyListSerialization.data(fromPropertyList: plain, format: .binary, options: 0), .notKeyedArchive),
            (try PropertyListSerialization.data(fromPropertyList: ["only", "strings"], format: .binary, options: 0), .notKeyedArchive),
            (makeArchive { $0.encode("unrelated", forKey: "root") }, .unrecognizedRoot),
            (makeArchive { $0.encode("not a storage object", forKey: "store") }, .invalidValue(key: "store")),
            (makeArchive { $0.encode(nil as NSObject?, forKey: "store") }, .invalidValue(key: "store")),
        ]
        for (index, entry) in cases.enumerated() {
            let result = try withTemporaryDirectory { directory in
                try entry.0.write(to: directory.appendingPathComponent(storeName(18)))
                return BackgroundTaskManagement.read(directory: directory)
            }
            #expect(result == .unsupportedFormat(entry.1), "case \(index)")
        }

        // Kullanıcı deposu bozuksa sonuç yine açık bir biçim hatasıdır.
        let userResult = try withTemporaryDirectory { directory in
            try mainStore(version: 18, userIdentifiers: [globalUser]).write(to: directory.appendingPathComponent(storeName(18)))
            try makeArchive { $0.encode(18, forKey: "version") }
                .write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            return BackgroundTaskManagement.read(directory: directory)
        }
        #expect(userResult == .unsupportedFormat(.invalidValue(key: "userStore")))
    }

    @Test("Archives with unknown classes report the offending class name")
    func unknownClasses() throws {
        let record = sampleRecords().daemon
        let archives: [(name: String, data: Data, className: String)] = [
            (storeName(16), singleFileStore(version: 16, [globalUser: [record]], classNames: ArchiveClassNames(storage: "MysteryStorage")), "MysteryStorage"),
            (storeName(16), singleFileStore(version: 16, [globalUser: [record]], classNames: ArchiveClassNames(record: "MysteryRecord")), "MysteryRecord"),
            (storeName(18, user: globalUser), userStore(userIdentifier: globalUser, [record], classNames: ArchiveClassNames(userStore: "MysteryUserStore")), "MysteryUserStore"),
            (storeName(18, user: globalUser), userStore(userIdentifier: globalUser, [record], classNames: ArchiveClassNames(record: "MysteryRecord")), "MysteryRecord"),
            // Kayıt listesi yerine sözlük.
            (storeName(18, user: globalUser), makeArchive { archiver in
                archiver.encode(ArchivedUserStore(userIdentifier: globalUser, records: NSDictionary()), forKey: "userStore")
            }, "NSDictionary"),
        ]
        for archive in archives {
            let result = try withTemporaryDirectory { directory in
                try archive.data.write(to: directory.appendingPathComponent(archive.name))
                return BackgroundTaskManagement.read(directory: directory)
            }
            #expect(result == .unsupportedFormat(.unexpectedClass(archive.className)))
        }
    }

    @Test("Record fields of unexpected types degrade to nil and are reported, not dropped silently")
    func unexpectedFieldTypes() throws {
        var record = sampleRecords().daemon
        record.overrides = [
            "name": NSNumber(value: 42),
            "url": NSDate(),
            "programArguments": "not an array",
            "sha256": NSArray(array: ["x"]),
            "lastUseDate": "not a date",
            "uuid": NSData(data: Data(repeating: 1, count: 16)),
        ]
        let result = try withTemporaryDirectory { directory in
            try userStore(userIdentifier: nil, [record]).write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            return BackgroundTaskManagement.read(directory: directory)
        }
        guard case .ok(let database) = result else {
            Issue.record("unexpected result: \(result)")
            return
        }
        #expect(database.unexpectedFieldKeys == ["lastUseDate", "name", "programArguments", "sha256", "url", "uuid"])
        // Arşivde kullanıcı kimliği yoksa dosya adındaki kullanılır.
        #expect(database.users.map(\.userIdentifier) == [globalUser])
        let item = try #require(database.items.first)
        #expect(item.name == nil)
        #expect(item.url == nil)
        #expect(item.programArguments.isEmpty)
        #expect(item.sha256 == nil)
        #expect(item.lastUseDate == nil)
        #expect(item.uuid == nil)
        #expect(item.identifier == record.identifier)
        #expect(item.type.rawValue == record.type)
        #expect(item.executablePath == record.executablePath)
    }

    @Test("Reference cycles and amplified shared references never hang or crash")
    func cyclesAndAmplification() throws {
        // Tabanı kendisine başvuran URL: alan atlanır, kayıt korunur.
        var cyclic = sampleRecords().agent
        cyclic.overrides = ["url": SelfReferentialURL()]
        let cyclicResult = try withTemporaryDirectory { directory in
            try userStore(userIdentifier: globalUser, [cyclic]).write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            return BackgroundTaskManagement.read(directory: directory)
        }
        guard case .ok(let database) = cyclicResult else {
            Issue.record("unexpected result: \(cyclicResult)")
            return
        }
        #expect(database.unexpectedFieldKeys == ["url"])
        #expect(database.items.first?.url == nil)
        #expect(database.items.first?.identifier == cyclic.identifier)

        // Kendisini içeren kayıt listesi.
        let selfContaining = NSMutableArray()
        selfContaining.add(selfContaining)
        let selfContainingResult = try withTemporaryDirectory { directory in
            try makeArchive { archiver in
                archiver.encode(ArchivedUserStore(userIdentifier: globalUser, records: selfContaining), forKey: "userStore")
            }.write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            return BackgroundTaskManagement.read(directory: directory)
        }
        selfContaining.removeAllObjects()
        #expect(selfContainingResult == .unsupportedFormat(.unexpectedClass("NSMutableArray")))

        // Aynı kayda on binlerce başvuru: küçük dosya, sınırsız iş; bütçe keser.
        let shared = ArchivedRecord(sampleRecords().daemon)
        let amplified = NSMutableArray()
        for _ in 0..<50_000 { amplified.add(shared) }
        let amplifiedResult = try withTemporaryDirectory { directory in
            try makeArchive { archiver in
                archiver.encode(ArchivedUserStore(userIdentifier: globalUser, records: amplified), forKey: "userStore")
            }.write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            return BackgroundTaskManagement.read(directory: directory)
        }
        #expect(amplifiedResult == .unsupportedFormat(.limitExceeded))
    }

    @Test("Oversized files are rejected before decoding")
    func oversizedFile() throws {
        let data = singleFileStore(version: 16, [globalUser: [sampleRecords().daemon]])
        try withTemporaryDirectory { directory in
            try data.write(to: directory.appendingPathComponent(storeName(16)))
            #expect(BackgroundTaskManagement.read(directory: directory, maximumFileSize: data.count - 1) == .unsupportedFormat(.fileTooLarge))
            #expect(BackgroundTaskManagement.read(directory: directory, maximumFileSize: 0) == .unsupportedFormat(.fileTooLarge))
            guard case .ok = BackgroundTaskManagement.read(directory: directory, maximumFileSize: data.count) else {
                Issue.record("file at the size limit must decode")
                return
            }
        }
    }

    @Test("Newest schema version wins numerically; stale versions and their user stores are ignored")
    func newestVersionWins() throws {
        let records = sampleRecords()
        let staleUser = UUID().uuidString
        try withTemporaryDirectory { directory in
            // Sözlük sırasında "v9" > "v16": sayısal karşılaştırma şart.
            try singleFileStore(version: 9, [globalUser: [records.app]]).write(to: directory.appendingPathComponent(storeName(9)))
            try singleFileStore(version: 16, [globalUser: [records.daemon]]).write(to: directory.appendingPathComponent(storeName(16)))
            try userStore(userIdentifier: staleUser, [records.agent]).write(to: directory.appendingPathComponent(storeName(9, user: staleUser)))
            let first = BackgroundTaskManagement.read(directory: directory)
            guard case .ok(let v16) = first else {
                Issue.record("unexpected result: \(first)")
                return
            }
            #expect(v16.schemaVersion == 16)
            #expect(v16.layout == .singleFile)
            #expect(v16.items.map(\.identifier) == [records.daemon.identifier])

            // Daha yeni, kullanıcı başına düzen eklenince eski dosyaların hiçbiri okunmaz.
            try mainStore(version: 18, userIdentifiers: [globalUser]).write(to: directory.appendingPathComponent(storeName(18)))
            try userStore(userIdentifier: globalUser, [records.loginItem]).write(to: directory.appendingPathComponent(storeName(18, user: globalUser)))
            let second = BackgroundTaskManagement.read(directory: directory)
            guard case .ok(let v18) = second else {
                Issue.record("unexpected result: \(second)")
                return
            }
            #expect(v18.schemaVersion == 18)
            #expect(v18.layout == .perUser)
            #expect(v18.items.map(\.identifier) == [records.loginItem.identifier])

            // En yeni sürüm bozuksa eski (bayat) sürüme sessizce düşülmez.
            try Data("garbage".utf8).write(to: directory.appendingPathComponent(storeName(21)))
            #expect(BackgroundTaskManagement.read(directory: directory) == .unsupportedFormat(.notBinaryPropertyList))
        }
    }

    @Test("Permission failures report accessDenied; symlinked stores are not followed")
    func accessDeniedAndSymlinks() throws {
        let data = singleFileStore(version: 16, [globalUser: [sampleRecords().daemon]])

        try withTemporaryDirectory { directory in
            let target = directory.appendingPathComponent("target.bin")
            try data.write(to: target)
            try FileManager.default.createSymbolicLink(at: directory.appendingPathComponent(storeName(16)), withDestinationURL: target)
            #expect(BackgroundTaskManagement.read(directory: directory) == .unsupportedFormat(.notRegularFile))
        }
        try withTemporaryDirectory { directory in
            try FileManager.default.createDirectory(at: directory.appendingPathComponent(storeName(16)), withIntermediateDirectories: false)
            #expect(BackgroundTaskManagement.read(directory: directory) == .unsupportedFormat(.notRegularFile))
        }

        // root her dosyayı açabildiğinden izin senaryosu yalnızca yetkisiz kullanıcıda anlamlı.
        guard getuid() != 0 else { return }
        try withTemporaryDirectory { directory in
            let file = directory.appendingPathComponent(storeName(16))
            try data.write(to: file)
            #expect(chmod(file.path, 0) == 0)
            #expect(BackgroundTaskManagement.read(directory: directory) == .accessDenied)
            #expect(chmod(file.path, 0o600) == 0)

            #expect(chmod(directory.path, 0) == 0)
            defer { chmod(directory.path, 0o700) }
            #expect(BackgroundTaskManagement.read(directory: directory) == .accessDenied)
        }
    }

    @Test("Truncated and bit-flipped archives never crash the reader")
    func mutatedArchivesNeverCrash() throws {
        let records = sampleRecords()
        let seeds = [
            (storeName(16), singleFileStore(version: 16, [globalUser: [records.daemon, records.loginItem]])),
            (storeName(18, user: globalUser), userStore(userIdentifier: globalUser, [records.daemon, records.app, records.developer])),
        ]
        try withTemporaryDirectory { directory in
            var state: UInt64 = 0x9E37_79B9_7F4A_7C15
            func next() -> Int {
                state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                return Int(state >> 33)
            }
            for (name, seed) in seeds {
                let file = directory.appendingPathComponent(name)
                var mutations: [Data] = stride(from: 0, to: seed.count, by: 17).map { seed.prefix($0) }
                for _ in 0..<300 {
                    var mutated = seed
                    for _ in 0..<(1 + next() % 4) {
                        // Trailer ve ofset tablosu en kırılgan bölge: değişikliklerin yarısı son 64 bayta.
                        let index = next() % 2 == 0 ? next() % mutated.count : mutated.count - 1 - next() % 64
                        mutated[index] = UInt8(truncatingIfNeeded: next())
                    }
                    mutations.append(mutated)
                }
                for mutated in mutations {
                    try mutated.write(to: file)
                    switch BackgroundTaskManagement.read(directory: directory) {
                    case .ok, .unsupportedFormat:
                        break
                    case .databaseNotFound, .accessDenied:
                        Issue.record("mutated store must be decoded or rejected as unsupported")
                    }
                }
                try FileManager.default.removeItem(at: file)
            }
        }
    }

    @Test("Live database read never crashes and returns one of the four statuses")
    func liveDatabaseSmoke() {
        switch BackgroundTaskManagement.read() {
        case .ok(let database):
            #expect(database.schemaVersion > 0)
        case .databaseNotFound, .accessDenied, .unsupportedFormat:
            break
        }
    }
}
