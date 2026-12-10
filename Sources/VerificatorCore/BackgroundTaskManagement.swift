// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Darwin.membership
import Foundation

// MARK: - Ham modeller

/// BTM öğe türünün düşük 16 bitindeki temel tür (`backgroundtaskmanagementd` tür tablosu, macOS 27.2).
public enum BTMItemKind: String, Sendable, Equatable, Codable, CaseIterable {
    case userItem
    case app
    case loginItem
    case launchAgent
    case launchDaemon
    case developer
    case spotlight
    case dockTile
    case inputMethod
    case smartCard
    case colorPicker
    case quickLook
    case backgroundAppRefresh
    case backgroundTasks
    case userXPCService
    case systemXPCService
    case unknown
}

/// Tür alanının üst bitlerindeki niteleyiciler; tanınmayan bitler `rawValue` içinde korunur.
public struct BTMTypeModifiers: OptionSet, Sendable, Hashable, Codable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    public static let legacy = BTMTypeModifiers(rawValue: 1 << 16)
    public static let managed = BTMTypeModifiers(rawValue: 1 << 17)
    public static let curated = BTMTypeModifiers(rawValue: 1 << 19)
    public static let profileAdded = BTMTypeModifiers(rawValue: 1 << 20)
    public static let global = BTMTypeModifiers(rawValue: 1 << 21)
}

/// Arşivdeki ham `type` tamsayısı; temel tür ve niteleyiciler bundan türetilir.
public struct BTMItemType: RawRepresentable, Sendable, Hashable, Codable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    /// Daemon ile aynı kural: düşük 16 bit tam eşleşmezse `.unknown`.
    public var kind: BTMItemKind {
        switch rawValue & 0xFFFF {
        case 0x1: return .userItem
        case 0x2: return .app
        case 0x4: return .loginItem
        case 0x8: return .launchAgent
        case 0x10: return .launchDaemon
        case 0x20: return .developer
        case 0x40: return .spotlight
        case 0x80: return .dockTile
        case 0x100: return .inputMethod
        case 0x200: return .smartCard
        case 0x400: return .colorPicker
        case 0x800: return .quickLook
        case 0x1000: return .backgroundAppRefresh
        case 0x2000: return .backgroundTasks
        case 0x4000: return .userXPCService
        case 0x8000: return .systemXPCService
        default: return .unknown
        }
    }

    public var modifiers: BTMTypeModifiers {
        BTMTypeModifiers(rawValue: rawValue & ~0xFFFF)
    }
}

/// Arşivdeki ham `flags` tamsayısı; tanınmayan bitler `rawValue` içinde korunur.
public struct BTMItemFlags: OptionSet, Sendable, Hashable, Codable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    public static let legacy = BTMItemFlags(rawValue: 1 << 0)
    public static let global = BTMItemFlags(rawValue: 1 << 1)
    public static let curated = BTMItemFlags(rawValue: 1 << 2)
    public static let managed = BTMItemFlags(rawValue: 1 << 3)
    public static let profileAdded = BTMItemFlags(rawValue: 1 << 4)
    public static let ddmAdded = BTMItemFlags(rawValue: 1 << 5)
    public static let sandboxed = BTMItemFlags(rawValue: 1 << 6)
}

/// Arşivdeki ham `disposition` tamsayısı; tanınmayan bitler `rawValue` içinde korunur.
public struct BTMDisposition: OptionSet, Sendable, Hashable, Codable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    public static let enabled = BTMDisposition(rawValue: 1 << 0)
    public static let allowed = BTMDisposition(rawValue: 1 << 1)
    public static let hidden = BTMDisposition(rawValue: 1 << 2)
    public static let notified = BTMDisposition(rawValue: 1 << 3)
    public static let pendingAuthorization = BTMDisposition(rawValue: 1 << 4)
    public static let alerted = BTMDisposition(rawValue: 1 << 5)
}

/// Tek bir `ItemRecord` kaydının salt veri karşılığı. `bookmark` alanı bilinçli olarak taşınmaz (opak, çözümlenmesi yan etkili).
public struct BTMItem: Sendable, Equatable, Codable {
    /// Kaydın ait olduğu kullanıcı kimliği (kullanıcı GUID metni).
    public let userIdentifier: String
    public let uid: uid_t?
    public let uuid: UUID?
    public let identifier: String?
    public let name: String?
    public let developerName: String?
    public let teamIdentifier: String?
    public let type: BTMItemType
    public let flags: BTMItemFlags
    public let disposition: BTMDisposition
    /// Arşivdeki URL metni; taban URL varsa mutlak biçime çözülür, yoksa (ör. üst öğeye göreli oturum açma öğesi) olduğu gibi kalır.
    public let url: String?
    public let executablePath: String?
    public let programArguments: [String]
    public let bundleIdentifier: String?
    /// Arşivdeki `container` alanı: üst öğenin `identifier` değeri.
    public let containerIdentifier: String?
    /// Arşivdeki `items` alanı: bu öğeye gömülü alt öğelerin `identifier` değerleri.
    public let embeddedItemIdentifiers: [String]
    public let associatedBundleIdentifiers: [String]
    public let generation: Int
    public let designatedRequirement: String?
    public let lightweightRequirement: Data?
    public let sha256: Data?
    public let modificationDate: Date?
    public let executableModificationDate: Date?
    public let lastUseDate: Date?

    public init(
        userIdentifier: String,
        uid: uid_t? = nil,
        uuid: UUID? = nil,
        identifier: String? = nil,
        name: String? = nil,
        developerName: String? = nil,
        teamIdentifier: String? = nil,
        type: BTMItemType = BTMItemType(rawValue: 0),
        flags: BTMItemFlags = [],
        disposition: BTMDisposition = [],
        url: String? = nil,
        executablePath: String? = nil,
        programArguments: [String] = [],
        bundleIdentifier: String? = nil,
        containerIdentifier: String? = nil,
        embeddedItemIdentifiers: [String] = [],
        associatedBundleIdentifiers: [String] = [],
        generation: Int = 0,
        designatedRequirement: String? = nil,
        lightweightRequirement: Data? = nil,
        sha256: Data? = nil,
        modificationDate: Date? = nil,
        executableModificationDate: Date? = nil,
        lastUseDate: Date? = nil
    ) {
        self.userIdentifier = userIdentifier
        self.uid = uid
        self.uuid = uuid
        self.identifier = identifier
        self.name = name
        self.developerName = developerName
        self.teamIdentifier = teamIdentifier
        self.type = type
        self.flags = flags
        self.disposition = disposition
        self.url = url
        self.executablePath = executablePath
        self.programArguments = programArguments
        self.bundleIdentifier = bundleIdentifier
        self.containerIdentifier = containerIdentifier
        self.embeddedItemIdentifiers = embeddedItemIdentifiers
        self.associatedBundleIdentifiers = associatedBundleIdentifiers
        self.generation = generation
        self.designatedRequirement = designatedRequirement
        self.lightweightRequirement = lightweightRequirement
        self.sha256 = sha256
        self.modificationDate = modificationDate
        self.executableModificationDate = executableModificationDate
        self.lastUseDate = lastUseDate
    }

    /// `url` bir `file:` URL'si ise dosya yolu (ajan/daemon için launchd plist'i, uygulama için paket yolu).
    public var filePath: String? {
        guard let url, let parsed = URL(string: url), parsed.isFileURL else { return nil }
        return parsed.path
    }
}

/// Bir kullanıcı kimliğine ait kayıt kümesi.
public struct BTMUserRecords: Sendable, Equatable, Codable {
    public let userIdentifier: String
    public let uid: uid_t?
    public let items: [BTMItem]

    public init(userIdentifier: String, uid: uid_t?, items: [BTMItem]) {
        self.userIdentifier = userIdentifier
        self.uid = uid
        self.items = items
    }

    /// Sistem geneli (kullanıcıdan bağımsız) kayıt kümesi mi?
    public var isGlobal: Bool {
        userIdentifier.caseInsensitiveCompare(BackgroundTaskManagement.globalUserIdentifier) == .orderedSame
    }
}

/// Diskteki depo düzeni.
public enum BTMStoreLayout: String, Sendable, Equatable, Codable {
    /// Tek dosya: `store` → `Storage.itemsByUserIdentifier` (şema v16 ve öncesi).
    case singleFile
    /// Ana dosya + kullanıcı başına `BackgroundItems-v<N>-<kullanıcı>.btm` → `userStore` (şema v18).
    case perUser
}

public struct BTMDatabase: Sendable, Equatable, Codable {
    /// Dosya adındaki şema sürümü (`BackgroundItems-v<N>.btm`).
    public let schemaVersion: Int
    public let layout: BTMStoreLayout
    public let users: [BTMUserRecords]
    /// Değeri beklenmeyen türde olduğu için `nil` bırakılan kayıt alanlarının anahtarları (sessiz veri kaybı olmasın diye).
    public let unexpectedFieldKeys: [String]

    public init(schemaVersion: Int, layout: BTMStoreLayout, users: [BTMUserRecords], unexpectedFieldKeys: [String] = []) {
        self.schemaVersion = schemaVersion
        self.layout = layout
        self.users = users
        self.unexpectedFieldKeys = unexpectedFieldKeys
    }

    public var items: [BTMItem] {
        users.flatMap(\.items)
    }
}

/// "Desteklenmeyen biçim" sonucunun makinece okunur nedeni.
public enum BTMFormatIssue: Sendable, Equatable {
    case fileTooLarge
    case notRegularFile
    case readFailed(errno: Int32)
    case notBinaryPropertyList
    case malformedPropertyList
    case notKeyedArchive
    case unrecognizedRoot
    case unexpectedClass(String)
    case invalidValue(key: String)
    case limitExceeded
}

public enum BTMReadResult: Sendable, Equatable {
    case ok(BTMDatabase)
    case databaseNotFound
    /// Tam Disk Erişimi yok (`EPERM`) ya da dosya izni yetersiz (`EACCES`); beklenen, geçerli bir sonuçtur.
    case accessDenied
    case unsupportedFormat(BTMFormatIssue)
}

// MARK: - Okuyucu

/// macOS Background Task Management veritabanının salt-okunur okuyucusu.
/// Özel çerçeve bağlamaz, sınıf örneklemez: anahtarlı arşivin ikili plist nesne tablosunu sınırları denetleyerek gezer.
public enum BackgroundTaskManagement {
    public static let defaultDirectoryURL = URL(
        fileURLWithPath: "/private/var/db/com.apple.backgroundtaskmanagement",
        isDirectory: true
    )
    public static let defaultMaximumFileSize = 16 * 1024 * 1024
    /// Sistem geneli kayıt kümesinin kullanıcı kimliği (uid -2).
    public static let globalUserIdentifier = "FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE"

    static let maximumUserStoreCount = 512

    /// En yeni şema sürümündeki BTM deposunu okur. Hiçbir koşulda izin istemi tetiklemez, yükseltme denemez.
    public static func read(
        directory: URL = defaultDirectoryURL,
        maximumFileSize: Int = defaultMaximumFileSize,
        uidResolver: (String) -> uid_t? = { BackgroundTaskManagement.uid(forUserIdentifier: $0) }
    ) -> BTMReadResult {
        do throws(ReadFailure) {
            guard let names = try listDirectory(atPath: directory.path) else { return .databaseNotFound }
            let stores = names.compactMap(StoreFile.init(name:))
            guard let version = stores.map(\.version).max() else { return .databaseNotFound }
            let current = stores.filter { $0.version == version }
            let userFiles = current.filter { $0.userIdentifier != nil }.sorted { $0.name < $1.name }
            guard userFiles.count <= maximumUserStoreCount else { return .unsupportedFormat(.limitExceeded) }

            func load(_ file: StoreFile) throws(ReadFailure) -> KeyedArchive {
                let path = directory.appendingPathComponent(file.name).path
                return try KeyedArchive(bytes: readFile(atPath: path, limit: maximumFileSize))
            }

            var users: [BTMUserRecords] = []
            var unexpected = Set<String>()
            var layout = BTMStoreLayout.perUser

            if let main = current.first(where: { $0.userIdentifier == nil }) {
                let archive = try load(main)
                if let storeRef = archive.top["store"] {
                    layout = .singleFile
                    users = try decodeStorage(archive, storeRef: storeRef, uidResolver: uidResolver)
                } else if !["version", "infoByUserIdentifier", "mdmPayloadsByIdentifier"].contains(where: { archive.top[$0] != nil }) {
                    return .unsupportedFormat(.unrecognizedRoot)
                }
                unexpected.formUnion(archive.mismatchedKeys)
            }
            if layout == .perUser {
                for file in userFiles {
                    let archive = try load(file)
                    users.append(try decodeUserStore(archive, file: file, uidResolver: uidResolver))
                    unexpected.formUnion(archive.mismatchedKeys)
                }
            }

            users.sort { $0.userIdentifier < $1.userIdentifier }
            return .ok(BTMDatabase(
                schemaVersion: version,
                layout: layout,
                users: users,
                unexpectedFieldKeys: unexpected.sorted()
            ))
        } catch {
            switch error {
            case .accessDenied:
                return .accessDenied
            case .issue(let issue):
                return .unsupportedFormat(issue)
            case .mismatch:
                return .unsupportedFormat(.malformedPropertyList)
            }
        }
    }

    /// Kullanıcı GUID metnini uid'e çevirir: uyumluluk kalıbı (`FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid>`) ya da geçerli kullanıcının GUID'i.
    /// Başka kullanıcılar için bilinçli olarak `nil`: yabancı GUID sorgusu dizin sunucusuna (ağa) gidebilir.
    public static func uid(forUserIdentifier identifier: String) -> uid_t? {
        guard let uuid = UUID(uuidString: identifier) else { return nil }
        let bytes = withUnsafeBytes(of: uuid.uuid) { Array($0) }
        let compatibilityPrefix: [UInt8] = [0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB, 0xAA, 0xAA]
        if bytes.prefix(12).elementsEqual(compatibilityPrefix) {
            return bytes.suffix(4).reduce(0) { $0 << 8 | uid_t($1) }
        }
        var current = [UInt8](repeating: 0, count: 16)
        guard mbr_uid_to_uuid(getuid(), &current) == 0, current == bytes else { return nil }
        return getuid()
    }

    // MARK: Depo düzenleri

    private static func decodeStorage(
        _ archive: KeyedArchive,
        storeRef: Int,
        uidResolver: (String) -> uid_t?
    ) throws(ReadFailure) -> [BTMUserRecords] {
        let itemsKey = "itemsByUserIdentifier"
        let storage = try archive.required("store", storeRef, archive.instance(of: "Storage"))
        let entries = try archive.required(itemsKey, storage[itemsKey], archive.entries)
        var users: [BTMUserRecords] = []
        for entry in entries {
            let userIdentifier = try archive.required(itemsKey, entry.key, archive.string)
            let records = try archive.required(itemsKey, entry.value, archive.elements)
            users.append(try decodeRecords(archive, records, userIdentifier: userIdentifier, uidResolver: uidResolver))
        }
        return users
    }

    private static func decodeUserStore(
        _ archive: KeyedArchive,
        file: StoreFile,
        uidResolver: (String) -> uid_t?
    ) throws(ReadFailure) -> BTMUserRecords {
        let store = try archive.required("userStore", archive.top["userStore"], archive.instance(of: "BTMUserStore"))
        let userIdentifier = try archive.field(store, "userIdentifier", archive.string) ?? file.userIdentifier ?? ""
        // Daemon eksik `records` için boş küme oluşturur; aynı davranış.
        var records: [Int] = []
        if let recordsRef = store["records"] {
            records = try archive.strict("records", recordsRef, archive.elements) ?? []
        }
        return try decodeRecords(archive, records, userIdentifier: userIdentifier, uidResolver: uidResolver)
    }

    private static func decodeRecords(
        _ archive: KeyedArchive,
        _ records: [Int],
        userIdentifier: String,
        uidResolver: (String) -> uid_t?
    ) throws(ReadFailure) -> BTMUserRecords {
        let uid = uidResolver(userIdentifier)
        var items: [BTMItem] = []
        items.reserveCapacity(records.count)
        for ref in records {
            let fields = try archive.required("records", ref, archive.instance(of: "ItemRecord"))
            items.append(BTMItem(
                userIdentifier: userIdentifier,
                uid: uid,
                uuid: try archive.field(fields, "uuid", archive.uuid),
                identifier: try archive.field(fields, "identifier", archive.string),
                name: try archive.field(fields, "name", archive.string),
                developerName: try archive.field(fields, "developerName", archive.string),
                teamIdentifier: try archive.field(fields, "teamIdentifier", archive.string),
                type: BTMItemType(rawValue: try archive.field(fields, "type", archive.integer) ?? 0),
                flags: BTMItemFlags(rawValue: try archive.field(fields, "flags", archive.integer) ?? 0),
                disposition: BTMDisposition(rawValue: try archive.field(fields, "disposition", archive.integer) ?? 0),
                url: try archive.field(fields, "url", archive.url),
                executablePath: try archive.field(fields, "executablePath", archive.string),
                programArguments: try archive.field(fields, "programArguments", archive.strings) ?? [],
                bundleIdentifier: try archive.field(fields, "bundleIdentifier", archive.string),
                containerIdentifier: try archive.field(fields, "container", archive.string),
                embeddedItemIdentifiers: try archive.field(fields, "items", archive.strings) ?? [],
                associatedBundleIdentifiers: try archive.field(fields, "associatedBundleIdentifiers", archive.strings) ?? [],
                generation: try archive.field(fields, "generation", archive.integer) ?? 0,
                designatedRequirement: try archive.field(fields, "designatedRequirement", archive.string),
                lightweightRequirement: try archive.field(fields, "lightweightRequirement", archive.data),
                sha256: try archive.field(fields, "sha256", archive.data),
                modificationDate: try archive.field(fields, "modificationDate", archive.timestamp),
                executableModificationDate: try archive.field(fields, "executableModificationDate", archive.timestamp),
                lastUseDate: try archive.field(fields, "lastUseDate", archive.date)
            ))
        }
        return BTMUserRecords(userIdentifier: userIdentifier, uid: uid, items: items)
    }

    // MARK: Dosya erişimi

    /// `BackgroundItems-v<N>.btm` (ana depo) ya da `BackgroundItems-v<N>-<kullanıcı>.btm` (kullanıcı deposu).
    struct StoreFile: Equatable {
        let name: String
        let version: Int
        let userIdentifier: String?

        init?(name: String) {
            let prefix = "BackgroundItems-v"
            let suffix = ".btm"
            guard name.hasPrefix(prefix), name.hasSuffix(suffix), name.count > prefix.count + suffix.count else { return nil }
            let core = name.dropFirst(prefix.count).dropLast(suffix.count)
            let digits = core.prefix { ("0"..."9").contains($0) }
            guard !digits.isEmpty, digits.count <= 9, let version = Int(digits) else { return nil }
            let rest = core.dropFirst(digits.count)
            if rest.isEmpty {
                self.userIdentifier = nil
            } else if rest.first == "-", rest.count > 1 {
                self.userIdentifier = String(rest.dropFirst())
            } else {
                return nil
            }
            self.name = name
            self.version = version
        }
    }

    /// Dizin yoksa `nil`; TCC/izin reddinde `.accessDenied` fırlatır.
    private static func listDirectory(atPath path: String) throws(ReadFailure) -> [String]? {
        guard let dir = opendir(path) else {
            switch errno {
            case EPERM, EACCES: throw .accessDenied
            case ENOENT, ENOTDIR: return nil
            default: throw .issue(.readFailed(errno: errno))
            }
        }
        defer { closedir(dir) }
        var names: [String] = []
        while let entry = readdir(dir) {
            names.append(withUnsafePointer(to: &entry.pointee.d_name) { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { String(cString: $0) }
            })
        }
        return names
    }

    /// Sembolik bağı izlemez, FIFO'da takılmaz, `limit` baytı aşan dosyayı belleğe almaz.
    private static func readFile(atPath path: String, limit: Int) throws(ReadFailure) -> [UInt8] {
        let fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            switch errno {
            case EPERM, EACCES: throw .accessDenied
            case ELOOP: throw .issue(.notRegularFile)
            default: throw .issue(.readFailed(errno: errno))
            }
        }
        defer { Darwin.close(fd) }

        var info = stat()
        guard fstat(fd, &info) == 0 else { throw .issue(.readFailed(errno: errno)) }
        guard (info.st_mode & S_IFMT) == S_IFREG else { throw .issue(.notRegularFile) }
        guard info.st_size <= off_t(limit) else { throw .issue(.fileTooLarge) }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(Int(info.st_size))
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw errno == EPERM || errno == EACCES ? .accessDenied : .issue(.readFailed(errno: errno))
            }
            bytes.append(contentsOf: chunk[..<count])
            // `fstat` sonrası büyüyen dosyaya karşı ikinci sınır.
            guard bytes.count <= limit else { throw .issue(.fileTooLarge) }
        }
        return bytes
    }
}

// MARK: - Anahtarlı arşiv gezgini

private enum ReadFailure: Error {
    case accessDenied
    case issue(BTMFormatIssue)
    /// Beklenmeyen tür/sınıf: zorunlu yapıda biçim hatasına, isteğe bağlı kayıt alanında `nil` + nota dönüşür.
    case mismatch(className: String?)
}

/// `NSKeyedArchiver` çıktısının (bplist00) tembel, bütçeli okuyucusu.
/// Nesneler yalnızca tür bilgili yollar izlenerek, istendikçe çözülür: döngüler ve paylaşılan başvurular
/// özyineleme ya da bellek patlaması üretemez; her çözümleme iş bütçesinden düşer.
private final class KeyedArchive {
    private enum Node {
        case null
        case bool(Bool)
        case integer(Int)
        case real(Double)
        case date(Double)
        case data(ArraySlice<UInt8>)
        case string(String)
        case uid(Int)
        case array([Int])
        case dictionary(keys: [Int], values: [Int])
    }

    private static let trailerSize = 32
    private static let maximumURLDepth = 4

    private let bytes: [UInt8]
    /// Nesne verisinin bitiş sınırı (trailer başlangıcı).
    private let limit: Int
    private let objectCount: Int
    private let offsetSize: Int
    private let referenceSize: Int
    private let offsetTableStart: Int
    private var budget: Int
    private var keyCache: [Int: String] = [:]
    /// `$objects` tablosu: UID → plist nesne dizini.
    private var objectTable: [Int] = []
    /// `$top` sözlüğü: kodlayıcı anahtarı → değer başvurusu.
    private(set) var top: [String: Int] = [:]
    private(set) var mismatchedKeys = Set<String>()

    init(bytes: [UInt8]) throws(ReadFailure) {
        let limit = bytes.count - Self.trailerSize
        guard limit >= 8, bytes.starts(with: Array("bplist00".utf8)) else {
            throw .issue(.notBinaryPropertyList)
        }
        func trailerField(_ offset: Int) -> UInt64 {
            bytes[(limit + offset)..<(limit + offset + 8)].reduce(0) { $0 << 8 | UInt64($1) }
        }
        let offsetSize = Int(bytes[limit + 6])
        let referenceSize = Int(bytes[limit + 7])
        let objectCount = trailerField(8)
        let topObject = trailerField(16)
        let tableStart = trailerField(24)
        guard (1...8).contains(offsetSize), (1...8).contains(referenceSize),
              tableStart >= 8, tableStart <= UInt64(limit),
              objectCount >= 1, objectCount <= (UInt64(limit) - tableStart) / UInt64(offsetSize),
              topObject < objectCount else {
            throw .issue(.malformedPropertyList)
        }
        self.bytes = bytes
        self.limit = limit
        self.offsetSize = offsetSize
        self.referenceSize = referenceSize
        self.objectCount = Int(objectCount)
        self.offsetTableStart = Int(tableStart)
        // Meşru bir arşivin çözümü dosya boyutu kadar iş birimi harcar; dört katı fazlasıyla yeter.
        self.budget = 4 * bytes.count + (1 << 16)

        guard let root = try fields(of: Int(topObject)),
              let archiverRef = root["$archiver"], case .string("NSKeyedArchiver") = try node(archiverRef),
              let objectsRef = root["$objects"], case .array(let table) = try node(objectsRef),
              let topRef = root["$top"], let topFields = try fields(of: topRef) else {
            throw .issue(.notKeyedArchive)
        }
        self.objectTable = table
        self.top = topFields
    }

    // MARK: Hata politikası

    /// Yapısal okuma: tür/sınıf uyuşmazlığı biçim hatasıdır; `$null` için `nil`.
    func strict<T>(_ key: String, _ ref: Int, _ read: (Int) throws(ReadFailure) -> T?) throws(ReadFailure) -> T? {
        do {
            return try read(ref)
        } catch {
            guard case .mismatch(let className) = error else { throw error }
            throw .issue(className.map(BTMFormatIssue.unexpectedClass) ?? .invalidValue(key: key))
        }
    }

    /// Zorunlu yapısal okuma: anahtar yoksa ya da değer `$null` ise de biçim hatasıdır.
    func required<T>(_ key: String, _ ref: Int?, _ read: (Int) throws(ReadFailure) -> T?) throws(ReadFailure) -> T {
        guard let ref, let value = try strict(key, ref, read) else { throw .issue(.invalidValue(key: key)) }
        return value
    }

    /// Kayıt alanı okuma: anahtar yoksa `nil`; tür/sınıf uyuşmazlığında `nil` döner ve anahtar not edilir.
    func field<T>(_ fields: [String: Int], _ key: String, _ read: (Int) throws(ReadFailure) -> T?) throws(ReadFailure) -> T? {
        guard let ref = fields[key] else { return nil }
        do {
            return try read(ref)
        } catch {
            guard case .mismatch = error else { throw error }
            mismatchedKeys.insert(key)
            return nil
        }
    }

    // MARK: Tür bilgili okuyucular (başvuru = satır içi değer ya da UID)

    /// Tek bir özel sınıfın (`Storage`, `BTMUserStore`, `ItemRecord`) örneğini okuyan okuyucu.
    func instance(of className: String) -> (Int) throws(ReadFailure) -> [String: Int]? {
        { (ref: Int) throws(ReadFailure) in try self.object(ref, classes: [className]) }
    }

    /// Arşivlenmiş nesnenin alanları; `$null` için `nil`, sınıfı `classes` dışında ise uyuşmazlık.
    func object(_ ref: Int, classes: Set<String>) throws(ReadFailure) -> [String: Int]? {
        guard let target = try resolve(ref) else { return nil }
        guard let fields = try fields(in: target.node) else { throw .mismatch(className: nil) }
        guard let classRef = fields["$class"],
              let classInfo = try object(classRef),
              let nameRef = classInfo["$classname"],
              case .string(let name) = try node(nameRef) else {
            throw .mismatch(className: nil)
        }
        guard classes.contains(name) else { throw .mismatch(className: name) }
        return fields
    }

    func string(_ ref: Int) throws(ReadFailure) -> String? {
        guard let target = try resolve(ref) else { return nil }
        if case .string(let value) = target.node { return value }
        guard let fields = try object(ref, classes: ["NSMutableString", "NSString"]),
              let inner = fields["NS.string"], case .string(let value) = try node(inner) else {
            throw .mismatch(className: nil)
        }
        return value
    }

    func data(_ ref: Int) throws(ReadFailure) -> Data? {
        guard let target = try resolve(ref) else { return nil }
        if case .data(let value) = target.node { return Data(value) }
        guard let fields = try object(ref, classes: ["NSMutableData", "NSData"]),
              let inner = fields["NS.data"], case .data(let value) = try resolve(inner)?.node else {
            throw .mismatch(className: nil)
        }
        return Data(value)
    }

    func integer(_ ref: Int) throws(ReadFailure) -> Int? {
        guard let target = try resolve(ref) else { return nil }
        guard case .integer(let value) = target.node else { throw .mismatch(className: nil) }
        return value
    }

    /// `encodeDouble` ile yazılmış, referans tarihine göre saniye; 0 ("atanmamış") ve sonlu olmayan değerler `nil`.
    func timestamp(_ ref: Int) throws(ReadFailure) -> Date? {
        guard let target = try resolve(ref) else { return nil }
        switch target.node {
        case .real(let value): return Self.date(fromReferenceInterval: value)
        case .integer(let value): return Self.date(fromReferenceInterval: Double(value))
        default: throw .mismatch(className: nil)
        }
    }

    func date(_ ref: Int) throws(ReadFailure) -> Date? {
        guard let fields = try object(ref, classes: ["NSDate"]) else { return nil }
        guard let inner = fields["NS.time"], case .real(let value) = try node(inner), value.isFinite else {
            throw .mismatch(className: nil)
        }
        return Date(timeIntervalSinceReferenceDate: value)
    }

    func uuid(_ ref: Int) throws(ReadFailure) -> UUID? {
        guard let fields = try object(ref, classes: ["NSUUID"]) else { return nil }
        guard let inner = fields["NS.uuidbytes"], case .data(let value) = try node(inner), value.count == 16 else {
            throw .mismatch(className: nil)
        }
        let b = Array(value)
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }

    func url(_ ref: Int) throws(ReadFailure) -> String? {
        try url(ref, depth: 0)
    }

    /// `NSArray`/`NSSet` içindeki metinler; `$null` elemanlar atlanır.
    func strings(_ ref: Int) throws(ReadFailure) -> [String]? {
        guard let refs = try elements(ref) else { return nil }
        var values: [String] = []
        for element in refs {
            if let value = try string(element) { values.append(value) }
        }
        return values
    }

    /// `NSArray`/`NSSet` eleman başvuruları.
    func elements(_ ref: Int) throws(ReadFailure) -> [Int]? {
        guard let fields = try object(ref, classes: ["NSArray", "NSMutableArray", "NSSet", "NSMutableSet"]) else { return nil }
        guard let inner = fields["NS.objects"], case .array(let refs) = try node(inner) else {
            throw .mismatch(className: nil)
        }
        return refs
    }

    /// `NSDictionary` anahtar/değer başvuruları.
    func entries(_ ref: Int) throws(ReadFailure) -> [(key: Int, value: Int)]? {
        guard let fields = try object(ref, classes: ["NSDictionary", "NSMutableDictionary"]) else { return nil }
        guard let keysRef = fields["NS.keys"], case .array(let keys) = try node(keysRef),
              let valuesRef = fields["NS.objects"], case .array(let values) = try node(valuesRef),
              keys.count == values.count else {
            throw .mismatch(className: nil)
        }
        return Array(zip(keys, values)).map { (key: $0.0, value: $0.1) }
    }

    // MARK: Arşiv düzeyi yardımcılar

    private static func date(fromReferenceInterval value: Double) -> Date? {
        value.isFinite && value != 0 ? Date(timeIntervalSinceReferenceDate: value) : nil
    }

    /// `NSURL`: `NS.relative` + isteğe bağlı `NS.base`. Kendine başvuran taban zinciri derinlik sınırıyla kesilir.
    private func url(_ ref: Int, depth: Int) throws(ReadFailure) -> String? {
        guard depth < Self.maximumURLDepth else { throw .mismatch(className: nil) }
        guard let fields = try object(ref, classes: ["NSURL"]) else { return nil }
        guard let relativeRef = fields["NS.relative"], let relative = try string(relativeRef) else {
            throw .mismatch(className: nil)
        }
        guard let baseRef = fields["NS.base"], let base = try url(baseRef, depth: depth + 1) else { return relative }
        guard let baseURL = URL(string: base), let resolved = URL(string: relative, relativeTo: baseURL) else { return relative }
        return resolved.absoluteString
    }

    /// Sınıf denetimsiz nesne alanları (`$class` kaydı için).
    private func object(_ ref: Int) throws(ReadFailure) -> [String: Int]? {
        guard let target = try resolve(ref) else { return nil }
        return try fields(in: target.node)
    }

    /// UID ise `$objects` girdisine iner (UID 0 = `$null` → `nil`); satır içi değer ise kendisini döndürür.
    private func resolve(_ ref: Int) throws(ReadFailure) -> (index: Int, node: Node)? {
        let node = try node(ref)
        guard case .uid(let number) = node else { return (ref, node) }
        guard number < objectTable.count else { throw .issue(.malformedPropertyList) }
        if number == 0 { return nil }
        let target = try self.node(objectTable[number])
        if case .uid = target { throw .issue(.malformedPropertyList) }
        return (objectTable[number], target)
    }

    private func fields(of index: Int) throws(ReadFailure) -> [String: Int]? {
        try fields(in: node(index))
    }

    /// Sözlük düğümünü anahtar metni → değer başvurusu eşlemesine çevirir; sözlük değilse `nil`.
    private func fields(in node: Node) throws(ReadFailure) -> [String: Int]? {
        guard case .dictionary(let keys, let values) = node else { return nil }
        var result: [String: Int] = [:]
        result.reserveCapacity(keys.count)
        for (keyRef, valueRef) in zip(keys, values) {
            let key: String
            if let cached = keyCache[keyRef] {
                try charge(1)
                key = cached
            } else {
                guard case .string(let parsed) = try self.node(keyRef) else { throw .issue(.malformedPropertyList) }
                keyCache[keyRef] = parsed
                key = parsed
            }
            result[key] = valueRef
        }
        return result
    }

    // MARK: İkili plist (bplist00)

    private func charge(_ cost: Int) throws(ReadFailure) {
        budget -= cost
        guard budget >= 0 else { throw .issue(.limitExceeded) }
    }

    /// `[offset, offset + count)` aralığı nesne bölgesinde mi? (Dizin dışı erişim Swift'te çöker; tüm okumalar buradan geçer.)
    private func slice(_ offset: Int, _ count: Int) throws(ReadFailure) -> ArraySlice<UInt8> {
        guard offset >= 0, count >= 0, count <= limit, offset <= limit - count else {
            throw .issue(.malformedPropertyList)
        }
        return bytes[offset..<(offset + count)]
    }

    private func unsigned(at offset: Int, size: Int) throws(ReadFailure) -> UInt64 {
        try slice(offset, size).reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// Dosya boyutunu aşamayacak sayaç/ofset değeri.
    private func bounded(at offset: Int, size: Int) throws(ReadFailure) -> Int {
        let value = try unsigned(at: offset, size: size)
        guard value <= UInt64(limit) else { throw .issue(.malformedPropertyList) }
        return Int(value)
    }

    /// İşaretçideki 4 bitlik uzunluk; `0xF` ise ardından gelen tamsayı nesnesi.
    private func length(_ low: Int, cursor: inout Int) throws(ReadFailure) -> Int {
        guard low == 0x0F else { return low }
        let marker = try slice(cursor, 1)[cursor]
        guard marker >> 4 == 0x1, marker & 0x0F <= 3 else { throw .issue(.malformedPropertyList) }
        let size = 1 << Int(marker & 0x0F)
        let value = try bounded(at: cursor + 1, size: size)
        cursor += 1 + size
        return value
    }

    private func references(at offset: Int, count: Int) throws(ReadFailure) -> [Int] {
        try charge(count)
        let raw = try slice(offset, count * referenceSize)
        var refs: [Int] = []
        refs.reserveCapacity(count)
        var position = raw.startIndex
        for _ in 0..<count {
            let value = raw[position..<(position + referenceSize)].reduce(0) { $0 << 8 | UInt64($1) }
            guard value < UInt64(objectCount) else { throw .issue(.malformedPropertyList) }
            refs.append(Int(value))
            position += referenceSize
        }
        return refs
    }

    private func node(_ index: Int) throws(ReadFailure) -> Node {
        guard index >= 0, index < objectCount else { throw .issue(.malformedPropertyList) }
        try charge(1)
        let offset = try bounded(at: offsetTableStart + index * offsetSize, size: offsetSize)
        let marker = try slice(offset, 1)[offset]
        var cursor = offset + 1
        let low = Int(marker & 0x0F)

        switch marker >> 4 {
        case 0x0:
            switch low {
            case 0x0: return .null
            case 0x8: return .bool(false)
            case 0x9: return .bool(true)
            default: throw .issue(.malformedPropertyList)
            }
        case 0x1:
            // 1/2/4 bayt işaretsiz, 8 bayt işaretli; 16 baytlık değerin düşük 8 baytı alınır.
            guard low <= 4 else { throw .issue(.malformedPropertyList) }
            let size = 1 << low
            let raw = try unsigned(at: size == 16 ? cursor + 8 : cursor, size: min(size, 8))
            return .integer(size >= 8 ? Int(Int64(bitPattern: raw)) : Int(raw))
        case 0x2:
            switch low {
            case 2: return .real(Double(Float(bitPattern: UInt32(try unsigned(at: cursor, size: 4)))))
            case 3: return .real(Double(bitPattern: try unsigned(at: cursor, size: 8)))
            default: throw .issue(.malformedPropertyList)
            }
        case 0x3:
            guard low == 3 else { throw .issue(.malformedPropertyList) }
            return .date(Double(bitPattern: try unsigned(at: cursor, size: 8)))
        case 0x4:
            let count = try length(low, cursor: &cursor)
            try charge(count)
            return .data(try slice(cursor, count))
        case 0x5:
            let count = try length(low, cursor: &cursor)
            try charge(count)
            return .string(String(decoding: try slice(cursor, count), as: UTF8.self))
        case 0x6:
            let count = try length(low, cursor: &cursor)
            try charge(count)
            let raw = try slice(cursor, count * 2)
            var units: [UInt16] = []
            units.reserveCapacity(count)
            var position = raw.startIndex
            for _ in 0..<count {
                units.append(UInt16(raw[position]) << 8 | UInt16(raw[position + 1]))
                position += 2
            }
            return .string(String(decoding: units, as: UTF16.self))
        case 0x8:
            guard low < 8 else { throw .issue(.malformedPropertyList) }
            return .uid(try bounded(at: cursor, size: low + 1))
        case 0xA, 0xC:
            let count = try length(low, cursor: &cursor)
            return .array(try references(at: cursor, count: count))
        case 0xD:
            let count = try length(low, cursor: &cursor)
            let keys = try references(at: cursor, count: count)
            let values = try references(at: cursor + count * referenceSize, count: count)
            return .dictionary(keys: keys, values: values)
        default:
            throw .issue(.malformedPropertyList)
        }
    }
}
