// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation

/// Bir envanter toplayıcısının üst düzey durumu.
/// `ok` boş liste de taşıyabilir; `unavailable` kaynağın hiç elde edilemediğini, `unparseable` ise elde edilen
/// içeriğin anlaşılamadığını söyler. Boş liste ancak `ok` iken "hiçbir şey yok" anlamına gelir.
public enum KernelInventoryStatus: String, Sendable, Equatable, Codable {
    case ok
    case unavailable
    case unparseable
}

/// Envanter verisinin geldiği kaynak.
public enum KernelInventorySource: String, Sendable, Equatable, Codable {
    case extensionsDirectory
    case kmutilShowLoaded
    case systemExtensionsDatabase
    case systemextensionsctlList
}

/// `ok` dışındaki durumların (ve okunamayan tekil `Info.plist` dosyalarının) ham nedeni.
public enum KernelInventoryFailure: String, Sendable, Equatable, Codable {
    case missing
    case unreadable
    case oversized
    case malformed
    case toolMissing
    case toolFailed
    case timedOut
    case cancelled
}

/// Her toplayıcının ortak sonuç başlığı.
public struct KernelInventoryOutcome: Sendable, Equatable, Codable {
    public let status: KernelInventoryStatus
    public let source: KernelInventorySource
    /// `status == .ok` iken `nil`.
    public let failure: KernelInventoryFailure?
    /// Satıra/girdiye benzediği hâlde ayrıştırılamayan ya da üst sınır yüzünden alınmayan öğe sayısı.
    public let skippedEntryCount: Int

    public init(
        status: KernelInventoryStatus,
        source: KernelInventorySource,
        failure: KernelInventoryFailure? = nil,
        skippedEntryCount: Int = 0
    ) {
        self.status = status
        self.source = source
        self.failure = failure
        self.skippedEntryCount = skippedEntryCount
    }
}

// MARK: - Kurulu çekirdek uzantıları

/// Bir `.kext` paketinin `Info.plist` dosyasından alınan ham alanlar.
public struct KernelExtensionInfoPlist: Sendable, Equatable {
    public let bundleIdentifier: String
    /// `CFBundleVersion`.
    public let version: String?
    /// `CFBundleShortVersionString`.
    public let shortVersion: String?
    /// `CFBundleExecutable`; kodsuz (yalnızca kişilik taşıyan) kext'lerde ve güvenli olmayan adlarda `nil`.
    public let executableName: String?

    public init(bundleIdentifier: String, version: String?, shortVersion: String?, executableName: String?) {
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.shortVersion = shortVersion
        self.executableName = executableName
    }
}

/// Diskte bulunan üçüncü taraf `.kext` paketi. `Info.plist` okunamasa bile paket listede kalır.
public struct InstalledKernelExtension: Identifiable, Sendable, Equatable, Codable {
    public var id: String { bundlePath }
    public let bundlePath: String
    public let bundleIdentifier: String?
    public let version: String?
    public let shortVersion: String?
    /// `Info.plist` içindeki `CFBundleExecutable` adından türetilir; dosyanın var olduğu doğrulanmaz.
    public let executablePath: String?
    public let infoPlistPath: String?
    /// `Info.plist` sorunsuz okunduysa `nil`.
    public let infoPlistFailure: KernelInventoryFailure?
    /// Paket başka bir kext'in `Contents/PlugIns` dizinindeyse o kext'in yolu.
    public let parentBundlePath: String?

    public init(
        bundlePath: String,
        bundleIdentifier: String?,
        version: String?,
        shortVersion: String?,
        executablePath: String?,
        infoPlistPath: String?,
        infoPlistFailure: KernelInventoryFailure?,
        parentBundlePath: String? = nil
    ) {
        self.bundlePath = bundlePath
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.shortVersion = shortVersion
        self.executablePath = executablePath
        self.infoPlistPath = infoPlistPath
        self.infoPlistFailure = infoPlistFailure
        self.parentBundlePath = parentBundlePath
    }
}

public struct InstalledKernelExtensionInventory: Sendable, Equatable, Codable {
    public let outcome: KernelInventoryOutcome
    public let extensions: [InstalledKernelExtension]

    public init(outcome: KernelInventoryOutcome, extensions: [InstalledKernelExtension]) {
        self.outcome = outcome
        self.extensions = extensions
    }
}

// MARK: - Yüklü çekirdek uzantıları

/// `kmutil showloaded` çıktısındaki tek satır.
public struct LoadedKernelExtension: Identifiable, Sendable, Equatable, Codable {
    public var id: Int { index }
    /// Çekirdeğin verdiği yükleme etiketi.
    public let index: Int
    public let referenceCount: Int
    /// Araç çıktısındaki ham adres (`0x…` ya da `0`).
    public let loadAddress: String
    public let size: UInt64
    public let wiredSize: UInt64
    public let bundleIdentifier: String
    public let version: String
    public let uuid: String?
    /// Bağlandığı diğer uzantıların yükleme etiketleri.
    public let linkedAgainst: [Int]

    public init(
        index: Int,
        referenceCount: Int,
        loadAddress: String,
        size: UInt64,
        wiredSize: UInt64,
        bundleIdentifier: String,
        version: String,
        uuid: String?,
        linkedAgainst: [Int]
    ) {
        self.index = index
        self.referenceCount = referenceCount
        self.loadAddress = loadAddress
        self.size = size
        self.wiredSize = wiredSize
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.uuid = uuid
        self.linkedAgainst = linkedAgainst
    }
}

public struct LoadedKernelExtensionInventory: Sendable, Equatable, Codable {
    public let outcome: KernelInventoryOutcome
    /// Yalnızca kimliği `com.apple.` ile başlamayan satırlar.
    public let extensions: [LoadedKernelExtension]
    /// Apple satırları dahil ayrıştırılan toplam satır sayısı.
    public let totalLoadedCount: Int

    public init(outcome: KernelInventoryOutcome, extensions: [LoadedKernelExtension], totalLoadedCount: Int) {
        self.outcome = outcome
        self.extensions = extensions
        self.totalLoadedCount = totalLoadedCount
    }
}

// MARK: - Sistem uzantıları

/// `sysextd` durum adları (ham değerler `db.plist` içindeki yazımdır).
public enum SystemExtensionState: String, Sendable, Equatable, Codable {
    case activatedEnabled = "activated_enabled"
    case activatedEnabling = "activated_enabling"
    case activatedDisabled = "activated_disabled"
    case activatedWaitingForUser = "activated_waiting_for_user"
    case activatedWaitingToUpgrade = "activated_waiting_to_upgrade"
    case activatedWaitingToUpgradeOnReboot = "activated_waiting_to_upgrade_on_reboot"
    case terminatedWaitingToUninstallOnReboot = "terminated_waiting_to_uninstall_on_reboot"
    case terminatingForDisable = "terminating_for_disable"
    case terminatingForDisableButStillRunning = "terminating_for_disable_but_still_running"
    case terminatingForUninstall = "terminating_for_uninstall"
    case terminatingForUninstallButStillRunning = "terminating_for_uninstall_but_still_running"
    case terminatingForUninstallViaDelegate = "terminating_for_uninstall_via_delegate"
    case terminatingForUpgradeViaDelegate = "terminating_for_upgrade_via_delegate"
    case uninstalled
    case unknown

    /// `systemextensionsctl list` aynı adları boşlukla yazar (`activated enabled`); ikisi de kabul edilir.
    public init(sourceValue: String) {
        let normalized = sourceValue
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: { $0 == " " || $0 == "_" })
            .joined(separator: "_")
        self = SystemExtensionState(rawValue: normalized) ?? .unknown
    }
}

public enum SystemExtensionCategory: String, Sendable, Equatable, Codable {
    case driverExtension = "com.apple.system_extension.driver_extension"
    case networkExtension = "com.apple.system_extension.network_extension"
    case endpointSecurity = "com.apple.system_extension.endpoint_security"
    case mediaExtension = "com.apple.system_extension.cmio"
    case unknown

    public init(sourceValue: String) {
        self = SystemExtensionCategory(rawValue: sourceValue.trimmingCharacters(in: .whitespacesAndNewlines)) ?? .unknown
    }
}

/// Tek bir sistem uzantısı kaydı. `db.plist` bütün alanları verir; `systemextensionsctl list` yedeği yol,
/// `uniqueID` ve cdhash vermez, yalnızca görünen adı ekler.
public struct SystemExtensionRecord: Identifiable, Sendable, Equatable, Codable {
    public var id: String { uniqueID ?? "\(teamIdentifier ?? "-"):\(identifier):\(shortVersion ?? "-"):\(buildVersion ?? "-")" }
    public let identifier: String
    public let teamIdentifier: String?
    public let shortVersion: String?
    public let buildVersion: String?
    public let state: SystemExtensionState
    /// Kaynaktaki yazımıyla durum (`db.plist`: alt çizgili, `systemextensionsctl`: boşluklu).
    public let rawState: String
    public let categories: [SystemExtensionCategory]
    public let rawCategories: [String]
    /// Uzantının kaynak uygulama içindeki `.systemextension` paketi.
    public let originPath: String?
    public let containerAppPath: String?
    /// `/Library/SystemExtensions/<UUID>/…` altındaki etkin kopya.
    public let stagedBundlePath: String?
    public let uniqueID: String?
    public let stagedCDHashes: [String]
    public let displayName: String?

    public init(
        identifier: String,
        teamIdentifier: String?,
        shortVersion: String?,
        buildVersion: String?,
        state: SystemExtensionState,
        rawState: String,
        categories: [SystemExtensionCategory],
        rawCategories: [String],
        originPath: String? = nil,
        containerAppPath: String? = nil,
        stagedBundlePath: String? = nil,
        uniqueID: String? = nil,
        stagedCDHashes: [String] = [],
        displayName: String? = nil
    ) {
        self.identifier = identifier
        self.teamIdentifier = teamIdentifier
        self.shortVersion = shortVersion
        self.buildVersion = buildVersion
        self.state = state
        self.rawState = rawState
        self.categories = categories
        self.rawCategories = rawCategories
        self.originPath = originPath
        self.containerAppPath = containerAppPath
        self.stagedBundlePath = stagedBundlePath
        self.uniqueID = uniqueID
        self.stagedCDHashes = stagedCDHashes
        self.displayName = displayName
    }
}

public struct SystemExtensionInventory: Sendable, Equatable, Codable {
    public let outcome: KernelInventoryOutcome
    public let extensions: [SystemExtensionRecord]
    /// `db.plist` içindeki `developerMode`; yedek kaynakta ya da alan yoksa `nil`.
    public let developerModeEnabled: Bool?

    public init(outcome: KernelInventoryOutcome, extensions: [SystemExtensionRecord], developerModeEnabled: Bool? = nil) {
        self.outcome = outcome
        self.extensions = extensions
        self.developerModeEnabled = developerModeEnabled
    }
}

/// Üç toplayıcının tek seferde alınmış sonucu.
public struct KernelExtensionInventorySnapshot: Sendable, Equatable, Codable {
    public let installed: InstalledKernelExtensionInventory
    public let loaded: LoadedKernelExtensionInventory
    public let systemExtensions: SystemExtensionInventory

    public init(
        installed: InstalledKernelExtensionInventory,
        loaded: LoadedKernelExtensionInventory,
        systemExtensions: SystemExtensionInventory
    ) {
        self.installed = installed
        self.loaded = loaded
        self.systemExtensions = systemExtensions
    }
}

/// Çekirdek uzantıları ve sistem uzantıları için salt okunur envanter.
/// Hiçbir şey yüklenmez, kaldırılmaz ya da onaylanmaz; yalnızca dizin/dosya okunur ve listeleme araçları çalıştırılır.
/// Her toplayıcı, ham girdiyi elde eden ince bir işlev ile metin/plist üzerinde çalışan saf bir ayrıştırıcıdan oluşur.
public enum KernelExtensionInventory {
    public static let extensionsDirectory = URL(fileURLWithPath: "/Library/Extensions", isDirectory: true)
    public static let systemExtensionsDatabaseURL = URL(fileURLWithPath: "/Library/SystemExtensions/db.plist")
    public static let kmutilPath = "/usr/bin/kmutil"
    public static let systemextensionsctlPath = "/usr/bin/systemextensionsctl"

    // Girdiler saldırganın etkileyebileceği dosyalar ve araç çıktılarıdır; hepsi sınırlıdır.
    static let maxInfoPlistBytes = 4 * 1024 * 1024
    static let maxDatabaseBytes = 4 * 1024 * 1024
    static let maxToolOutputBytes = 2 * 1024 * 1024
    static let maxInstalledExtensions = 1024
    static let maxSystemExtensions = 1024
    static let maxLoadedRows = 8192
    static let maxLineLength = 4096
    static let maxFieldLength = 1024
    static let maxCDHashes = 16
    static let maxCategories = 16

    public static func collect(cancellation: ScanCancellationToken? = nil) -> KernelExtensionInventorySnapshot {
        KernelExtensionInventorySnapshot(
            installed: installedKernelExtensions(cancellation: cancellation),
            loaded: loadedKernelExtensions(cancellation: cancellation),
            systemExtensions: systemExtensions(cancellation: cancellation)
        )
    }

    // MARK: - Kurulu çekirdek uzantıları

    /// `directory` altındaki `.kext` paketlerini ve her birinin `Contents/PlugIns` dizinindeki (tek düzey) kext'leri listeler.
    public static func installedKernelExtensions(
        in directory: URL = extensionsDirectory,
        cancellation: ScanCancellationToken? = nil
    ) -> InstalledKernelExtensionInventory {
        guard let entries = DirectoryEntries.list(at: directory, includeHidden: true) else {
            let failure: KernelInventoryFailure = FileManager.default.fileExists(atPath: directory.path) ? .unreadable : .missing
            return InstalledKernelExtensionInventory(
                outcome: KernelInventoryOutcome(status: .unavailable, source: .extensionsDirectory, failure: failure),
                extensions: []
            )
        }

        var found: [InstalledKernelExtension] = []
        var skipped = 0
        for entry in entries where isKernelExtensionBundle(entry) {
            if cancellation?.isCancelled == true {
                return InstalledKernelExtensionInventory(
                    outcome: KernelInventoryOutcome(status: .unavailable, source: .extensionsDirectory, failure: .cancelled),
                    extensions: []
                )
            }
            guard found.count < maxInstalledExtensions else {
                skipped += 1
                continue
            }
            found.append(readInstalledKernelExtension(at: entry.url, parentBundlePath: nil))

            let plugInsURL = entry.url.appendingPathComponent("Contents/PlugIns", isDirectory: true)
            for plugIn in DirectoryEntries.list(at: plugInsURL, includeHidden: true) ?? [] where isKernelExtensionBundle(plugIn) {
                guard found.count < maxInstalledExtensions else {
                    skipped += 1
                    continue
                }
                found.append(readInstalledKernelExtension(at: plugIn.url, parentBundlePath: entry.url.path))
            }
        }
        return InstalledKernelExtensionInventory(
            outcome: KernelInventoryOutcome(status: .ok, source: .extensionsDirectory, skippedEntryCount: skipped),
            extensions: found
        )
    }

    /// Bir kext `Info.plist` içeriğinden ham alanları çıkarır. Bozuk, aşırı büyük ya da kimliksiz içerikte `nil` döner.
    public static func parseKernelExtensionInfoPlist(_ data: Data) -> KernelExtensionInfoPlist? {
        guard data.count <= maxInfoPlistBytes,
              let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
              let identifier = boundedString(plist["CFBundleIdentifier"]) else {
            return nil
        }
        // Çalıştırılabilir adı tek bir yol bileşeni olmalıdır; aksi hâlde paket dışına işaret edebilir.
        let executable = boundedString(plist["CFBundleExecutable"]).flatMap { name -> String? in
            name.contains("/") || name.contains("\0") || name == "." || name == ".." ? nil : name
        }
        return KernelExtensionInfoPlist(
            bundleIdentifier: identifier,
            version: boundedString(plist["CFBundleVersion"]),
            shortVersion: boundedString(plist["CFBundleShortVersionString"]),
            executableName: executable
        )
    }

    private static func isKernelExtensionBundle(_ entry: DirectoryEntries.Entry) -> Bool {
        (entry.kind == .directory || entry.kind == .symlink) && entry.name.lowercased().hasSuffix(".kext")
    }

    private static func readInstalledKernelExtension(at bundleURL: URL, parentBundlePath: String?) -> InstalledKernelExtension {
        // Standart düzen `Contents/Info.plist` + `Contents/MacOS/<ad>`; eski düz düzende ikisi de paket kökündedir.
        let contentsURL = bundleURL.appendingPathComponent("Contents", isDirectory: true)
        let layouts: [(infoPlist: URL, executableDirectory: URL)] = [
            (contentsURL.appendingPathComponent("Info.plist"), contentsURL.appendingPathComponent("MacOS", isDirectory: true)),
            (bundleURL.appendingPathComponent("Info.plist"), bundleURL),
        ]

        for layout in layouts {
            let info: KernelExtensionInfoPlist?
            let failure: KernelInventoryFailure?
            switch readBoundedFile(atPath: layout.infoPlist.path, maxBytes: maxInfoPlistBytes) {
            case .failure(.missing):
                continue
            case .failure(let reason):
                info = nil
                failure = reason
            case .data(let data):
                info = parseKernelExtensionInfoPlist(data)
                failure = info == nil ? .malformed : nil
            }
            return InstalledKernelExtension(
                bundlePath: bundleURL.path,
                bundleIdentifier: info?.bundleIdentifier,
                version: info?.version,
                shortVersion: info?.shortVersion,
                executablePath: info?.executableName.map { layout.executableDirectory.appendingPathComponent($0).path },
                infoPlistPath: layout.infoPlist.path,
                infoPlistFailure: failure,
                parentBundlePath: parentBundlePath
            )
        }
        return InstalledKernelExtension(
            bundlePath: bundleURL.path,
            bundleIdentifier: nil,
            version: nil,
            shortVersion: nil,
            executablePath: nil,
            infoPlistPath: nil,
            infoPlistFailure: .missing,
            parentBundlePath: parentBundlePath
        )
    }

    // MARK: - Yüklü çekirdek uzantıları

    /// `kmutil showloaded` çıktısından Apple dışı yüklü uzantıları döndürür. Araç root gerektirmez.
    /// `--filter` yüklemleri güvenilir olmadığı için (olumsuz yüklemde araç çöküyor) Apple satırları burada elenir.
    public static func loadedKernelExtensions(
        toolPath: String = kmutilPath,
        timeoutSeconds: TimeInterval = 10,
        cancellation: ScanCancellationToken? = nil
    ) -> LoadedKernelExtensionInventory {
        switch runListingTool(toolPath, args: ["showloaded"], timeoutSeconds: timeoutSeconds, cancellation: cancellation) {
        case .failure(let reason):
            return LoadedKernelExtensionInventory(
                outcome: KernelInventoryOutcome(status: .unavailable, source: .kmutilShowLoaded, failure: reason),
                extensions: [],
                totalLoadedCount: 0
            )
        case .output(let text):
            return parseLoadedKernelExtensions(text)
        }
    }

    /// `kmutil showloaded` çıktısını ayrıştırır ve kimliği `com.apple.` ile başlamayan satırları döndürür.
    /// Araç başlık satırını her zaman yazdığı için ne başlık ne de satır içeren çıktı (boş çıktı dahil) `unparseable` sayılır.
    public static func parseLoadedKernelExtensions(_ output: String) -> LoadedKernelExtensionInventory {
        var rows: [LoadedKernelExtension] = []
        var headerSeen = false
        var skipped = 0

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("Index"), line.contains("Name") {
                headerSeen = true
                continue
            }
            // Rakamla başlamayan satırlar aracın bilgi iletileridir (stderr çıktısı aynı boruya gelir).
            guard line.first?.isASCII == true, line.first?.isNumber == true else { continue }
            guard rows.count < maxLoadedRows, line.utf8.count <= maxLineLength, let row = parseShowLoadedLine(line) else {
                skipped += 1
                continue
            }
            rows.append(row)
        }

        guard headerSeen || !rows.isEmpty else {
            return LoadedKernelExtensionInventory(
                outcome: KernelInventoryOutcome(
                    status: .unparseable,
                    source: .kmutilShowLoaded,
                    failure: .malformed,
                    skippedEntryCount: skipped
                ),
                extensions: [],
                totalLoadedCount: 0
            )
        }
        return LoadedKernelExtensionInventory(
            outcome: KernelInventoryOutcome(status: .ok, source: .kmutilShowLoaded, skippedEntryCount: skipped),
            extensions: rows.filter { !isAppleKernelIdentifier($0.bundleIdentifier) },
            totalLoadedCount: rows.count
        )
    }

    /// Tek satır: `Index Refs Address Size Wired Name (Version) UUID <Linked Against>`.
    /// UUID, bağlantı listesi ve sondaki fazladan sütunlar isteğe bağlıdır.
    public static func parseShowLoadedLine(_ line: String) -> LoadedKernelExtension? {
        let fields = line.split(maxSplits: 5, omittingEmptySubsequences: true, whereSeparator: { $0 == " " || $0 == "\t" })
        guard fields.count == 6,
              let index = Int(fields[0]), index >= 0,
              let references = Int(fields[1]), references >= 0,
              parseHex(fields[2]) != nil,
              let size = parseHex(fields[3]),
              let wired = parseHex(fields[4]) else {
            return nil
        }

        var rest = fields[5].trimmingCharacters(in: .whitespaces)[...]
        let identifier = String(rest.prefix { $0 != " " && $0 != "\t" })
        guard !identifier.isEmpty, identifier.utf8.count <= maxFieldLength,
              identifier.first != "(", identifier.first != "<" else {
            return nil
        }
        rest = rest.dropFirst(identifier.count).drop { $0 == " " || $0 == "\t" }

        var version = ""
        if rest.first == "(", let close = rest.firstIndex(of: ")") {
            version = String(rest[rest.index(after: rest.startIndex)..<close])
            rest = rest[rest.index(after: close)...].drop { $0 == " " || $0 == "\t" }
        }

        var uuid: String?
        let candidate = rest.prefix { $0 != " " && $0 != "\t" }
        if candidate.count == 36, UUID(uuidString: String(candidate)) != nil {
            uuid = String(candidate)
            rest = rest.dropFirst(candidate.count)
        }

        var linked: [Int] = []
        if let open = rest.firstIndex(of: "<"), let close = rest[open...].firstIndex(of: ">") {
            linked = rest[rest.index(after: open)..<close].split(separator: " ").compactMap { Int($0) }
        }

        return LoadedKernelExtension(
            index: index,
            referenceCount: references,
            loadAddress: String(fields[2]),
            size: size,
            wiredSize: wired,
            bundleIdentifier: identifier,
            version: version,
            uuid: uuid,
            linkedAgainst: linked
        )
    }

    /// Çekirdek paket kimliklerini büyük/küçük harfe duyarlı karşılaştırır.
    public static func isAppleKernelIdentifier(_ identifier: String) -> Bool {
        identifier.hasPrefix("com.apple.") || identifier == "__kernel__"
    }

    private static func parseHex(_ token: Substring) -> UInt64? {
        if token.hasPrefix("0x") || token.hasPrefix("0X") {
            return UInt64(token.dropFirst(2), radix: 16)
        }
        return UInt64(token, radix: 16)
    }

    // MARK: - Sistem uzantıları

    /// Önce yapılandırılmış `db.plist` okunur; okunamaz ya da ayrıştırılamazsa `systemextensionsctl list` denenir.
    /// İkisi de başarısızsa ilk kaynağın sonucu döner.
    public static func systemExtensions(
        databaseURL: URL = systemExtensionsDatabaseURL,
        toolPath: String = systemextensionsctlPath,
        timeoutSeconds: TimeInterval = 5,
        cancellation: ScanCancellationToken? = nil
    ) -> SystemExtensionInventory {
        let primary: SystemExtensionInventory
        switch readBoundedFile(atPath: databaseURL.path, maxBytes: maxDatabaseBytes) {
        case .data(let data):
            primary = parseSystemExtensionDatabase(data)
        case .failure(let reason):
            primary = SystemExtensionInventory(
                outcome: KernelInventoryOutcome(
                    status: reason == .oversized ? .unparseable : .unavailable,
                    source: .systemExtensionsDatabase,
                    failure: reason
                ),
                extensions: []
            )
        }
        guard primary.outcome.status != .ok else { return primary }

        if case .output(let text) = runListingTool(toolPath, args: ["list"], timeoutSeconds: timeoutSeconds, cancellation: cancellation) {
            let fallback = parseSystemExtensionsctlList(text)
            if fallback.outcome.status == .ok { return fallback }
        }
        return primary
    }

    /// `/Library/SystemExtensions/db.plist` içeriğini ayrıştırır (kök sözlük, `extensions` dizisi).
    public static func parseSystemExtensionDatabase(_ data: Data) -> SystemExtensionInventory {
        func unparseable(_ reason: KernelInventoryFailure) -> SystemExtensionInventory {
            SystemExtensionInventory(
                outcome: KernelInventoryOutcome(status: .unparseable, source: .systemExtensionsDatabase, failure: reason),
                extensions: []
            )
        }
        guard data.count <= maxDatabaseBytes else { return unparseable(.oversized) }
        guard let root = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
              let rawExtensions = root["extensions"] as? [Any] else {
            return unparseable(.malformed)
        }

        var records: [SystemExtensionRecord] = []
        var skipped = max(0, rawExtensions.count - maxSystemExtensions)
        for element in rawExtensions.prefix(maxSystemExtensions) {
            guard let entry = element as? [String: Any], let identifier = boundedString(entry["identifier"]) else {
                skipped += 1
                continue
            }
            let bundleVersion = entry["bundleVersion"] as? [String: Any]
            let rawState = boundedString(entry["state"]) ?? ""
            let rawCategories = ((entry["categories"] as? [Any]) ?? []).prefix(maxCategories).compactMap { boundedString($0) }
            let stagedPath = boundedString((entry["stagedBundleURL"] as? [String: Any])?["relative"])
                .flatMap { URL(string: $0) }
                .flatMap { $0.isFileURL ? $0.path : nil }
            let cdHashes = ((entry["stagedCdhashes"] as? [String: Any]) ?? [:]).keys
                .filter { !$0.isEmpty && $0.utf8.count <= 128 && $0.allSatisfy(\.isHexDigit) }
                .sorted()
                .prefix(maxCDHashes)

            records.append(
                SystemExtensionRecord(
                    identifier: identifier,
                    teamIdentifier: boundedString(entry["teamID"]),
                    shortVersion: boundedString(bundleVersion?["CFBundleShortVersionString"]),
                    buildVersion: boundedString(bundleVersion?["CFBundleVersion"]),
                    state: SystemExtensionState(sourceValue: rawState),
                    rawState: rawState,
                    categories: rawCategories.map { SystemExtensionCategory(sourceValue: $0) },
                    rawCategories: rawCategories,
                    originPath: boundedString(entry["originPath"]),
                    containerAppPath: boundedString((entry["container"] as? [String: Any])?["bundlePath"]),
                    stagedBundlePath: stagedPath,
                    uniqueID: boundedString(entry["uniqueID"]),
                    stagedCDHashes: Array(cdHashes)
                )
            )
        }
        return SystemExtensionInventory(
            outcome: KernelInventoryOutcome(status: .ok, source: .systemExtensionsDatabase, skippedEntryCount: skipped),
            extensions: records,
            developerModeEnabled: root["developerMode"] as? Bool
        )
    }

    /// `systemextensionsctl list` çıktısını ayrıştırır. Düzen: `N extension(s)` satırı, kategori başına `--- <kategori> (…)`
    /// satırı, sekmeyle ayrılmış başlık ve `enabled⇥active⇥teamID⇥bundleID (kısa/derleme)⇥name⇥[state]` satırları.
    public static func parseSystemExtensionsctlList(_ output: String) -> SystemExtensionInventory {
        var records: [SystemExtensionRecord] = []
        var structureSeen = false
        var skipped = 0
        var currentCategory: String?

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }

            if trimmed.hasPrefix("--- ") {
                structureSeen = true
                currentCategory = trimmed.dropFirst(4).split(separator: " ").first.flatMap { boundedString(String($0)) }
                continue
            }
            if isExtensionCountLine(trimmed) {
                structureSeen = true
                continue
            }
            let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            if fields.count >= 6, fields[0] == "enabled", fields[2] == "teamID" {
                structureSeen = true
                continue
            }
            guard records.count < maxSystemExtensions, line.utf8.count <= maxLineLength, fields.count >= 6,
                  let stateField = fields.last, stateField.hasPrefix("["), stateField.hasSuffix("]"),
                  let bundle = splitIdentifierAndVersion(fields[3]) else {
                skipped += 1
                continue
            }
            let rawState = String(stateField.dropFirst().dropLast())
            let rawCategories = currentCategory.map { [$0] } ?? []
            records.append(
                SystemExtensionRecord(
                    identifier: bundle.identifier,
                    teamIdentifier: boundedString(fields[2]),
                    shortVersion: bundle.shortVersion,
                    buildVersion: bundle.buildVersion,
                    state: SystemExtensionState(sourceValue: rawState),
                    rawState: rawState,
                    categories: rawCategories.map { SystemExtensionCategory(sourceValue: $0) },
                    rawCategories: rawCategories,
                    displayName: boundedString(fields[4])
                )
            )
        }

        guard structureSeen || !records.isEmpty else {
            return SystemExtensionInventory(
                outcome: KernelInventoryOutcome(
                    status: .unparseable,
                    source: .systemextensionsctlList,
                    failure: .malformed,
                    skippedEntryCount: skipped
                ),
                extensions: []
            )
        }
        return SystemExtensionInventory(
            outcome: KernelInventoryOutcome(status: .ok, source: .systemextensionsctlList, skippedEntryCount: skipped),
            extensions: records
        )
    }

    private static func isExtensionCountLine(_ line: String) -> Bool {
        let parts = line.split(separator: " ")
        return parts.count == 2 && Int(parts[0]) != nil && parts[1] == "extension(s)"
    }

    /// `bundleID (kısa/derleme)` alanını böler; parantez yoksa alanın tamamı kimliktir.
    /// Paket kimliği boşluk içermez, sürüm içerebilir; bu yüzden ilk ` (` ayırıcıdır.
    private static func splitIdentifierAndVersion(
        _ field: String
    ) -> (identifier: String, shortVersion: String?, buildVersion: String?)? {
        guard field.hasSuffix(")"), let open = field.range(of: " (") else {
            return boundedString(field).map { ($0, nil, nil) }
        }
        guard let identifier = boundedString(String(field[..<open.lowerBound])) else { return nil }
        let version = field[open.upperBound...].dropLast()
        guard let slash = version.lastIndex(of: "/") else {
            return (identifier, boundedString(String(version)), nil)
        }
        return (
            identifier,
            boundedString(String(version[..<slash])),
            boundedString(String(version[version.index(after: slash)...]))
        )
    }

    // MARK: - Ortak yardımcılar

    private enum ToolRun {
        case output(String)
        case failure(KernelInventoryFailure)
    }

    private enum BoundedRead {
        case data(Data)
        case failure(KernelInventoryFailure)
    }

    /// Salt okunur bir listeleme aracını zaman aşımı, çıktı sınırı ve alt süreç korumasıyla (`ForensicScanner.runTool`) çalıştırır.
    private static func runListingTool(
        _ launchPath: String,
        args: [String],
        timeoutSeconds: TimeInterval,
        cancellation: ScanCancellationToken?
    ) -> ToolRun {
        guard cancellation?.isCancelled != true else { return .failure(.cancelled) }
        guard FileManager.default.isExecutableFile(atPath: launchPath) else { return .failure(.toolMissing) }
        let result = ForensicScanner.runTool(
            launchPath,
            args: args,
            timeoutSeconds: timeoutSeconds,
            maxOutputBytes: maxToolOutputBytes,
            cancellation: cancellation
        )
        if result.exitCode == ForensicScanner.cancelledToolExitCode || cancellation?.isCancelled == true {
            return .failure(.cancelled)
        }
        if result.exitCode == ForensicScanner.timedOutToolExitCode { return .failure(.timedOut) }
        guard result.exitCode == 0 else { return .failure(.toolFailed) }
        return .output(result.output)
    }

    /// Yalnızca normal dosyaları, en çok `maxBytes` bayt okur. `O_NONBLOCK` sayesinde aynı adı taşıyan bir FIFO ya da
    /// aygıt dosyası okumayı kilitleyemez.
    private static func readBoundedFile(atPath path: String, maxBytes: Int) -> BoundedRead {
        let descriptor = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            let code = errno
            return .failure(code == ENOENT || code == ENOTDIR ? .missing : .unreadable)
        }
        defer { Darwin.close(descriptor) }

        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return .failure(.unreadable) }
        guard info.st_size <= off_t(maxBytes) else { return .failure(.oversized) }

        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { raw -> Int in
                let received = Darwin.read(descriptor, raw.baseAddress, raw.count)
                if received > 0, let base = raw.baseAddress {
                    data.append(base.assumingMemoryBound(to: UInt8.self), count: received)
                }
                return received
            }
            if count < 0 {
                if errno == EINTR { continue }
                return .failure(.unreadable)
            }
            if count == 0 { break }
            // Dosya `fstat` sonrasında büyüdüyse sınır yine geçerlidir.
            if data.count > maxBytes { return .failure(.oversized) }
        }
        return .data(data)
    }

    private static func boundedString(_ value: Any?) -> String? {
        guard let text = value as? String else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxFieldLength else { return nil }
        return trimmed
    }
}
