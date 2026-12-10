// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation

/// launchd dışındaki otomatik başlatma konumlarının türleri (Objective-See KnockKnock kapsamının bir alt kümesi).
public enum PersistenceLocationKind: String, Sendable, Equatable, Codable, CaseIterable {
    case cronJob
    case periodicScript
    case shellConfig
    case authorizationPlugin
    case directoryServicesPlugin
    case dockTilePlugin
    case spotlightImporter
    case browserExtension
}

/// Tarayıcı uzantısının ait olduğu tarayıcı ailesi. Beta/Dev/Canary kanalları `chrome`, Opera GX ise `opera` altında toplanır.
public enum PersistenceBrowser: String, Sendable, Equatable, Codable, CaseIterable {
    case chrome
    case chromium
    case brave
    case edge
    case vivaldi
    case arc
    case opera
    case firefox
    case safari
}

/// Tek bir kalıcılık öğesinin ham verisi. Karar (verdict) ya da kullanıcıya dönük metin içermez.
public struct PersistenceLocationItem: Identifiable, Sendable, Equatable, Codable {
    public let id: String
    public let kind: PersistenceLocationKind
    /// Dosya/paket adı, uzantının bildirdiği ad ya da cron komutunun program adı.
    public var name: String
    /// Öğenin diskte tanımlandığı yol (betik, paket, uzantı klasörü ya da crontab dosyası).
    public let path: String
    /// İmza denetimine değer yürütülebilir hedef: paketin ana ikilisi ya da cron komutunun mutlak program yolu.
    public var programPath: String?
    /// Öğeyi barındıran uygulama paketi (Dock Tile eklentisi, Safari uzantısı).
    public var hostPath: String?
    /// Paket kimliği ya da tarayıcı uzantısı kimliği.
    public var identifier: String?
    public var version: String?
    /// Cron komut satırı (zamanlama alanları hariç).
    public var command: String?
    /// Cron zamanlaması: beş alan ya da `@reboot` benzeri özel ad.
    public var schedule: String?
    /// Sistem crontab dosyasındaki kullanıcı alanı.
    public var user: String?
    public var browser: PersistenceBrowser?
    /// Tarayıcı profil klasörünün adı.
    public var profile: String?
    public var byteSize: Int64?
    public var modificationDate: Date?
    /// Dosyada herhangi bir çalıştırma biti var mı (`periodic` yalnızca çalıştırılabilir betikleri yürütür).
    public var isExecutable: Bool?
    /// Tarayıcının kendi kaydına göre etkin mi; bilinmiyorsa `nil` (Chromium ve Safari için okunmaz).
    public var isEnabled: Bool?
    /// `/etc` ya da `/Library` altındaki sistem geneli öğe mi (aksi halde kullanıcıya özel).
    public var isSystemScope: Bool
    /// Bu öğeyi yükleyecek sistem bileşeni bu sistemde var mı (`periodic`, `dspluginhelperd`). Yoksa öğe etkisizdir.
    public var isActiveMechanism: Bool
    /// Öğenin kendisi sembolik bağ ise çözülmüş hedef.
    public var resolvedPath: String?
    /// Çözülmüş hedef taranan kökün dışında mı (sembolik bağ ya da `..` ile).
    public var leavesScannedRoot: Bool

    public init(
        kind: PersistenceLocationKind,
        name: String,
        path: String,
        isSystemScope: Bool,
        discriminator: String? = nil
    ) {
        self.id = [kind.rawValue, path, discriminator].compactMap { $0 }.joined(separator: "|")
        self.kind = kind
        self.name = name
        self.path = path
        self.isSystemScope = isSystemScope
        self.isActiveMechanism = true
        self.leavesScannedRoot = false
    }
}

public enum PersistenceLocationState: String, Sendable, Equatable, Codable {
    case scanned
    case missing
    /// Açılamadı, okunamadı, ayrıştırılamadı ya da boyut sınırını aştı.
    case unreadable
    /// İzin istemi tetiklememek için bilerek okunmadı.
    case skipped
}

/// Taranan her konumun (dizin, dosya ya da sistem aracı) durumu.
public struct PersistenceLocationStatus: Sendable, Equatable, Codable {
    public let kind: PersistenceLocationKind
    public let path: String
    public let state: PersistenceLocationState
    /// Dizin girdi sınırı aşıldığı için liste kesildi.
    public let isTruncated: Bool

    public init(kind: PersistenceLocationKind, path: String, state: PersistenceLocationState, isTruncated: Bool = false) {
        self.kind = kind
        self.path = path
        self.state = state
        self.isTruncated = isTruncated
    }
}

public struct PersistenceLocationScan: Sendable, Equatable, Codable {
    public let items: [PersistenceLocationItem]
    public let locations: [PersistenceLocationStatus]
    public let wasCancelled: Bool

    public init(items: [PersistenceLocationItem], locations: [PersistenceLocationStatus], wasCancelled: Bool = false) {
        self.items = items
        self.locations = locations
        self.wasCancelled = wasCancelled
    }
}

/// Taramanın dokunduğu bütün dosya sistemi kökleri. Testler geçici dizinleri buradan verir;
/// `crontab` ve `pluginkit` araçları da `systemRoot` altından çözülür.
public struct PersistenceLocationRoots: Sendable, Equatable {
    public var homeDirectory: URL
    public var systemRoot: URL
    public var applicationDirectories: [URL]
    public var userName: String

    public init(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        systemRoot: URL = URL(fileURLWithPath: "/", isDirectory: true),
        applicationDirectories: [URL]? = nil,
        userName: String = NSUserName()
    ) {
        self.homeDirectory = homeDirectory
        self.systemRoot = systemRoot
        self.applicationDirectories = applicationDirectories ?? [
            systemRoot.appendingPathComponent("Applications", isDirectory: true),
            homeDirectory.appendingPathComponent("Applications", isDirectory: true),
        ]
        self.userName = userName
    }
}

public struct CrontabEntry: Sendable, Equatable {
    public let lineNumber: Int
    public let schedule: String
    public let user: String?
    public let command: String

    public init(lineNumber: Int, schedule: String, user: String? = nil, command: String) {
        self.lineNumber = lineNumber
        self.schedule = schedule
        self.user = user
        self.command = command
    }
}

public struct PluginKitEntry: Sendable, Equatable {
    public let identifier: String
    public let version: String?
    public let path: String
    public let parentBundle: String?
    public let displayName: String?

    public init(identifier: String, version: String?, path: String, parentBundle: String?, displayName: String?) {
        self.identifier = identifier
        self.version = version
        self.path = path
        self.parentBundle = parentBundle
        self.displayName = displayName
    }
}

/// Salt-okunur kalıcılık konumu sayımı. Hiçbir dosyayı değiştirmez, ağa çıkmaz ve yetki yükseltmez.
public enum PersistenceLocations {
    static let maxDirectoryEntries = 2000
    static let maxParsedFileBytes = 4 * 1024 * 1024
    static let maxCronEntries = 1000
    static let maxBrowserProfiles = 64
    static let maxExtensionVersions = 8
    static let toolTimeoutSeconds: TimeInterval = 5
    static let maxToolOutputBytes = 1024 * 1024

    /// - Parameter allowProtectedAppData: Chromium ve Firefox profil klasörleri güncel macOS'ta TCC
    ///   (`kTCCServiceSystemPolicyAppDataDetailed`) korumasındadır ve okunmaları izin istemi açabilir. Yalnızca
    ///   erişim zaten verilmişse (ör. Tam Disk Erişimi) `true` geçilmelidir; `false` iken bu konumlar `skipped` bildirilir.
    public static func scan(
        roots: PersistenceLocationRoots = PersistenceLocationRoots(),
        kinds: Set<PersistenceLocationKind> = Set(PersistenceLocationKind.allCases),
        allowProtectedAppData: Bool = false,
        cancellation: ScanCancellationToken? = nil
    ) -> PersistenceLocationScan {
        var collector = Collector()
        for kind in PersistenceLocationKind.allCases where kinds.contains(kind) {
            if cancellation?.isCancelled == true { break }
            switch kind {
            case .cronJob:
                scanCronJobs(roots: roots, cancellation: cancellation, into: &collector)
            case .periodicScript:
                scanPeriodicScripts(roots: roots, into: &collector)
            case .shellConfig:
                scanShellConfigs(roots: roots, into: &collector)
            case .authorizationPlugin:
                scanBundleDirectory(
                    roots.systemRoot.appendingPathComponent("Library/Security/SecurityAgentPlugins", isDirectory: true),
                    kind: kind, pathExtension: "bundle", isSystemScope: true, into: &collector
                )
            case .directoryServicesPlugin:
                // Eski DirectoryService eklentilerini yalnızca `dspluginhelperd` yükler; güncel macOS'ta bu yardımcı yoktur.
                scanBundleDirectory(
                    roots.systemRoot.appendingPathComponent("Library/DirectoryServices/PlugIns", isDirectory: true),
                    kind: kind, pathExtension: "dsplug", isSystemScope: true,
                    isActiveMechanism: fileFacts(roots.systemRoot.appendingPathComponent("usr/libexec/dspluginhelperd"))?.isRegularFile == true,
                    into: &collector
                )
            case .dockTilePlugin:
                scanDockTilePlugins(roots: roots, cancellation: cancellation, into: &collector)
            case .spotlightImporter:
                scanBundleDirectory(
                    roots.systemRoot.appendingPathComponent("Library/Spotlight", isDirectory: true),
                    kind: kind, pathExtension: "mdimporter", isSystemScope: true, into: &collector
                )
                scanBundleDirectory(
                    roots.homeDirectory.appendingPathComponent("Library/Spotlight", isDirectory: true),
                    kind: kind, pathExtension: "mdimporter", isSystemScope: false, into: &collector
                )
            case .browserExtension:
                scanBrowserExtensions(
                    roots: roots, allowProtectedAppData: allowProtectedAppData, cancellation: cancellation, into: &collector
                )
            }
        }
        return PersistenceLocationScan(
            items: collector.items,
            locations: collector.locations,
            wasCancelled: cancellation?.isCancelled == true
        )
    }

    // MARK: - Cron

    private static let cronSpecialSchedules: Set<String> = [
        "@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly",
    ]

    /// Crontab metnini saf olarak ayrıştırır: yorumlar, boş satırlar, ortam atamaları ve bozuk satırlar atlanır.
    /// `hasUserField`, `/etc/crontab` biçimindeki ek kullanıcı alanını belirtir.
    public static func parseCrontab(_ text: String, hasUserField: Bool = false) -> [CrontabEntry] {
        var entries: [CrontabEntry] = []
        let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        for (index, line) in lines.enumerated() {
            if entries.count >= maxCronEntries { break }
            var rest = line
            // Bir iş satırı yalnızca rakam, `*` ya da `@` ile başlar; diğer her şey yorum, atama ya da çöptür.
            guard let first = line.drop(while: isBlank).first,
                  ("0"..."9").contains(first) || first == "*" || first == "@" else { continue }

            let schedule: String
            if first == "@" {
                guard let special = takeField(&rest), cronSpecialSchedules.contains(special.lowercased()) else { continue }
                schedule = String(special)
            } else {
                var fields: [Substring] = []
                while fields.count < 5, let field = takeField(&rest) { fields.append(field) }
                guard fields.count == 5,
                      fields.allSatisfy({ $0.allSatisfy(isCronFieldCharacter) }),
                      fields.prefix(3).allSatisfy({ !$0.contains(where: \.isLetter) }) else { continue }
                schedule = fields.joined(separator: " ")
            }

            var user: String?
            if hasUserField {
                guard let field = takeField(&rest) else { continue }
                user = String(field)
            }
            let command = rest.trimmingCharacters(in: .whitespaces)
            guard !command.isEmpty else { continue }
            entries.append(CrontabEntry(lineNumber: index + 1, schedule: schedule, user: user, command: command))
        }
        return entries
    }

    /// Cron komutunun ilk sözcüğü (macOS'a özgü `@AppleNotOnBattery` öneki ve tırnaklar ayıklanır).
    static func cronProgramToken(_ command: String) -> String? {
        var rest = Substring(command)
        let batteryPrefix = "@AppleNotOnBattery"
        if rest.hasPrefix(batteryPrefix) {
            rest = rest.dropFirst(batteryPrefix.count).drop(while: isBlank)
        }
        guard let first = rest.first else { return nil }
        if first == "\"" || first == "'" {
            let body = rest.dropFirst()
            guard let end = body.firstIndex(of: first) else { return nil }
            return String(body[..<end])
        }
        let token = rest.prefix { !$0.isWhitespace && !";|&<>()".contains($0) }
        return token.isEmpty ? nil : String(token)
    }

    private static func isBlank(_ character: Character) -> Bool {
        character == " " || character == "\t"
    }

    private static func isCronFieldCharacter(_ character: Character) -> Bool {
        character.isASCII && (character.isLetter || character.isNumber || "*/,-".contains(character))
    }

    private static func takeField(_ rest: inout Substring) -> Substring? {
        rest = rest.drop(while: isBlank)
        let field = rest.prefix { !isBlank($0) }
        guard !field.isEmpty else { return nil }
        rest = rest[field.endIndex...]
        return field
    }

    private static func scanCronJobs(
        roots: PersistenceLocationRoots,
        cancellation: ScanCancellationToken?,
        into collector: inout Collector
    ) {
        // Kullanıcı crontab dosyası yalnızca root tarafından okunabilir; içerik setuid `crontab -l` ile alınır.
        let tabURL = roots.systemRoot.appendingPathComponent("usr/lib/cron/tabs", isDirectory: true)
            .appendingPathComponent(roots.userName)
        let toolPath = roots.systemRoot.appendingPathComponent("usr/bin/crontab").path
        if FileManager.default.isExecutableFile(atPath: toolPath) {
            let result = ForensicScanner.runTool(
                toolPath,
                args: ["-l"],
                timeoutSeconds: toolTimeoutSeconds,
                maxOutputBytes: maxToolOutputBytes,
                cancellation: cancellation
            )
            if result.exitCode == 0 {
                collector.note(.cronJob, tabURL, .scanned)
                appendCronItems(parseCrontab(result.output), tabURL: tabURL, isSystemScope: false, roots: roots, into: &collector)
            } else if result.output.contains("no crontab for") {
                collector.note(.cronJob, tabURL, .scanned)
            } else {
                collector.note(.cronJob, tabURL, .unreadable)
            }
        } else {
            collector.note(.cronJob, tabURL, .missing)
        }

        let systemTabURL = roots.systemRoot.appendingPathComponent("etc/crontab")
        switch readBounded(systemTabURL) {
        case .data(let data):
            collector.note(.cronJob, systemTabURL, .scanned)
            let entries = parseCrontab(String(decoding: data, as: UTF8.self), hasUserField: true)
            appendCronItems(entries, tabURL: systemTabURL, isSystemScope: true, roots: roots, into: &collector)
        case .missing:
            collector.note(.cronJob, systemTabURL, .missing)
        case .unreadable, .oversized:
            collector.note(.cronJob, systemTabURL, .unreadable)
        }
    }

    private static func appendCronItems(
        _ entries: [CrontabEntry],
        tabURL: URL,
        isSystemScope: Bool,
        roots: PersistenceLocationRoots,
        into collector: inout Collector
    ) {
        for entry in entries {
            let token = cronProgramToken(entry.command)
            var programPath: String?
            if let token, token.hasPrefix("/") {
                programPath = token
            } else if let token, token.hasPrefix("~/") {
                programPath = roots.homeDirectory.appendingPathComponent(String(token.dropFirst(2))).path
            }
            var item = PersistenceLocationItem(
                kind: .cronJob,
                name: token.map { ($0 as NSString).lastPathComponent } ?? entry.command,
                path: tabURL.path,
                isSystemScope: isSystemScope,
                discriminator: String(entry.lineNumber)
            )
            item.programPath = programPath
            item.command = entry.command
            item.schedule = entry.schedule
            item.user = entry.user
            collector.items.append(item)
        }
    }

    // MARK: - Periodic betikleri

    private static func scanPeriodicScripts(roots: PersistenceLocationRoots, into collector: inout Collector) {
        let etc = roots.systemRoot.appendingPathComponent("etc", isDirectory: true)
        // `periodic` aracı güncel macOS'tan kaldırıldı; araç yoksa bu betikleri hiçbir şey çalıştırmaz.
        let hasRunner = fileFacts(roots.systemRoot.appendingPathComponent("usr/sbin/periodic"))?.isRegularFile == true

        for period in ["daily", "weekly", "monthly"] {
            let directory = etc.appendingPathComponent("periodic/\(period)", isDirectory: true)
            guard let entries = list(directory, kind: .periodicScript, into: &collector) else { continue }
            // `periodic` dizini `*` ile genişletir; nokta ile başlayan dosyalar hiç çalıştırılmaz.
            for entry in entries where !entry.isHidden {
                if let item = fileItem(entry.url, kind: .periodicScript, root: directory, isSystemScope: true, isActiveMechanism: hasRunner) {
                    collector.items.append(item)
                }
            }
        }
        for name in ["daily.local", "weekly.local", "monthly.local", "periodic.conf", "periodic.conf.local"] {
            let url = etc.appendingPathComponent(name)
            if let item = fileItem(url, kind: .periodicScript, root: etc, isSystemScope: true, isActiveMechanism: hasRunner) {
                collector.items.append(item)
            }
        }
    }

    // MARK: - Kabuk başlangıç dosyaları

    private static let userShellConfigNames = [
        ".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
        ".bash_profile", ".bash_login", ".profile", ".bashrc", ".bash_logout",
    ]
    private static let systemShellConfigNames = ["zshenv", "zprofile", "zshrc", "zlogin", "zlogout", "profile", "bashrc"]

    /// Gizlilik: kabuk dosyalarının içeriği hiç açılmaz; yalnızca `stat` bilgisi (yol, boyut, değişiklik tarihi) döner.
    private static func scanShellConfigs(roots: PersistenceLocationRoots, into collector: inout Collector) {
        for name in userShellConfigNames {
            let url = roots.homeDirectory.appendingPathComponent(name)
            if let item = fileItem(url, kind: .shellConfig, root: roots.homeDirectory, isSystemScope: false) {
                collector.items.append(item)
            }
        }
        let etc = roots.systemRoot.appendingPathComponent("etc", isDirectory: true)
        for name in systemShellConfigNames {
            if let item = fileItem(etc.appendingPathComponent(name), kind: .shellConfig, root: etc, isSystemScope: true) {
                collector.items.append(item)
            }
        }
        // `/etc/zshrc` ve `/etc/bashrc`, `/etc/zshrc_$TERM_PROGRAM` ile `/etc/bashrc_$TERM_PROGRAM` dosyalarını da yükler.
        guard let entries = list(etc, kind: .shellConfig, into: &collector) else { return }
        for entry in entries where entry.name.hasPrefix("zshrc_") || entry.name.hasPrefix("bashrc_") {
            if let item = fileItem(entry.url, kind: .shellConfig, root: etc, isSystemScope: true) {
                collector.items.append(item)
            }
        }
    }

    // MARK: - Paket eklentileri (yetkilendirme, Directory Services, Spotlight)

    private static func scanBundleDirectory(
        _ directory: URL,
        kind: PersistenceLocationKind,
        pathExtension: String,
        isSystemScope: Bool,
        isActiveMechanism: Bool = true,
        into collector: inout Collector
    ) {
        guard let entries = list(directory, kind: kind, into: &collector) else { return }
        for entry in entries where entry.url.pathExtension.lowercased() == pathExtension {
            guard fileFacts(entry.url)?.isDirectory == true else { continue }
            var item = bundleItem(entry.url, kind: kind, root: directory, isSystemScope: isSystemScope)
            item.isActiveMechanism = isActiveMechanism
            collector.items.append(item)
        }
    }

    /// Paket yolundan ham öğe üretir; `Info.plist` okunamaz ya da bozuksa kimlik alanları boş kalır.
    private static func bundleItem(
        _ bundleURL: URL,
        kind: PersistenceLocationKind,
        root: URL,
        isSystemScope: Bool
    ) -> PersistenceLocationItem {
        var item = PersistenceLocationItem(kind: kind, name: bundleURL.lastPathComponent, path: bundleURL.path, isSystemScope: isSystemScope)
        let info = propertyList(at: bundleURL.appendingPathComponent("Contents/Info.plist"))
        item.identifier = info?["CFBundleIdentifier"] as? String
        item.version = info?["CFBundleShortVersionString"] as? String
        // `CFBundleExecutable` yalın bir dosya adıdır; yol ayırıcı içeren değerler paketin dışını gösterebilir.
        if let executable = info?["CFBundleExecutable"] as? String, !executable.isEmpty, !executable.contains("/") {
            let executableURL = bundleURL.appendingPathComponent("Contents/MacOS", isDirectory: true).appendingPathComponent(executable)
            if fileFacts(executableURL)?.isRegularFile == true {
                item.programPath = executableURL.path
            }
        }
        if fileFacts(bundleURL)?.isSymlink == true {
            item.resolvedPath = bundleURL.resolvingSymlinksInPath().path
            item.leavesScannedRoot = !isInside(bundleURL, root: root)
        }
        return item
    }

    // MARK: - Dock Tile eklentileri

    private static func scanDockTilePlugins(
        roots: PersistenceLocationRoots,
        cancellation: ScanCancellationToken?,
        into collector: inout Collector
    ) {
        for directory in roots.applicationDirectories {
            let entries: [DirectoryEntries.Entry]
            var isTruncated: Bool
            switch boundedList(directory) {
            case .missing:
                collector.note(.dockTilePlugin, directory, .missing)
                continue
            case .unreadable:
                collector.note(.dockTilePlugin, directory, .unreadable)
                continue
            case .listed(let listed, let isListingTruncated):
                entries = listed
                isTruncated = isListingTruncated
            }

            // Bir düzey alt klasör de gezilir (ör. `Utilities` ya da üretici klasörleri); sembolik bağlı klasörler izlenmez.
            // Alt klasörlerin toplam girdi sayısı da sınırlıdır.
            var nestedBudget = maxDirectoryEntries
            var apps: [URL] = []
            for entry in entries {
                if entry.url.pathExtension.lowercased() == "app" {
                    apps.append(entry.url)
                } else if entry.kind == .directory, !entry.isHidden {
                    guard nestedBudget > 0 else {
                        isTruncated = true
                        continue
                    }
                    guard case .listed(let nested, let isNestedTruncated) = boundedList(entry.url, limit: nestedBudget) else { continue }
                    nestedBudget -= nested.count
                    isTruncated = isTruncated || isNestedTruncated
                    apps += nested.map(\.url).filter { $0.pathExtension.lowercased() == "app" }
                }
            }
            collector.note(.dockTilePlugin, directory, .scanned, isTruncated: isTruncated)

            let isSystemScope = !isInside(directory, root: roots.homeDirectory)
            for app in apps {
                if cancellation?.isCancelled == true { return }
                appendDockTilePlugin(ofApp: app, in: directory, isSystemScope: isSystemScope, into: &collector)
            }
        }
    }

    private static func appendDockTilePlugin(
        ofApp appURL: URL,
        in directory: URL,
        isSystemScope: Bool,
        into collector: inout Collector
    ) {
        let infoURL = appURL.appendingPathComponent("Contents/Info.plist")
        let read = readBounded(infoURL)
        if case .unreadable = read {
            collector.note(.dockTilePlugin, infoURL, .unreadable)
        }
        guard case .data(let data) = read,
              let info = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let declared = info["NSDockTilePlugIn"] as? String, !declared.isEmpty else { return }

        let plugInsURL = appURL.appendingPathComponent("Contents/PlugIns", isDirectory: true)
        let pluginURL = plugInsURL.appendingPathComponent(declared).standardizedFileURL
        var item = bundleItem(pluginURL, kind: .dockTilePlugin, root: plugInsURL, isSystemScope: isSystemScope)
        item.hostPath = appURL.path
        // Bildirilen göreli yol `..` ile paketin dışını gösterebilir; uygulamanın kendisi de dışarıya bağ olabilir.
        if !isInside(pluginURL, root: plugInsURL) || !isInside(pluginURL, root: directory) {
            item.leavesScannedRoot = true
        }
        collector.items.append(item)
    }

    // MARK: - Tarayıcı uzantıları

    /// `~/Library/Application Support` altındaki Chromium kullanıcı verisi kökleri.
    private static let chromiumUserDataDirectories: [(browser: PersistenceBrowser, path: String)] = [
        (.chrome, "Google/Chrome"),
        (.chrome, "Google/Chrome Beta"),
        (.chrome, "Google/Chrome Dev"),
        (.chrome, "Google/Chrome Canary"),
        (.chromium, "Chromium"),
        (.brave, "BraveSoftware/Brave-Browser"),
        (.edge, "Microsoft Edge"),
        (.vivaldi, "Vivaldi"),
        (.arc, "Arc/User Data"),
        (.opera, "com.operasoftware.Opera"),
        (.opera, "com.operasoftware.OperaGX"),
    ]

    private static let safariExtensionPoints = ["com.apple.Safari.extension", "com.apple.Safari.web-extension"]

    private static func scanBrowserExtensions(
        roots: PersistenceLocationRoots,
        allowProtectedAppData: Bool,
        cancellation: ScanCancellationToken?,
        into collector: inout Collector
    ) {
        let support = roots.homeDirectory.appendingPathComponent("Library/Application Support", isDirectory: true)
        let firefoxProfiles = support.appendingPathComponent("Firefox/Profiles", isDirectory: true)

        if allowProtectedAppData {
            for (browser, path) in chromiumUserDataDirectories {
                if cancellation?.isCancelled == true { return }
                scanChromiumUserData(support.appendingPathComponent(path, isDirectory: true), browser: browser, into: &collector)
            }
            scanFirefoxProfiles(firefoxProfiles, into: &collector)
        } else {
            // `stat` izin istemi açmaz; dizini listelemek ya da dosya açmak açabilir. Bu yüzden yalnızca varlık bildirilir.
            let protectedRoots = chromiumUserDataDirectories.map { support.appendingPathComponent($0.path, isDirectory: true) } + [firefoxProfiles]
            for url in protectedRoots {
                collector.note(.browserExtension, url, fileFacts(url) == nil ? .missing : .skipped)
            }
        }
        if cancellation?.isCancelled == true { return }
        scanSafariExtensions(roots: roots, cancellation: cancellation, into: &collector)
    }

    private static func scanChromiumUserData(_ userData: URL, browser: PersistenceBrowser, into collector: inout Collector) {
        let entries: [DirectoryEntries.Entry]
        let isListingTruncated: Bool
        switch boundedList(userData) {
        case .missing:
            collector.note(.browserExtension, userData, .missing)
            return
        case .unreadable:
            collector.note(.browserExtension, userData, .unreadable)
            return
        case .listed(let listed, let isTruncated):
            entries = listed
            isListingTruncated = isTruncated
        }
        // Opera profili doğrudan kökte tutar; diğerleri `Default`, `Profile N` gibi alt klasörler kullanır.
        var candidates: [(name: String?, url: URL)] = [(nil, userData)]
        candidates += entries.filter { $0.kind == .directory }.map { ($0.name, $0.url) }
        let profiles = candidates
            .map { (name: $0.name, extensionsURL: $0.url.appendingPathComponent("Extensions", isDirectory: true)) }
            .filter { fileFacts($0.extensionsURL)?.isDirectory == true }
        collector.note(
            .browserExtension, userData, .scanned,
            isTruncated: isListingTruncated || profiles.count > maxBrowserProfiles
        )

        for profile in profiles.prefix(maxBrowserProfiles) {
            guard let identifiers = list(profile.extensionsURL, kind: .browserExtension, into: &collector) else { continue }
            for identifier in identifiers where isChromiumExtensionIdentifier(identifier.name) {
                appendChromiumExtension(identifier, userData: userData, browser: browser, profile: profile.name, into: &collector)
            }
        }
    }

    /// Chromium uzantı kimliği: `a`–`p` harflerinden oluşan 32 karakter.
    static func isChromiumExtensionIdentifier(_ name: String) -> Bool {
        name.utf8.count == 32 && name.utf8.allSatisfy { (UInt8(ascii: "a")...UInt8(ascii: "p")).contains($0) }
    }

    private static func appendChromiumExtension(
        _ identifier: DirectoryEntries.Entry,
        userData: URL,
        browser: PersistenceBrowser,
        profile: String?,
        into collector: inout Collector
    ) {
        // Kimlik klasörü (ya da `Extensions`) sembolik bağ olabilir; izlenir ama öğede belirtilir.
        let leavesRoot = !isInside(identifier.url, root: userData)
        guard case .listed(let versions, _) = boundedList(identifier.url, limit: maxExtensionVersions) else { return }
        for versionEntry in versions where versionEntry.kind == .directory {
            let read = readBounded(versionEntry.url.appendingPathComponent("manifest.json"))
            if case .missing = read { continue }
            var manifest: [String: Any]?
            if case .data(let data) = read {
                manifest = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            }
            var name = manifest?["name"] as? String ?? identifier.name
            if let localized = chromiumLocalizedMessage(name, manifest: manifest, versionURL: versionEntry.url) {
                name = localized
            }
            var item = PersistenceLocationItem(kind: .browserExtension, name: name, path: versionEntry.url.path, isSystemScope: false)
            item.identifier = identifier.name
            // Sürüm klasörü `1.2.3_0` biçimindedir; manifest okunamazsa sürüm buradan alınır.
            item.version = manifest?["version"] as? String
                ?? versionEntry.name.split(separator: "_").first.map(String.init)
            item.browser = browser
            item.profile = profile
            if identifier.kind == .symlink {
                item.resolvedPath = identifier.url.resolvingSymlinksInPath().path
            }
            item.leavesScannedRoot = leavesRoot
            collector.items.append(item)
        }
    }

    /// `__MSG_anahtar__` biçimindeki adı uzantının varsayılan dil dosyasından çözer.
    private static func chromiumLocalizedMessage(_ name: String, manifest: [String: Any]?, versionURL: URL) -> String? {
        guard name.hasPrefix("__MSG_"), name.hasSuffix("__"), name.count > 8,
              let locale = manifest?["default_locale"] as? String,
              !locale.isEmpty, !locale.contains("/"), locale != ".." else { return nil }
        let key = name.dropFirst(6).dropLast(2).lowercased()
        let messagesURL = versionURL.appendingPathComponent("_locales/\(locale)/messages.json")
        guard case .data(let data) = readBounded(messagesURL),
              let messages = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let entry = messages.first(where: { $0.key.lowercased() == key })?.value as? [String: Any],
              let message = entry["message"] as? String, !message.isEmpty else { return nil }
        return message
    }

    private static func scanFirefoxProfiles(_ profilesURL: URL, into collector: inout Collector) {
        guard let profiles = list(profilesURL, kind: .browserExtension, into: &collector) else { return }
        for profile in profiles.filter({ $0.kind == .directory }).prefix(maxBrowserProfiles) {
            let registryURL = profile.url.appendingPathComponent("extensions.json")
            let read = readBounded(registryURL)
            if case .missing = read { continue }
            guard case .data(let data) = read,
                  let registry = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let addons = registry["addons"] as? [Any] else {
                collector.note(.browserExtension, registryURL, .unreadable)
                continue
            }
            collector.note(.browserExtension, registryURL, .scanned, isTruncated: addons.count > maxDirectoryEntries)

            for case let addon as [String: Any] in addons.prefix(maxDirectoryEntries) {
                // Firefox ile gelen yerleşik/sistem eklentileri (`app-builtin`, `app-system-*`) kullanıcı kalıcılığı değildir.
                guard let identifier = addon["id"] as? String, !identifier.isEmpty,
                      addon["type"] as? String == "extension",
                      let location = addon["location"] as? String,
                      !location.hasPrefix("app-builtin"), !location.hasPrefix("app-system") else { continue }
                let candidates: [String?] = [
                    addon["path"] as? String,
                    profile.url.appendingPathComponent("extensions/\(identifier).xpi").path,
                    profile.url.appendingPathComponent("extensions/\(identifier)").path,
                ]
                guard let path = candidates.compactMap({ $0 }).first(where: { fileFacts(URL(fileURLWithPath: $0)) != nil }) else { continue }

                let defaultLocale = addon["defaultLocale"] as? [String: Any]
                var item = PersistenceLocationItem(
                    kind: .browserExtension,
                    name: defaultLocale?["name"] as? String ?? identifier,
                    path: path,
                    isSystemScope: false
                )
                item.identifier = identifier
                item.version = addon["version"] as? String
                item.browser = .firefox
                item.profile = profile.name
                item.isEnabled = addon["active"] as? Bool
                item.leavesScannedRoot = !isInside(URL(fileURLWithPath: path), root: profile.url)
                collector.items.append(item)
            }
        }
    }

    /// Safari'nin etkin/devre dışı durumu TCC korumalı kapsayıcısında durur; bu yüzden yalnızca PlugInKit kaydı sorgulanır.
    private static func scanSafariExtensions(
        roots: PersistenceLocationRoots,
        cancellation: ScanCancellationToken?,
        into collector: inout Collector
    ) {
        let toolURL = roots.systemRoot.appendingPathComponent("usr/bin/pluginkit")
        guard FileManager.default.isExecutableFile(atPath: toolURL.path) else {
            collector.note(.browserExtension, toolURL, .missing)
            return
        }
        var state = PersistenceLocationState.scanned
        var seenPaths: Set<String> = []
        for point in safariExtensionPoints {
            let result = ForensicScanner.runTool(
                toolURL.path,
                args: ["-m", "-vv", "-p", point],
                timeoutSeconds: toolTimeoutSeconds,
                maxOutputBytes: maxToolOutputBytes,
                cancellation: cancellation
            )
            guard result.exitCode == 0 else {
                state = .unreadable
                continue
            }
            for entry in parsePluginKitOutput(result.output) where seenPaths.insert(entry.path).inserted {
                let appexURL = URL(fileURLWithPath: entry.path)
                var item = bundleItem(
                    appexURL,
                    kind: .browserExtension,
                    root: appexURL.deletingLastPathComponent(),
                    isSystemScope: !isInside(appexURL, root: roots.homeDirectory)
                )
                item.name = entry.displayName ?? appexURL.lastPathComponent
                item.identifier = entry.identifier
                item.version = entry.version ?? item.version
                item.hostPath = entry.parentBundle
                item.browser = .safari
                collector.items.append(item)
            }
        }
        collector.note(.browserExtension, toolURL, state)
    }

    /// `pluginkit -m -vv` çıktısını saf olarak ayrıştırır. Başlık satırı `kimlik(sürüm)`, ayrıntılar `Anahtar = Değer` biçimindedir.
    public static func parsePluginKitOutput(_ text: String) -> [PluginKitEntry] {
        var entries: [PluginKitEntry] = []
        var header: (identifier: String, version: String?)?
        var fields: [String: String] = [:]

        func flush() {
            if let header, let path = fields["Path"], !path.isEmpty {
                entries.append(PluginKitEntry(
                    identifier: header.identifier,
                    version: header.version,
                    path: path,
                    parentBundle: fields["Parent Bundle"],
                    displayName: fields["Display Name"]
                ))
            }
            header = nil
            fields = [:]
        }

        for line in text.split(whereSeparator: \.isNewline) {
            if entries.count >= maxDirectoryEntries { break }
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if let separator = trimmed.range(of: " = "), header != nil {
                let key = trimmed[..<separator.lowerBound].trimmingCharacters(in: .whitespaces)
                fields[key] = trimmed[separator.upperBound...].trimmingCharacters(in: .whitespaces)
                continue
            }
            flush()
            // Baştaki `+`, `-`, `!`, `?` kullanıcı seçimini gösterir; `(no matches)` gibi özet satırları başlık değildir.
            let candidate = trimmed.drop { "+-!?".contains($0) || $0 == " " }
            guard !candidate.hasPrefix("("), !candidate.contains(" ") else { continue }
            if let open = candidate.lastIndex(of: "("), candidate.hasSuffix(")"), open > candidate.startIndex {
                let version = candidate[candidate.index(after: open)...].dropLast()
                header = (String(candidate[..<open]), version.isEmpty ? nil : String(version))
            } else if !candidate.isEmpty {
                header = (String(candidate), nil)
            }
        }
        flush()
        return entries
    }

    // MARK: - Sınırlı dosya sistemi yardımcıları

    private struct Collector {
        var items: [PersistenceLocationItem] = []
        var locations: [PersistenceLocationStatus] = []

        mutating func note(_ kind: PersistenceLocationKind, _ url: URL, _ state: PersistenceLocationState, isTruncated: Bool = false) {
            locations.append(PersistenceLocationStatus(kind: kind, path: url.path, state: state, isTruncated: isTruncated))
        }
    }

    struct FileFacts: Equatable {
        /// Yolun kendisi sembolik bağ mı (`lstat`); diğer alanlar bağın hedefini anlatır (`stat`).
        let isSymlink: Bool
        let isRegularFile: Bool
        let isDirectory: Bool
        let byteSize: Int64
        let modificationDate: Date
        let isExecutable: Bool
    }

    /// Yalnızca `lstat`/`stat` kullanır; dosya içeriğini açmaz. Yol yoksa ya da hedefi kopuksa `nil` döner.
    static func fileFacts(_ url: URL) -> FileFacts? {
        var link = stat()
        var target = stat()
        guard lstat(url.path, &link) == 0, stat(url.path, &target) == 0 else { return nil }
        let format = target.st_mode & S_IFMT
        return FileFacts(
            isSymlink: link.st_mode & S_IFMT == S_IFLNK,
            isRegularFile: format == S_IFREG,
            isDirectory: format == S_IFDIR,
            byteSize: Int64(target.st_size),
            modificationDate: Date(
                timeIntervalSince1970: TimeInterval(target.st_mtimespec.tv_sec) + TimeInterval(target.st_mtimespec.tv_nsec) / 1_000_000_000
            ),
            isExecutable: target.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH) != 0
        )
    }

    /// İçeriği okunmayan betik/yapılandırma dosyaları için `stat` tabanlı öğe; hedef normal dosya değilse `nil`.
    private static func fileItem(
        _ url: URL,
        kind: PersistenceLocationKind,
        root: URL,
        isSystemScope: Bool,
        isActiveMechanism: Bool = true
    ) -> PersistenceLocationItem? {
        guard let facts = fileFacts(url), facts.isRegularFile else { return nil }
        var item = PersistenceLocationItem(kind: kind, name: url.lastPathComponent, path: url.path, isSystemScope: isSystemScope)
        item.byteSize = facts.byteSize
        item.modificationDate = facts.modificationDate
        item.isExecutable = facts.isExecutable
        item.isActiveMechanism = isActiveMechanism
        if facts.isSymlink {
            item.resolvedPath = url.resolvingSymlinksInPath().path
            item.leavesScannedRoot = !isInside(url, root: root)
        }
        return item
    }

    /// Sembolik bağlar çözüldükten sonra `url`, `root` dizininin içinde mi.
    static func isInside(_ url: URL, root: URL) -> Bool {
        let rootPath = root.resolvingSymlinksInPath().path
        return url.resolvingSymlinksInPath().path.hasPrefix(rootPath.hasSuffix("/") ? rootPath : rootPath + "/")
    }

    enum Listing: Equatable {
        case missing
        case unreadable
        case listed([DirectoryEntries.Entry], isTruncated: Bool)
    }

    /// En çok `limit` girdi okuyan `readdir` listesi; girdi türleri `lstat` ile belirlenir (sembolik bağlar izlenmez).
    static func boundedList(_ directory: URL, limit: Int = maxDirectoryEntries) -> Listing {
        guard let handle = opendir(directory.path) else {
            let code = errno
            return code == ENOENT || code == ENOTDIR ? .missing : .unreadable
        }
        defer { closedir(handle) }

        var entries: [DirectoryEntries.Entry] = []
        var isTruncated = false
        while let pointer = readdir(handle) {
            let name = withUnsafePointer(to: &pointer.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { String(cString: $0) }
            }
            if name == "." || name == ".." || name.isEmpty { continue }
            if entries.count >= limit {
                isTruncated = true
                break
            }
            let url = directory.appendingPathComponent(name)
            var info = stat()
            let kind: DirectoryEntries.EntryKind
            if lstat(url.path, &info) == 0 {
                switch info.st_mode & S_IFMT {
                case S_IFREG: kind = .regularFile
                case S_IFDIR: kind = .directory
                case S_IFLNK: kind = .symlink
                default: kind = .other
                }
            } else {
                kind = .other
            }
            entries.append(DirectoryEntries.Entry(name: name, url: url, kind: kind))
        }
        return .listed(entries.sorted { $0.name < $1.name }, isTruncated: isTruncated)
    }

    /// Dizini listeler ve durumunu kaydeder; listelenemiyorsa `nil` döner.
    private static func list(
        _ directory: URL,
        kind: PersistenceLocationKind,
        into collector: inout Collector
    ) -> [DirectoryEntries.Entry]? {
        switch boundedList(directory) {
        case .missing:
            collector.note(kind, directory, .missing)
            return nil
        case .unreadable:
            collector.note(kind, directory, .unreadable)
            return nil
        case .listed(let entries, let isTruncated):
            collector.note(kind, directory, .scanned, isTruncated: isTruncated)
            return entries
        }
    }

    enum BoundedRead: Equatable {
        case data(Data)
        case missing
        case unreadable
        case oversized
    }

    /// Yalnızca normal dosyaları ve en çok `limit` baytı okur; FIFO gibi engelleyen girdilerde takılmamak için `O_NONBLOCK` kullanır.
    static func readBounded(_ url: URL, limit: Int = maxParsedFileBytes) -> BoundedRead {
        let descriptor = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            let code = errno
            return code == ENOENT || code == ENOTDIR ? .missing : .unreadable
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return .unreadable }
        guard info.st_size <= Int64(limit) else { return .oversized }
        var data = Data()
        while data.count <= limit {
            // `read(upToCount:)` dosya sonunda `nil` döner; bu bir hata değildir.
            let chunk: Data?
            do {
                chunk = try handle.read(upToCount: limit + 1 - data.count)
            } catch {
                return .unreadable
            }
            guard let chunk, !chunk.isEmpty else { break }
            data.append(chunk)
        }
        return data.count > limit ? .oversized : .data(data)
    }

    private static func propertyList(at url: URL) -> [String: Any]? {
        guard case .data(let data) = readBounded(url) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
    }
}
