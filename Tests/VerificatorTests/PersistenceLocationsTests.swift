// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Testing
@testable import VerificatorCore

@Suite("Persistence Locations Tests")
struct PersistenceLocationsTests {

    // MARK: - Geçici ağaç yardımcıları

    /// Her test kendi geçici `home` ve `system` kökünü kurar; gerçek kullanıcı verisine dokunulmaz.
    private struct Tree {
        let base: URL
        let home: URL
        let system: URL
        /// Tam saniyeye yuvarlanmış göreli tarih; `stat` ile birebir karşılaştırılabilir.
        let stamp = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 - 3600).rounded(.down))

        init() throws {
            base = FileManager.default.temporaryDirectory.appendingPathComponent("PersistenceLocations-\(UUID().uuidString)", isDirectory: true)
            home = base.appendingPathComponent("home", isDirectory: true)
            system = base.appendingPathComponent("system", isDirectory: true)
            try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: system, withIntermediateDirectories: true)
        }

        var roots: PersistenceLocationRoots {
            PersistenceLocationRoots(homeDirectory: home, systemRoot: system, userName: "tester")
        }

        func cleanup() {
            try? FileManager.default.removeItem(at: base)
        }

        @discardableResult
        func directory(_ url: URL) throws -> URL {
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            return url
        }

        @discardableResult
        func file(_ url: URL, _ contents: String = "", mode: Int = 0o644) throws -> URL {
            try write(Data(contents.utf8), to: url, mode: mode)
        }

        @discardableResult
        func write(_ data: Data, to url: URL, mode: Int = 0o644) throws -> URL {
            try directory(url.deletingLastPathComponent())
            try data.write(to: url)
            try FileManager.default.setAttributes([.posixPermissions: mode, .modificationDate: stamp], ofItemAtPath: url.path)
            return url
        }

        func json(_ object: [String: Any], to url: URL) throws {
            try write(JSONSerialization.data(withJSONObject: object), to: url)
        }

        /// `Contents/Info.plist` ve isteğe bağlı ana ikilisi olan en küçük paket.
        @discardableResult
        func bundle(_ url: URL, identifier: String, version: String = "1.0", executable: String? = "Main", extra: [String: Any] = [:]) throws -> URL {
            var info: [String: Any] = ["CFBundleIdentifier": identifier, "CFBundleShortVersionString": version]
            if let executable {
                info["CFBundleExecutable"] = executable
                try file(url.appendingPathComponent("Contents/MacOS/\(executable)"), "#!/bin/sh\n", mode: 0o755)
            }
            info.merge(extra) { _, new in new }
            try write(
                PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0),
                to: url.appendingPathComponent("Contents/Info.plist")
            )
            return url
        }

        /// `systemRoot/usr/bin` altına sahte bir sistem aracı (kabuk betiği) yerleştirir.
        func tool(_ name: String, script: String) throws {
            try file(system.appendingPathComponent("usr/bin/\(name)"), "#!/bin/sh\n\(script)\n", mode: 0o755)
        }
    }

    private func item(
        _ kind: PersistenceLocationKind,
        _ name: String,
        _ url: URL,
        system: Bool,
        discriminator: String? = nil,
        _ configure: (inout PersistenceLocationItem) -> Void = { _ in }
    ) -> PersistenceLocationItem {
        var item = PersistenceLocationItem(kind: kind, name: name, path: url.path, isSystemScope: system, discriminator: discriminator)
        configure(&item)
        return item
    }

    private func status(
        _ kind: PersistenceLocationKind,
        _ url: URL,
        _ state: PersistenceLocationState,
        truncated: Bool = false
    ) -> PersistenceLocationStatus {
        PersistenceLocationStatus(kind: kind, path: url.path, state: state, isTruncated: truncated)
    }

    // MARK: - Crontab ayrıştırıcısı

    @Test("Crontab parser keeps only job lines and handles specials, user field and malformed input")
    func crontabParser() {
        let text = [
            "# yorum satırı",
            "",
            "PATH=/usr/bin:/bin",
            "MAILTO = \"\"",
            "*/5 * * * * /usr/local/bin/sync --quiet",
            "\t0 3 * * 1-5\t/opt/tools/backup.sh >/dev/null 2>&1",
            "@reboot /opt/tools/agent",
            "@Daily echo hello",
            "@fortnightly /opt/tools/never",
            "30 4 1 jan,jul * /usr/bin/true",
            "1 2 3",
            "x 2 3 4 5 /usr/bin/false",
            "1 two 3 4 5 /usr/bin/false",
            "1 2 3 4 $ /usr/bin/false",
            "5 5 5 5 5",
            "@reboot",
            "   # girintili yorum",
        ].joined(separator: "\r\n")

        #expect(PersistenceLocations.parseCrontab(text) == [
            CrontabEntry(lineNumber: 5, schedule: "*/5 * * * *", command: "/usr/local/bin/sync --quiet"),
            CrontabEntry(lineNumber: 6, schedule: "0 3 * * 1-5", command: "/opt/tools/backup.sh >/dev/null 2>&1"),
            CrontabEntry(lineNumber: 7, schedule: "@reboot", command: "/opt/tools/agent"),
            CrontabEntry(lineNumber: 8, schedule: "@Daily", command: "echo hello"),
            CrontabEntry(lineNumber: 10, schedule: "30 4 1 jan,jul *", command: "/usr/bin/true"),
        ])

        let systemText = "SHELL=/bin/sh\n15 3 * * * root /usr/libexec/tool daily\n@hourly nobody /usr/bin/true\n15 3 * * * root\n"
        #expect(PersistenceLocations.parseCrontab(systemText, hasUserField: true) == [
            CrontabEntry(lineNumber: 2, schedule: "15 3 * * *", user: "root", command: "/usr/libexec/tool daily"),
            CrontabEntry(lineNumber: 3, schedule: "@hourly", user: "nobody", command: "/usr/bin/true"),
        ])

        #expect(PersistenceLocations.parseCrontab("").isEmpty)
        #expect(PersistenceLocations.parseCrontab("crontab: no crontab for tester\n").isEmpty)

        let flood = String(repeating: "* * * * * /usr/bin/true\n", count: PersistenceLocations.maxCronEntries + 50)
        #expect(PersistenceLocations.parseCrontab(flood).count == PersistenceLocations.maxCronEntries)
    }

    @Test("Cron program token strips quotes, the battery prefix and shell operators")
    func cronProgramToken() {
        #expect(PersistenceLocations.cronProgramToken("/usr/bin/true --flag") == "/usr/bin/true")
        #expect(PersistenceLocations.cronProgramToken("\"/opt/my tools/run\" now") == "/opt/my tools/run")
        #expect(PersistenceLocations.cronProgramToken("@AppleNotOnBattery /opt/tools/job") == "/opt/tools/job")
        #expect(PersistenceLocations.cronProgramToken("/opt/tools/a;/opt/tools/b") == "/opt/tools/a")
        #expect(PersistenceLocations.cronProgramToken("echo hi") == "echo")
        #expect(PersistenceLocations.cronProgramToken("'unterminated") == nil)
    }

    // MARK: - Cron taraması

    @Test("Cron scan reads the user crontab through the tool and the system crontab from disk")
    func cronScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        try tree.tool("crontab", script: """
        cat <<'EOF'
        # kullanıcı işleri
        MAILTO=""
        */10 * * * * ~/bin/refresh --all
        @reboot "/opt/sample tools/start" --daemon
        0 9 * * * echo ready
        EOF
        """)
        let systemTab = try tree.file(tree.system.appendingPathComponent("etc/crontab"), "0 4 * * * root /usr/libexec/sample nightly\n")
        let userTab = tree.system.appendingPathComponent("usr/lib/cron/tabs/tester")

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.cronJob])
        #expect(scan.items == [
            item(.cronJob, "refresh", userTab, system: false, discriminator: "3") {
                $0.programPath = tree.home.appendingPathComponent("bin/refresh").path
                $0.command = "~/bin/refresh --all"
                $0.schedule = "*/10 * * * *"
            },
            item(.cronJob, "start", userTab, system: false, discriminator: "4") {
                $0.programPath = "/opt/sample tools/start"
                $0.command = "\"/opt/sample tools/start\" --daemon"
                $0.schedule = "@reboot"
            },
            item(.cronJob, "echo", userTab, system: false, discriminator: "5") {
                $0.command = "echo ready"
                $0.schedule = "0 9 * * *"
            },
            item(.cronJob, "sample", systemTab, system: true, discriminator: "1") {
                $0.programPath = "/usr/libexec/sample"
                $0.command = "/usr/libexec/sample nightly"
                $0.schedule = "0 4 * * *"
                $0.user = "root"
            },
        ])
        #expect(scan.locations == [status(.cronJob, userTab, .scanned), status(.cronJob, systemTab, .scanned)])
        #expect(Set(scan.items.map(\.id)).count == scan.items.count)
        #expect(!scan.wasCancelled)
    }

    @Test("Cron scan reports an absent crontab, a failing tool, a missing tool and an oversized system crontab")
    func cronScanEdgeCases() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let userTab = tree.system.appendingPathComponent("usr/lib/cron/tabs/tester")
        let systemTab = tree.system.appendingPathComponent("etc/crontab")

        // Araç yok, sistem crontab dosyası yok.
        var scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.cronJob])
        #expect(scan.items.isEmpty)
        #expect(scan.locations == [status(.cronJob, userTab, .missing), status(.cronJob, systemTab, .missing)])

        // Kullanıcının crontab dosyası yok: araç 1 ile çıkar ama bu bir hata değildir.
        try tree.tool("crontab", script: "echo 'crontab: no crontab for tester' >&2\nexit 1")
        scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.cronJob])
        #expect(scan.items.isEmpty)
        #expect(scan.locations.first == status(.cronJob, userTab, .scanned))

        // Araç başka bir nedenle başarısız; sistem crontab dosyası boyut sınırını aşıyor.
        try tree.tool("crontab", script: "echo '* * * * * /usr/bin/true'\nexit 2")
        try tree.write(Data(count: PersistenceLocations.maxParsedFileBytes + 1), to: systemTab)
        scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.cronJob])
        #expect(scan.items.isEmpty)
        #expect(scan.locations == [status(.cronJob, userTab, .unreadable), status(.cronJob, systemTab, .unreadable)])
    }

    // MARK: - Periodic betikleri

    @Test("Periodic scan lists scripts and local overrides and marks them inactive without the runner")
    func periodicScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let etc = tree.system.appendingPathComponent("etc", isDirectory: true)
        let daily = etc.appendingPathComponent("periodic/daily", isDirectory: true)
        let weekly = try tree.directory(etc.appendingPathComponent("periodic/weekly", isDirectory: true))
        let monthly = etc.appendingPathComponent("periodic/monthly", isDirectory: true)

        let script = try tree.file(daily.appendingPathComponent("100.sample"), "#!/bin/sh\nexit 0\n", mode: 0o755)
        let notes = try tree.file(daily.appendingPathComponent("README"), "not a script")
        try tree.file(daily.appendingPathComponent(".hidden"), "x", mode: 0o755)
        try tree.directory(daily.appendingPathComponent("subfolder", isDirectory: true))
        let local = try tree.file(etc.appendingPathComponent("daily.local"), "exit 0\n")
        let config = try tree.file(etc.appendingPathComponent("periodic.conf.local"), "")

        func expected(active: Bool) -> [PersistenceLocationItem] {
            [
                item(.periodicScript, "100.sample", script, system: true) {
                    $0.byteSize = 17
                    $0.modificationDate = tree.stamp
                    $0.isExecutable = true
                    $0.isActiveMechanism = active
                },
                item(.periodicScript, "README", notes, system: true) {
                    $0.byteSize = 12
                    $0.modificationDate = tree.stamp
                    $0.isExecutable = false
                    $0.isActiveMechanism = active
                },
                item(.periodicScript, "daily.local", local, system: true) {
                    $0.byteSize = 7
                    $0.modificationDate = tree.stamp
                    $0.isExecutable = false
                    $0.isActiveMechanism = active
                },
                item(.periodicScript, "periodic.conf.local", config, system: true) {
                    $0.byteSize = 0
                    $0.modificationDate = tree.stamp
                    $0.isExecutable = false
                    $0.isActiveMechanism = active
                },
            ]
        }

        var scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.periodicScript])
        #expect(scan.items == expected(active: false))
        #expect(scan.locations == [
            status(.periodicScript, daily, .scanned),
            status(.periodicScript, weekly, .scanned),
            status(.periodicScript, monthly, .missing),
        ])

        try tree.file(tree.system.appendingPathComponent("usr/sbin/periodic"), "#!/bin/sh\n", mode: 0o755)
        scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.periodicScript])
        #expect(scan.items == expected(active: true))
    }

    // MARK: - Kabuk başlangıç dosyaları

    @Test("Shell config scan returns metadata only and never the file contents")
    func shellConfigScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let secret = "FIXTURE-TOKEN-\(UUID().uuidString)"
        let etc = tree.system.appendingPathComponent("etc", isDirectory: true)

        // İçerik okunmadığının kanıtı: dosya izinleri sıfırlanmış olsa bile öğe üretilir.
        let zshrc = try tree.file(tree.home.appendingPathComponent(".zshrc"), "export API_KEY=\(secret)\n", mode: 0o000)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: zshrc.path) }
        let outside = try tree.file(tree.base.appendingPathComponent("dotfiles/bash_profile"), "export OTHER=\(secret)\n")
        let linked = tree.home.appendingPathComponent(".bash_profile")
        try FileManager.default.createSymbolicLink(at: linked, withDestinationURL: outside)
        try tree.directory(tree.home.appendingPathComponent(".profile", isDirectory: true))
        try FileManager.default.createSymbolicLink(
            at: tree.home.appendingPathComponent(".zlogin"),
            withDestinationURL: tree.base.appendingPathComponent("dotfiles/absent")
        )

        let systemZshrc = try tree.file(etc.appendingPathComponent("zshrc"), "# system\n")
        let terminalZshrc = try tree.file(etc.appendingPathComponent("zshrc_Sample_Terminal"), "")
        let editorBashrc = try tree.file(etc.appendingPathComponent("bashrc_editor"), "true\n")
        try tree.file(etc.appendingPathComponent("hosts"), "127.0.0.1 localhost\n")

        func facts(_ size: Int64) -> (inout PersistenceLocationItem) -> Void {
            { item in
                item.byteSize = size
                item.modificationDate = tree.stamp
                item.isExecutable = false
            }
        }

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.shellConfig])
        #expect(scan.items == [
            item(.shellConfig, ".zshrc", zshrc, system: false, facts(Int64(secret.utf8.count) + 16)),
            item(.shellConfig, ".bash_profile", linked, system: false) {
                $0.byteSize = Int64(secret.utf8.count) + 14
                $0.modificationDate = tree.stamp
                $0.isExecutable = false
                $0.resolvedPath = outside.resolvingSymlinksInPath().path
                $0.leavesScannedRoot = true
            },
            item(.shellConfig, "zshrc", systemZshrc, system: true, facts(9)),
            item(.shellConfig, "bashrc_editor", editorBashrc, system: true, facts(5)),
            item(.shellConfig, "zshrc_Sample_Terminal", terminalZshrc, system: true, facts(0)),
        ])
        #expect(scan.locations == [status(.shellConfig, etc, .scanned)])

        let encoded = try String(decoding: JSONEncoder().encode(scan), as: UTF8.self)
        #expect(!encoded.contains(secret))
        #expect(!encoded.contains("API_KEY"))
    }

    // MARK: - Paket eklentileri

    @Test("Bundle plugin scan covers authorization, Directory Services and Spotlight folders")
    func bundlePluginScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let library = tree.system.appendingPathComponent("Library", isDirectory: true)
        let authDirectory = library.appendingPathComponent("Security/SecurityAgentPlugins", isDirectory: true)
        let servicesDirectory = library.appendingPathComponent("DirectoryServices/PlugIns", isDirectory: true)
        let systemSpotlight = library.appendingPathComponent("Spotlight", isDirectory: true)
        let userSpotlight = tree.home.appendingPathComponent("Library/Spotlight", isDirectory: true)

        let good = try tree.bundle(authDirectory.appendingPathComponent("Good.bundle"), identifier: "com.example.auth.good", version: "2.1")
        let broken = authDirectory.appendingPathComponent("Broken.bundle")
        try tree.file(broken.appendingPathComponent("Contents/Info.plist"), "<plist><dict><key>CFBundleIdentifier</key>")
        let empty = try tree.directory(authDirectory.appendingPathComponent("Empty.bundle", isDirectory: true))
        let orphan = try tree.bundle(authDirectory.appendingPathComponent("Orphan.bundle"), identifier: "com.example.auth.orphan", executable: nil)
        try tree.file(authDirectory.appendingPathComponent("settings.plist"), "<plist/>")
        try tree.directory(authDirectory.appendingPathComponent("StagedPlugins", isDirectory: true))
        try tree.file(authDirectory.appendingPathComponent("Flat.bundle"), "a file, not a bundle")
        let external = try tree.bundle(tree.base.appendingPathComponent("elsewhere/External.bundle"), identifier: "com.example.auth.external")
        let linked = authDirectory.appendingPathComponent("Linked.bundle")
        try FileManager.default.createSymbolicLink(at: linked, withDestinationURL: external)

        let legacy = try tree.bundle(servicesDirectory.appendingPathComponent("Legacy.dsplug"), identifier: "com.example.ds.legacy")
        try tree.bundle(servicesDirectory.appendingPathComponent("Other.bundle"), identifier: "com.example.ds.other")

        try tree.directory(systemSpotlight)
        let importer = try tree.bundle(userSpotlight.appendingPathComponent("Sample.mdimporter"), identifier: "com.example.importer", version: "3")
        try tree.directory(userSpotlight.appendingPathComponent("Assets", isDirectory: true))

        var scan = PersistenceLocations.scan(
            roots: tree.roots,
            kinds: [.authorizationPlugin, .directoryServicesPlugin, .spotlightImporter]
        )
        #expect(scan.items == [
            item(.authorizationPlugin, "Broken.bundle", broken, system: true),
            item(.authorizationPlugin, "Empty.bundle", empty, system: true),
            item(.authorizationPlugin, "Good.bundle", good, system: true) {
                $0.identifier = "com.example.auth.good"
                $0.version = "2.1"
                $0.programPath = good.appendingPathComponent("Contents/MacOS/Main").path
            },
            item(.authorizationPlugin, "Linked.bundle", linked, system: true) {
                $0.identifier = "com.example.auth.external"
                $0.version = "1.0"
                $0.programPath = linked.appendingPathComponent("Contents/MacOS/Main").path
                $0.resolvedPath = external.resolvingSymlinksInPath().path
                $0.leavesScannedRoot = true
            },
            item(.authorizationPlugin, "Orphan.bundle", orphan, system: true) {
                $0.identifier = "com.example.auth.orphan"
                $0.version = "1.0"
            },
            item(.directoryServicesPlugin, "Legacy.dsplug", legacy, system: true) {
                $0.identifier = "com.example.ds.legacy"
                $0.version = "1.0"
                $0.programPath = legacy.appendingPathComponent("Contents/MacOS/Main").path
                $0.isActiveMechanism = false
            },
            item(.spotlightImporter, "Sample.mdimporter", importer, system: false) {
                $0.identifier = "com.example.importer"
                $0.version = "3"
                $0.programPath = importer.appendingPathComponent("Contents/MacOS/Main").path
            },
        ])
        #expect(scan.locations == [
            status(.authorizationPlugin, authDirectory, .scanned),
            status(.directoryServicesPlugin, servicesDirectory, .scanned),
            status(.spotlightImporter, systemSpotlight, .scanned),
            status(.spotlightImporter, userSpotlight, .scanned),
        ])

        // Eski yükleyici varsa Directory Services eklentisi etkin sayılır; okunamayan ve eksik dizinler ayrı bildirilir.
        try tree.file(tree.system.appendingPathComponent("usr/libexec/dspluginhelperd"), "", mode: 0o755)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: userSpotlight.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: userSpotlight.path) }
        try FileManager.default.removeItem(at: systemSpotlight)

        scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.directoryServicesPlugin, .spotlightImporter])
        #expect(scan.items.map(\.isActiveMechanism) == [true])
        #expect(scan.locations == [
            status(.directoryServicesPlugin, servicesDirectory, .scanned),
            status(.spotlightImporter, systemSpotlight, .missing),
            status(.spotlightImporter, userSpotlight, .unreadable),
        ])
    }

    // MARK: - Dock Tile eklentileri

    @Test("Dock Tile scan finds declared plugins, including nested, missing and escaping ones")
    func dockTileScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let systemApps = tree.system.appendingPathComponent("Applications", isDirectory: true)
        let userApps = tree.home.appendingPathComponent("Applications", isDirectory: true)

        let tileApp = try tree.bundle(systemApps.appendingPathComponent("Tile.app"), identifier: "com.example.tile", extra: ["NSDockTilePlugIn": "Tile.docktileplugin"])
        let tilePlugin = try tree.bundle(
            tileApp.appendingPathComponent("Contents/PlugIns/Tile.docktileplugin"),
            identifier: "com.example.tile.plugin", version: "4.0", executable: "TilePlugin"
        )
        try tree.bundle(systemApps.appendingPathComponent("Plain.app"), identifier: "com.example.plain")
        try tree.file(systemApps.appendingPathComponent("Broken.app/Contents/Info.plist"), "not a plist")
        try tree.directory(systemApps.appendingPathComponent("Hollow.app", isDirectory: true))
        let nestedApp = try tree.bundle(
            systemApps.appendingPathComponent("Suite/Nested.app"),
            identifier: "com.example.nested", extra: ["NSDockTilePlugIn": "Missing.docktileplugin"]
        )
        let lockedInfo = try tree.file(systemApps.appendingPathComponent("Locked.app/Contents/Info.plist"), "<plist/>", mode: 0o000)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: lockedInfo.path) }
        try tree.bundle(systemApps.appendingPathComponent("Typed.app"), identifier: "com.example.typed", extra: ["NSDockTilePlugIn": 7])

        let escaperApp = try tree.bundle(
            userApps.appendingPathComponent("Escaper.app"),
            identifier: "com.example.escaper", extra: ["NSDockTilePlugIn": "../../../Outside.docktileplugin"]
        )
        let outsidePlugin = try tree.bundle(userApps.appendingPathComponent("Outside.docktileplugin"), identifier: "com.example.outside")

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.dockTilePlugin])
        #expect(scan.items == [
            item(.dockTilePlugin, "Missing.docktileplugin", nestedApp.appendingPathComponent("Contents/PlugIns/Missing.docktileplugin"), system: true) {
                $0.hostPath = nestedApp.path
            },
            item(.dockTilePlugin, "Tile.docktileplugin", tilePlugin, system: true) {
                $0.hostPath = tileApp.path
                $0.identifier = "com.example.tile.plugin"
                $0.version = "4.0"
                $0.programPath = tilePlugin.appendingPathComponent("Contents/MacOS/TilePlugin").path
            },
            item(.dockTilePlugin, "Outside.docktileplugin", outsidePlugin, system: false) {
                $0.hostPath = escaperApp.path
                $0.identifier = "com.example.outside"
                $0.version = "1.0"
                $0.programPath = outsidePlugin.appendingPathComponent("Contents/MacOS/Main").path
                $0.leavesScannedRoot = true
            },
        ])
        #expect(scan.locations == [
            status(.dockTilePlugin, systemApps, .scanned),
            status(.dockTilePlugin, lockedInfo, .unreadable),
            status(.dockTilePlugin, userApps, .scanned),
        ])

        // Boş ve eksik uygulama dizinleri.
        let emptyApps = try tree.directory(tree.base.appendingPathComponent("EmptyApps", isDirectory: true))
        let absentApps = tree.base.appendingPathComponent("AbsentApps", isDirectory: true)
        var roots = tree.roots
        roots.applicationDirectories = [emptyApps, absentApps]
        let emptyScan = PersistenceLocations.scan(roots: roots, kinds: [.dockTilePlugin])
        #expect(emptyScan.items.isEmpty)
        #expect(emptyScan.locations == [status(.dockTilePlugin, emptyApps, .scanned), status(.dockTilePlugin, absentApps, .missing)])
    }

    // MARK: - Tarayıcı uzantıları

    private let plainID = "abcdefghijklmnopabcdefghijklmnop"
    private let localizedID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    private let brokenID = "cccccccccccccccccccccccccccccccc"
    private let hugeID = "dddddddddddddddddddddddddddddddd"
    private let linkedID = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    private let hollowID = "ffffffffffffffffffffffffffffffff"

    @Test("Chromium extension scan parses manifests, localized names and survives hostile entries")
    func chromiumExtensionScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let support = tree.home.appendingPathComponent("Library/Application Support", isDirectory: true)
        let chrome = support.appendingPathComponent("Google/Chrome", isDirectory: true)
        let chromeExtensions = chrome.appendingPathComponent("Default/Extensions", isDirectory: true)
        let edge = support.appendingPathComponent("Microsoft Edge", isDirectory: true)
        let edgeExtensions = edge.appendingPathComponent("Profile 1/Extensions", isDirectory: true)
        let opera = support.appendingPathComponent("com.operasoftware.Opera", isDirectory: true)
        let operaExtensions = opera.appendingPathComponent("Extensions", isDirectory: true)

        let plain = chromeExtensions.appendingPathComponent("\(plainID)/1.4.0_0", isDirectory: true)
        try tree.json(["name": "Sample Blocker", "version": "1.4.0", "manifest_version": 3], to: plain.appendingPathComponent("manifest.json"))

        let localized = chromeExtensions.appendingPathComponent("\(localizedID)/2.0_1", isDirectory: true)
        try tree.json(["name": "__MSG_extName__", "version": "2.0", "default_locale": "en"], to: localized.appendingPathComponent("manifest.json"))
        try tree.json(["EXTNAME": ["message": "Sample Translator"]], to: localized.appendingPathComponent("_locales/en/messages.json"))

        let broken = chromeExtensions.appendingPathComponent("\(brokenID)/2.5_0", isDirectory: true)
        try tree.file(broken.appendingPathComponent("manifest.json"), "{ \"name\": ")

        let huge = chromeExtensions.appendingPathComponent("\(hugeID)/9_0", isDirectory: true)
        try tree.write(Data(count: PersistenceLocations.maxParsedFileBytes + 1), to: huge.appendingPathComponent("manifest.json"))

        let external = tree.base.appendingPathComponent("unpacked/\(linkedID)", isDirectory: true)
        try tree.json(["name": "Linked Extension", "version": "0.1"], to: external.appendingPathComponent("0.1_0/manifest.json"))
        let linked = chromeExtensions.appendingPathComponent(linkedID)
        try FileManager.default.createSymbolicLink(at: linked, withDestinationURL: external)

        try tree.directory(chromeExtensions.appendingPathComponent("\(hollowID)/1.0_0", isDirectory: true))
        try tree.json(["name": "Not An Extension"], to: chromeExtensions.appendingPathComponent("Temp/1_0/manifest.json"))
        try tree.directory(chrome.appendingPathComponent("Crashpad", isDirectory: true))

        let edgeItem = edgeExtensions.appendingPathComponent("\(plainID)/3.0_0", isDirectory: true)
        try tree.json(["name": "__MSG_missing__", "version": "3.0", "default_locale": "en"], to: edgeItem.appendingPathComponent("manifest.json"))

        let operaItem = operaExtensions.appendingPathComponent("\(plainID)/5.1_0", isDirectory: true)
        try tree.json(["name": "Root Profile Extension", "version": "5.1"], to: operaItem.appendingPathComponent("manifest.json"))

        func chromium(_ name: String, _ url: URL, _ id: String, _ version: String, _ browser: PersistenceBrowser, _ profile: String?) -> PersistenceLocationItem {
            item(.browserExtension, name, url, system: false) {
                $0.identifier = id
                $0.version = version
                $0.browser = browser
                $0.profile = profile
            }
        }

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.browserExtension], allowProtectedAppData: true)
        var linkedItem = chromium("Linked Extension", linked.appendingPathComponent("0.1_0"), linkedID, "0.1", .chrome, "Default")
        linkedItem.resolvedPath = external.resolvingSymlinksInPath().path
        linkedItem.leavesScannedRoot = true
        #expect(scan.items == [
            chromium("Sample Blocker", plain, plainID, "1.4.0", .chrome, "Default"),
            chromium("Sample Translator", localized, localizedID, "2.0", .chrome, "Default"),
            chromium(brokenID, broken, brokenID, "2.5", .chrome, "Default"),
            chromium(hugeID, huge, hugeID, "9", .chrome, "Default"),
            linkedItem,
            chromium("__MSG_missing__", edgeItem, plainID, "3.0", .edge, "Profile 1"),
            chromium("Root Profile Extension", operaItem, plainID, "5.1", .opera, nil),
        ])
        #expect(scan.locations.filter { $0.state != .missing } == [
            status(.browserExtension, chrome, .scanned),
            status(.browserExtension, chromeExtensions, .scanned),
            status(.browserExtension, edge, .scanned),
            status(.browserExtension, edgeExtensions, .scanned),
            status(.browserExtension, opera, .scanned),
            status(.browserExtension, operaExtensions, .scanned),
        ])
        // Kalan sekiz Chromium kökü, Firefox profilleri ve `pluginkit` aracı bu ağaçta yoktur.
        #expect(scan.locations.filter { $0.state == .missing }.count == 10)
    }

    @Test("Browser profile folders are skipped, not read, unless protected app data access is allowed")
    func browserProfilesSkippedByDefault() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let support = tree.home.appendingPathComponent("Library/Application Support", isDirectory: true)
        let chrome = support.appendingPathComponent("Google/Chrome", isDirectory: true)
        try tree.json(
            ["name": "Sample Blocker", "version": "1.0"],
            to: chrome.appendingPathComponent("Default/Extensions/\(plainID)/1.0_0/manifest.json")
        )
        let firefox = try tree.directory(support.appendingPathComponent("Firefox/Profiles", isDirectory: true))

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.browserExtension])
        #expect(scan.items.isEmpty)
        #expect(scan.locations.filter { $0.state != .missing } == [
            status(.browserExtension, chrome, .skipped),
            status(.browserExtension, firefox, .skipped),
        ])
        #expect(scan.locations.count == 13)
    }

    @Test("Firefox extension scan reads extensions.json and ignores built-ins, themes and missing files")
    func firefoxExtensionScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let profiles = tree.home.appendingPathComponent("Library/Application Support/Firefox/Profiles", isDirectory: true)
        let profile = profiles.appendingPathComponent("sample.default-release", isDirectory: true)
        let packed = try tree.file(profile.appendingPathComponent("extensions/blocker@example.com.xpi"), "PK")
        let external = try tree.file(tree.base.appendingPathComponent("shared/global@example.com.xpi"), "PK")
        let registry = profile.appendingPathComponent("extensions.json")
        let addons: [Any] = [
            [
                "id": "blocker@example.com", "type": "extension", "location": "app-profile", "version": "1.2.3",
                "active": true, "defaultLocale": ["name": "Sample Blocker"],
            ] as [String: Any],
            [
                "id": "global@example.com", "type": "extension", "location": "app-global", "version": "7",
                "active": false, "path": external.path,
            ] as [String: Any],
            ["id": "builtin@example.org", "type": "extension", "location": "app-builtin", "version": "1.0", "path": packed.path],
            ["id": "system@example.org", "type": "extension", "location": "app-system-defaults", "version": "1.0", "path": packed.path],
            ["id": "theme@example.com", "type": "theme", "location": "app-profile", "version": "1.0", "path": packed.path],
            ["id": "ghost@example.com", "type": "extension", "location": "app-profile", "version": "1.0"],
            ["type": "extension", "location": "app-profile"],
            "not a dictionary",
        ]
        try tree.json(["schemaVersion": 37, "addons": addons], to: registry)

        let brokenRegistry = try tree.file(profiles.appendingPathComponent("broken.default/extensions.json"), "{\"addons\": [")
        let shapelessRegistry = profiles.appendingPathComponent("shapeless.default/extensions.json")
        try tree.json(["addons": "none"], to: shapelessRegistry)
        try tree.directory(profiles.appendingPathComponent("empty.default", isDirectory: true))

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.browserExtension], allowProtectedAppData: true)
        #expect(scan.items == [
            item(.browserExtension, "Sample Blocker", packed, system: false) {
                $0.identifier = "blocker@example.com"
                $0.version = "1.2.3"
                $0.browser = .firefox
                $0.profile = "sample.default-release"
                $0.isEnabled = true
            },
            item(.browserExtension, "global@example.com", external, system: false) {
                $0.identifier = "global@example.com"
                $0.version = "7"
                $0.browser = .firefox
                $0.profile = "sample.default-release"
                $0.isEnabled = false
                $0.leavesScannedRoot = true
            },
        ])
        #expect(scan.locations.filter { $0.state != .missing } == [
            status(.browserExtension, profiles, .scanned),
            status(.browserExtension, brokenRegistry, .unreadable),
            status(.browserExtension, registry, .scanned),
            status(.browserExtension, shapelessRegistry, .unreadable),
        ])
    }

    @Test("PluginKit parser extracts identifier, version, path, parent and display name")
    func pluginKitParser() {
        let output = """
             com.example.host.Extension(1.2.2)
        \t            Path = /Applications/Host.app/Contents/PlugIns/Host Extension.appex
        \t            UUID = 00000000-0000-0000-0000-000000000001
        \t             SDK = com.apple.Safari.web-extension
        \t   Parent Bundle = /Applications/Host.app
        \t    Display Name = Host = Extension
        \t      Short Name = Host

        +    com.example.second(3)
        \t            Path = /Applications/Second.app/Contents/PlugIns/Second.appex

        -    com.example.unversioned
        \t            Path = /Applications/Third.app/Contents/PlugIns/Third.appex
        \t    Display Name = Third

             com.example.pathless(1.0)
        \t            UUID = 00000000-0000-0000-0000-000000000002

         (4 plug-ins)
        """
        #expect(PersistenceLocations.parsePluginKitOutput(output) == [
            PluginKitEntry(
                identifier: "com.example.host.Extension", version: "1.2.2",
                path: "/Applications/Host.app/Contents/PlugIns/Host Extension.appex",
                parentBundle: "/Applications/Host.app", displayName: "Host = Extension"
            ),
            PluginKitEntry(
                identifier: "com.example.second", version: "3",
                path: "/Applications/Second.app/Contents/PlugIns/Second.appex", parentBundle: nil, displayName: nil
            ),
            PluginKitEntry(
                identifier: "com.example.unversioned", version: nil,
                path: "/Applications/Third.app/Contents/PlugIns/Third.appex", parentBundle: nil, displayName: "Third"
            ),
        ])
        #expect(PersistenceLocations.parsePluginKitOutput("  (no matches)\n").isEmpty)
        #expect(PersistenceLocations.parsePluginKitOutput("").isEmpty)
        #expect(PersistenceLocations.parsePluginKitOutput("Path = /orphan/detail/line\n").isEmpty)
    }

    @Test("Safari extension scan lists PlugInKit registrations without reading Safari data")
    func safariExtensionScan() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let host = tree.system.appendingPathComponent("Applications/Host.app", isDirectory: true)
        let appex = try tree.bundle(
            host.appendingPathComponent("Contents/PlugIns/Host Extension.appex"),
            identifier: "com.example.host.Extension", version: "9.9", executable: "HostExtension"
        )
        let userAppex = tree.home.appendingPathComponent("Applications/Mine.app/Contents/PlugIns/Mine.appex")
        let toolURL = tree.system.appendingPathComponent("usr/bin/pluginkit")
        // Sahte araç yalnızca istenen uzantı noktasına yanıt verir; ikinci kayıt her iki noktada da yinelenir.
        try tree.tool("pluginkit", script: """
        if [ "$4" = "com.apple.Safari.web-extension" ]; then
        printf '     com.example.host.Extension(1.2.2)\\n\\t            Path = %s\\n\\t   Parent Bundle = %s\\n\\t    Display Name = Host Extension\\n\\n' '\(appex.path)' '\(host.path)'
        fi
        printf '     com.example.mine(2.0)\\n\\t            Path = %s\\n\\n' '\(userAppex.path)'
        """)

        let scan = PersistenceLocations.scan(roots: tree.roots, kinds: [.browserExtension])
        #expect(scan.items == [
            item(.browserExtension, "Mine.appex", userAppex, system: false) {
                $0.identifier = "com.example.mine"
                $0.version = "2.0"
                $0.browser = .safari
            },
            item(.browserExtension, "Host Extension", appex, system: true) {
                $0.identifier = "com.example.host.Extension"
                $0.version = "1.2.2"
                $0.programPath = appex.appendingPathComponent("Contents/MacOS/HostExtension").path
                $0.hostPath = host.path
                $0.browser = .safari
            },
        ])
        #expect(scan.locations.last == status(.browserExtension, toolURL, .scanned))

        try tree.tool("pluginkit", script: "exit 3")
        let failed = PersistenceLocations.scan(roots: tree.roots, kinds: [.browserExtension])
        #expect(failed.items.isEmpty)
        #expect(failed.locations.last == status(.browserExtension, toolURL, .unreadable))
    }

    // MARK: - Sınırlar ve genel davranış

    @Test("Bounded helpers cap directory fan-out and file size and never block on special files")
    func boundedHelpers() throws {
        let tree = try Tree()
        defer { tree.cleanup() }
        let directory = tree.base.appendingPathComponent("many", isDirectory: true)
        for name in ["a", "b", "c"] {
            try tree.file(directory.appendingPathComponent(name), name)
        }
        guard case .listed(let capped, let isTruncated) = PersistenceLocations.boundedList(directory, limit: 2) else {
            Issue.record("directory should be listable")
            return
        }
        #expect(capped.count == 2)
        #expect(isTruncated)
        #expect(PersistenceLocations.boundedList(directory, limit: 3) == .listed(
            ["a", "b", "c"].map { DirectoryEntries.Entry(name: $0, url: directory.appendingPathComponent($0), kind: .regularFile) },
            isTruncated: false
        ))
        #expect(PersistenceLocations.boundedList(tree.base.appendingPathComponent("absent")) == .missing)
        #expect(PersistenceLocations.boundedList(directory.appendingPathComponent("a")) == .missing)

        let sample = directory.appendingPathComponent("a")
        #expect(PersistenceLocations.readBounded(sample) == .data(Data("a".utf8)))
        #expect(PersistenceLocations.readBounded(sample, limit: 1) == .data(Data("a".utf8)))
        #expect(PersistenceLocations.readBounded(sample, limit: 0) == .oversized)
        let emptyFile = try tree.file(directory.appendingPathComponent("empty"))
        #expect(PersistenceLocations.readBounded(emptyFile) == .data(Data()))
        #expect(PersistenceLocations.readBounded(tree.base.appendingPathComponent("absent")) == .missing)
        #expect(PersistenceLocations.readBounded(directory) == .unreadable)

        // Okuyucusu olmayan bir FIFO sıradan `open` çağrısını sonsuza dek bekletirdi.
        let fifo = tree.base.appendingPathComponent("pipe")
        #expect(mkfifo(fifo.path, 0o644) == 0)
        #expect(PersistenceLocations.readBounded(fifo) == .unreadable)

        let locked = try tree.file(tree.base.appendingPathComponent("locked"), "x", mode: 0o000)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: locked.path) }
        #expect(PersistenceLocations.readBounded(locked) == .unreadable)

        #expect(PersistenceLocations.isChromiumExtensionIdentifier(plainID))
        #expect(!PersistenceLocations.isChromiumExtensionIdentifier("Temp"))
        #expect(!PersistenceLocations.isChromiumExtensionIdentifier(String(repeating: "q", count: 32)))
        #expect(!PersistenceLocations.isChromiumExtensionIdentifier(String(repeating: "a", count: 33)))
    }

    @Test("An empty tree yields no items, a kind filter limits the work and cancellation stops the scan")
    func emptyTreeFilterAndCancellation() throws {
        let tree = try Tree()
        defer { tree.cleanup() }

        let scan = PersistenceLocations.scan(roots: tree.roots, allowProtectedAppData: true)
        #expect(scan.items.isEmpty)
        #expect(!scan.locations.contains { $0.state == .scanned || $0.state == .unreadable })
        #expect(Set(scan.locations.map(\.kind)) == Set(PersistenceLocationKind.allCases))

        #expect(PersistenceLocations.scan(roots: tree.roots, kinds: []).locations.isEmpty)
        #expect(Set(PersistenceLocations.scan(roots: tree.roots, kinds: [.spotlightImporter]).locations.map(\.kind)) == [.spotlightImporter])

        let token = ScanCancellationToken()
        token.cancel()
        let cancelled = PersistenceLocations.scan(roots: tree.roots, cancellation: token)
        #expect(cancelled.wasCancelled)
        #expect(cancelled.items.isEmpty)
        #expect(cancelled.locations.isEmpty)
    }

    @Test("Live scan with default roots finishes in bounded time and never reads protected browser profiles")
    func liveSmoke() {
        let started = ContinuousClock.now
        let scan = PersistenceLocations.scan()
        #expect(ContinuousClock.now - started < .seconds(60))
        #expect(!scan.wasCancelled)
        #expect(Set(scan.items.map(\.id)).count == scan.items.count)

        // Varsayılan taramada tarayıcı profil klasörleri yalnızca `skipped` ya da `missing` olabilir.
        let support = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support").path
        for location in scan.locations where location.kind == .browserExtension && location.path.hasPrefix(support) {
            #expect(location.state == .skipped || location.state == .missing)
        }
        #expect(!scan.items.contains { $0.kind == .browserExtension && $0.browser != .safari })
    }
}
