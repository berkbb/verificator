// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation

public enum PersistenceScope: String, Sendable, Equatable, Codable, CaseIterable {
    case userAgent
    case systemAgent
    case systemDaemon
    case privilegedHelper
    case kernelExtension
    case systemExtension
    case cronJob
    case periodicScript
    case shellConfig
    case authorizationPlugin
    case directoryServicesPlugin
    case dockTilePlugin
    case spotlightImporter
    case browserExtension
    case backgroundTask

    public var labelKey: LKey {
        switch self {
        case .userAgent: return .persistenceScopeUserAgent
        case .systemAgent: return .persistenceScopeSystemAgent
        case .systemDaemon: return .persistenceScopeSystemDaemon
        case .privilegedHelper: return .persistenceScopePrivilegedHelper
        case .kernelExtension: return .persistenceScopeKernelExtension
        case .systemExtension: return .persistenceScopeSystemExtension
        case .cronJob: return .persistenceScopeCronJob
        case .periodicScript: return .persistenceScopePeriodicScript
        case .shellConfig: return .persistenceScopeShellConfig
        case .authorizationPlugin: return .persistenceScopeAuthorizationPlugin
        case .directoryServicesPlugin: return .persistenceScopeDirectoryServicesPlugin
        case .dockTilePlugin: return .persistenceScopeDockTilePlugin
        case .spotlightImporter: return .persistenceScopeSpotlightImporter
        case .browserExtension: return .persistenceScopeBrowserExtension
        case .backgroundTask: return .persistenceScopeBackgroundTask
        }
    }

    public init(_ kind: PersistenceLocationKind) {
        switch kind {
        case .cronJob: self = .cronJob
        case .periodicScript: self = .periodicScript
        case .shellConfig: self = .shellConfig
        case .authorizationPlugin: self = .authorizationPlugin
        case .directoryServicesPlugin: self = .directoryServicesPlugin
        case .dockTilePlugin: self = .dockTilePlugin
        case .spotlightImporter: self = .spotlightImporter
        case .browserExtension: self = .browserExtension
        }
    }
}

/// Bir uzantı öğesinin imzasının neden incelenmediği; böyle öğeler hüküm taşımaz, yalnızca listelenir.
public enum PersistenceInformationalReason: String, Sendable, Equatable, Codable {
    case notActivated
    case stagedBundleMissing
    case noExecutable
    case inactiveMechanism
    case notSignable

    public var labelKey: LKey {
        switch self {
        case .notActivated: return .persistenceInfoNotActivated
        case .stagedBundleMissing: return .persistenceInfoStagedMissing
        case .noExecutable: return .persistenceInfoNoExecutable
        case .inactiveMechanism: return .persistenceInfoInactiveMechanism
        case .notSignable: return .persistenceInfoNotSignable
        }
    }
}

/// launchd dışı bir başlangıç konumu öğesinin ek alanları; hükme girmez.
public struct PersistenceLocationDetail: Sendable, Equatable, Codable {
    /// Öğenin tanımlandığı yol (betik, paket, uzantı klasörü ya da crontab dosyası).
    public let path: String
    public let hostPath: String?
    public let identifier: String?
    public let version: String?
    /// Cron komut satırı; gizli bilgi taşıyabilir, maskeli çıktıda ve tanılama raporunda yer almaz.
    public let command: String?
    public let schedule: String?
    public let user: String?
    public let browser: PersistenceBrowser?
    public let profile: String?

    public init(
        path: String,
        hostPath: String? = nil,
        identifier: String? = nil,
        version: String? = nil,
        command: String? = nil,
        schedule: String? = nil,
        user: String? = nil,
        browser: PersistenceBrowser? = nil,
        profile: String? = nil
    ) {
        self.path = path
        self.hostPath = hostPath
        self.identifier = identifier
        self.version = version
        self.command = command
        self.schedule = schedule
        self.user = user
        self.browser = browser
        self.profile = profile
    }
}

public struct PersistenceBTMDetail: Sendable, Equatable, Codable {
    public let kind: BTMItemKind
    public let enabled: Bool
    public let allowed: Bool
    public let legacy: Bool
    public let managed: Bool
    public let identifier: String?
    public let developerName: String?
    public let teamIdentifier: String?

    public init(_ item: BTMItem) {
        kind = item.type.kind
        enabled = item.disposition.contains(.enabled)
        allowed = item.disposition.contains(.allowed)
        legacy = item.type.modifiers.contains(.legacy) || item.flags.contains(.legacy)
        managed = item.type.modifiers.contains(.managed) || item.flags.contains(.managed) || item.flags.contains(.profileAdded)
        identifier = item.identifier
        developerName = item.developerName
        teamIdentifier = item.teamIdentifier
    }
}

public enum PersistenceBTMOutcome: String, Sendable, Equatable, Codable {
    case ok
    case databaseNotFound
    case accessDenied
    case unsupportedFormat

    public init(_ result: BTMReadResult) {
        switch result {
        case .ok: self = .ok
        case .databaseNotFound: self = .databaseNotFound
        case .accessDenied: self = .accessDenied
        case .unsupportedFormat: self = .unsupportedFormat
        }
    }
}

extension SystemExtensionState {
    var isActivated: Bool { rawValue.hasPrefix("activated_") }
}

public struct PersistenceAuditItem: Identifiable, Sendable, Equatable, Codable {
    public let id: String
    public let scope: PersistenceScope
    public let label: String
    public let plistPath: String?
    public let programPath: String?
    public let executableExists: Bool
    public let runAtLoad: Bool
    public let isDisabled: Bool
    public let hasDyldInsertEnv: Bool
    public let dyldInsertValue: String?
    public let isMachO: Bool
    public let teamIdentifier: String
    public let authorities: [String]
    public let hasOfficialAppleChain: Bool
    public let isQuarantined: Bool
    public let verdict: IntegrityVerdict
    public let findings: [ForensicFinding]
    /// `nil` değilse imza incelenmemiştir; `verdict` bir inceleme sonucu değildir ve sayımlara girmez.
    public let informationalReason: PersistenceInformationalReason?
    /// Yalnızca sistem uzantısı öğelerinde dolu.
    public let systemExtensionState: SystemExtensionState?
    /// Yalnızca launchd dışı başlangıç konumu öğelerinde dolu.
    public let locationDetail: PersistenceLocationDetail?
    /// BTM kaydıyla eşleşen öğenin kullanıcıya gösterilen kayıt durumu.
    public let btmDetail: PersistenceBTMDetail?

    public var isInformational: Bool { informationalReason != nil }

    public init(
        id: String,
        scope: PersistenceScope,
        label: String,
        plistPath: String?,
        programPath: String?,
        executableExists: Bool,
        runAtLoad: Bool,
        isDisabled: Bool,
        hasDyldInsertEnv: Bool,
        dyldInsertValue: String?,
        isMachO: Bool,
        teamIdentifier: String,
        authorities: [String],
        hasOfficialAppleChain: Bool,
        isQuarantined: Bool,
        verdict: IntegrityVerdict,
        findings: [ForensicFinding],
        informationalReason: PersistenceInformationalReason? = nil,
        systemExtensionState: SystemExtensionState? = nil,
        locationDetail: PersistenceLocationDetail? = nil,
        btmDetail: PersistenceBTMDetail? = nil
    ) {
        self.id = id
        self.scope = scope
        self.label = label
        self.plistPath = plistPath
        self.programPath = programPath
        self.executableExists = executableExists
        self.runAtLoad = runAtLoad
        self.isDisabled = isDisabled
        self.hasDyldInsertEnv = hasDyldInsertEnv
        self.dyldInsertValue = dyldInsertValue
        self.isMachO = isMachO
        self.teamIdentifier = teamIdentifier
        self.authorities = authorities
        self.hasOfficialAppleChain = hasOfficialAppleChain
        self.isQuarantined = isQuarantined
        self.verdict = verdict
        self.findings = findings
        self.informationalReason = informationalReason
        self.locationDetail = locationDetail
        self.systemExtensionState = systemExtensionState
        self.btmDetail = btmDetail
    }
}

public struct PersistenceAuditSummary: Sendable, Equatable, Codable {
    public let scannedAt: String
    public let totalCount: Int
    public let cleanCount: Int
    public let warningCount: Int
    public let tamperedCount: Int
    public let missingExecutableCount: Int
    public let wasCancelled: Bool
    public let items: [PersistenceAuditItem]
    /// `nil` ise uzantı envanteri hiç toplanmamıştır; `ok` dışındaki durum "yok" değil "okunamadı" demektir.
    public let kernelExtensionOutcome: KernelInventoryOutcome?
    public let systemExtensionOutcome: KernelInventoryOutcome?
    /// `nil` ise başlangıç konumları hiç taranmamıştır; `skipped` ve `unreadable` "öğe yok" demek değildir.
    public let locationStatuses: [PersistenceLocationStatus]?
    /// `nil` ise BTM veritabanı hiç toplanmamıştır.
    public let btmOutcome: PersistenceBTMOutcome?

    public var informationalCount: Int {
        items.filter(\.isInformational).count
    }

    public init(
        scannedAt: String,
        items: [PersistenceAuditItem],
        wasCancelled: Bool = false,
        kernelExtensionOutcome: KernelInventoryOutcome? = nil,
        systemExtensionOutcome: KernelInventoryOutcome? = nil,
        locationStatuses: [PersistenceLocationStatus]? = nil,
        btmOutcome: PersistenceBTMOutcome? = nil
    ) {
        self.scannedAt = scannedAt
        self.items = items
        self.wasCancelled = wasCancelled
        self.kernelExtensionOutcome = kernelExtensionOutcome
        self.systemExtensionOutcome = systemExtensionOutcome
        self.locationStatuses = locationStatuses
        self.btmOutcome = btmOutcome
        self.totalCount = items.count
        self.cleanCount = items.filter { $0.verdict == .clean && !$0.isInformational }.count
        self.warningCount = items.filter { $0.verdict == .warning }.count
        self.tamperedCount = items.filter { $0.verdict == .tampered }.count
        self.missingExecutableCount = items.filter { !$0.executableExists && !$0.isInformational }.count
    }

    public func jsonData(prettyPrinted: Bool = true) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = prettyPrinted ? [.prettyPrinted, .sortedKeys] : [.sortedKeys]
        return try encoder.encode(self)
    }

    /// Başlangıç konumu öğelerinin yollarını ve cron komut satırlarını maskeler; launchd ve uzantı öğeleri olduğu gibi kalır.
    public func redacted(using masker: DiagnosticMasker) -> PersistenceAuditSummary {
        PersistenceAuditSummary(
            scannedAt: scannedAt,
            items: items.map { $0.redactingLocationDetail(using: masker) },
            wasCancelled: wasCancelled,
            kernelExtensionOutcome: kernelExtensionOutcome,
            systemExtensionOutcome: systemExtensionOutcome,
            locationStatuses: locationStatuses?.map {
                PersistenceLocationStatus(kind: $0.kind, path: masker.maskPath($0.path), state: $0.state, isTruncated: $0.isTruncated)
            },
            btmOutcome: btmOutcome
        )
    }
}

extension PersistenceAuditItem {
    func redactingLocationDetail(using masker: DiagnosticMasker) -> PersistenceAuditItem {
        let detail = locationDetail
        return PersistenceAuditItem(
            id: detail.map { id.replacingOccurrences(of: $0.path, with: masker.maskPath($0.path)) } ?? id,
            scope: scope,
            // Program adı çıkarılamayan cron satırında etiket komutun kendisidir.
            label: detail?.command == label ? masker.maskCommandLine(label) : label,
            plistPath: plistPath.map { masker.maskPath($0) },
            programPath: programPath.map { masker.maskPath($0) },
            executableExists: executableExists,
            runAtLoad: runAtLoad,
            isDisabled: isDisabled,
            hasDyldInsertEnv: hasDyldInsertEnv,
            dyldInsertValue: dyldInsertValue,
            isMachO: isMachO,
            teamIdentifier: teamIdentifier,
            authorities: authorities,
            hasOfficialAppleChain: hasOfficialAppleChain,
            isQuarantined: isQuarantined,
            verdict: verdict,
            findings: findings,
            informationalReason: informationalReason,
            systemExtensionState: systemExtensionState,
            locationDetail: detail.map {
                PersistenceLocationDetail(
                    path: masker.maskPath($0.path),
                    hostPath: $0.hostPath.map { masker.maskPath($0) },
                    identifier: $0.identifier,
                    version: $0.version,
                    command: $0.command.map { masker.maskCommandLine($0) },
                    schedule: $0.schedule,
                    user: $0.user.map { masker.maskUserName($0) },
                    browser: $0.browser,
                    profile: $0.profile.map { masker.maskComponent($0) }
                )
            },
            btmDetail: btmDetail
        )
    }

    func withBTMDetail(_ detail: PersistenceBTMDetail) -> PersistenceAuditItem {
        PersistenceAuditItem(
            id: id,
            scope: scope,
            label: label,
            plistPath: plistPath,
            programPath: programPath,
            executableExists: executableExists,
            runAtLoad: runAtLoad,
            isDisabled: isDisabled,
            hasDyldInsertEnv: hasDyldInsertEnv,
            dyldInsertValue: dyldInsertValue,
            isMachO: isMachO,
            teamIdentifier: teamIdentifier,
            authorities: authorities,
            hasOfficialAppleChain: hasOfficialAppleChain,
            isQuarantined: isQuarantined,
            verdict: verdict,
            findings: findings,
            informationalReason: informationalReason,
            systemExtensionState: systemExtensionState,
            locationDetail: locationDetail,
            btmDetail: detail
        )
    }
}

public struct RunningProcessItem: Identifiable, Sendable, Equatable, Codable {
    public let id: Int32
    public let pid: Int32
    public let name: String
    public let executablePath: String
    public let bundlePath: String?
    public let teamIdentifier: String
    public let authorities: [String]
    public let hasOfficialAppleChain: Bool
    public let isQuarantined: Bool
    public let dyldInsertLibraries: [String]
    public let envReadable: Bool
    public let parentPid: Int32?
    public let parentName: String?
    public let dynamicSignatureMismatch: Bool
    public let unsignedMappedLibraries: [String]
    public let networkSockets: [ProcessSocketInfo]
    /// Bu sürecin kurduğu Quartz olay dinleyicileri. Yalnızca bilgi amaçlıdır; hükmü ve bulguları etkilemez.
    public let eventTaps: [EventTapInfo]
    /// Açık dosya listesi; `nil` ise toplanmamıştır (yalnızca istek üzerine toplanır) ya da okunamamıştır.
    public let openFiles: ProcessOpenFiles.Listing?
    /// Açık dosyalar istendi ama okunamadıysa nedeni; aksi halde `nil`.
    public let openFilesFailure: ProcessOpenFiles.Failure?
    public let verdict: IntegrityVerdict
    public let findings: [ForensicFinding]

    public var inspectionTargetPath: String {
        bundlePath ?? executablePath
    }

    /// Süreç, klavye olaylarını kapsayan etkin en az bir olay dinleyicisi kurmuşsa `true`.
    public var hasEnabledKeyboardTap: Bool {
        eventTaps.contains { $0.isEnabled && $0.coversKeyboardEvents }
    }

    public init(
        pid: Int32,
        name: String,
        executablePath: String,
        bundlePath: String?,
        teamIdentifier: String,
        authorities: [String],
        hasOfficialAppleChain: Bool,
        isQuarantined: Bool,
        dyldInsertLibraries: [String],
        envReadable: Bool,
        parentPid: Int32? = nil,
        parentName: String? = nil,
        dynamicSignatureMismatch: Bool = false,
        unsignedMappedLibraries: [String] = [],
        networkSockets: [ProcessSocketInfo] = [],
        eventTaps: [EventTapInfo] = [],
        openFiles: ProcessOpenFiles.Listing? = nil,
        openFilesFailure: ProcessOpenFiles.Failure? = nil,
        verdict: IntegrityVerdict,
        findings: [ForensicFinding]
    ) {
        self.id = pid
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.bundlePath = bundlePath
        self.teamIdentifier = teamIdentifier
        self.authorities = authorities
        self.hasOfficialAppleChain = hasOfficialAppleChain
        self.isQuarantined = isQuarantined
        self.dyldInsertLibraries = dyldInsertLibraries
        self.envReadable = envReadable
        self.parentPid = parentPid
        self.parentName = parentName
        self.dynamicSignatureMismatch = dynamicSignatureMismatch
        self.unsignedMappedLibraries = unsignedMappedLibraries
        self.networkSockets = networkSockets
        self.eventTaps = eventTaps
        self.openFiles = openFiles
        self.openFilesFailure = openFilesFailure
        self.verdict = verdict
        self.findings = findings
    }

    private enum CodingKeys: String, CodingKey {
        case id, pid, name, executablePath, bundlePath, teamIdentifier, authorities,
             hasOfficialAppleChain, isQuarantined, dyldInsertLibraries, envReadable,
             parentPid, parentName, dynamicSignatureMismatch, unsignedMappedLibraries,
             networkSockets, eventTaps, openFiles, openFilesFailure, verdict, findings
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let pid = try container.decode(Int32.self, forKey: .pid)
        self.id = try container.decodeIfPresent(Int32.self, forKey: .id) ?? pid
        self.pid = pid
        self.name = try container.decode(String.self, forKey: .name)
        self.executablePath = try container.decode(String.self, forKey: .executablePath)
        self.bundlePath = try container.decodeIfPresent(String.self, forKey: .bundlePath)
        self.teamIdentifier = try container.decode(String.self, forKey: .teamIdentifier)
        self.authorities = try container.decode([String].self, forKey: .authorities)
        self.hasOfficialAppleChain = try container.decode(Bool.self, forKey: .hasOfficialAppleChain)
        self.isQuarantined = try container.decode(Bool.self, forKey: .isQuarantined)
        self.dyldInsertLibraries = try container.decode([String].self, forKey: .dyldInsertLibraries)
        self.envReadable = try container.decode(Bool.self, forKey: .envReadable)
        self.parentPid = try container.decodeIfPresent(Int32.self, forKey: .parentPid)
        self.parentName = try container.decodeIfPresent(String.self, forKey: .parentName)
        self.dynamicSignatureMismatch = try container.decodeIfPresent(Bool.self, forKey: .dynamicSignatureMismatch) ?? false
        self.unsignedMappedLibraries = try container.decodeIfPresent([String].self, forKey: .unsignedMappedLibraries) ?? []
        self.networkSockets = try container.decodeIfPresent([ProcessSocketInfo].self, forKey: .networkSockets) ?? []
        self.eventTaps = try container.decodeIfPresent([EventTapInfo].self, forKey: .eventTaps) ?? []
        self.openFiles = try container.decodeIfPresent(ProcessOpenFiles.Listing.self, forKey: .openFiles)
        self.openFilesFailure = try container.decodeIfPresent(ProcessOpenFiles.Failure.self, forKey: .openFilesFailure)
        self.verdict = try container.decode(IntegrityVerdict.self, forKey: .verdict)
        self.findings = try container.decode([ForensicFinding].self, forKey: .findings)
    }

    /// Açık dosya yollarını `maskPath` ile maskeler; diğer alanlar olduğu gibi kalır.
    public func redactingOpenFiles(using masker: DiagnosticMasker) -> RunningProcessItem {
        guard let openFiles else { return self }
        return RunningProcessItem(
            pid: pid,
            name: name,
            executablePath: executablePath,
            bundlePath: bundlePath,
            teamIdentifier: teamIdentifier,
            authorities: authorities,
            hasOfficialAppleChain: hasOfficialAppleChain,
            isQuarantined: isQuarantined,
            dyldInsertLibraries: dyldInsertLibraries,
            envReadable: envReadable,
            parentPid: parentPid,
            parentName: parentName,
            dynamicSignatureMismatch: dynamicSignatureMismatch,
            unsignedMappedLibraries: unsignedMappedLibraries,
            networkSockets: networkSockets,
            eventTaps: eventTaps,
            openFiles: ProcessOpenFiles.Listing(
                paths: openFiles.paths.map { masker.maskPath($0) },
                isTruncated: openFiles.isTruncated
            ),
            openFilesFailure: openFilesFailure,
            verdict: verdict,
            findings: findings
        )
    }
}

public struct RunningProcessesAuditSummary: Sendable, Equatable, Codable {
    public let scannedAt: String
    public let totalCount: Int
    public let cleanCount: Int
    public let warningCount: Int
    public let tamperedCount: Int
    public let dyldEnvCount: Int
    public let uniqueBinariesCount: Int
    public let wasCancelled: Bool
    /// Olay dinleyici listesi okunabildiyse `true`; `false` "dinleyici yok" değil "okunamadı" demektir.
    public let eventTapsAvailable: Bool
    /// Klavye olaylarını kapsayan etkin en az bir dinleyici kurmuş süreç sayısı (bilgi amaçlı).
    public let keyboardTapProcessCount: Int
    public let items: [RunningProcessItem]

    public var processesWithSocketsCount: Int {
        items.filter { !$0.networkSockets.isEmpty }.count
    }

    public var listeningSocketsCount: Int {
        items.reduce(0) { $0 + $1.networkSockets.filter(\.isListening).count }
    }

    public init(
        scannedAt: String,
        items: [RunningProcessItem],
        uniqueBinariesCount: Int,
        wasCancelled: Bool = false,
        eventTapsAvailable: Bool = true
    ) {
        self.scannedAt = scannedAt
        self.items = items
        self.uniqueBinariesCount = uniqueBinariesCount
        self.wasCancelled = wasCancelled
        self.eventTapsAvailable = eventTapsAvailable
        self.totalCount = items.count
        self.cleanCount = items.filter { $0.verdict == .clean }.count
        self.warningCount = items.filter { $0.verdict == .warning }.count
        self.tamperedCount = items.filter { $0.verdict == .tampered }.count
        self.dyldEnvCount = items.filter { !$0.dyldInsertLibraries.isEmpty }.count
        self.keyboardTapProcessCount = items.filter(\.hasEnabledKeyboardTap).count
    }

    private enum CodingKeys: String, CodingKey {
        case scannedAt, totalCount, cleanCount, warningCount, tamperedCount, dyldEnvCount,
             uniqueBinariesCount, wasCancelled, eventTapsAvailable, keyboardTapProcessCount, items
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.scannedAt = try container.decode(String.self, forKey: .scannedAt)
        self.totalCount = try container.decode(Int.self, forKey: .totalCount)
        self.cleanCount = try container.decode(Int.self, forKey: .cleanCount)
        self.warningCount = try container.decode(Int.self, forKey: .warningCount)
        self.tamperedCount = try container.decode(Int.self, forKey: .tamperedCount)
        self.dyldEnvCount = try container.decode(Int.self, forKey: .dyldEnvCount)
        self.uniqueBinariesCount = try container.decode(Int.self, forKey: .uniqueBinariesCount)
        self.wasCancelled = try container.decode(Bool.self, forKey: .wasCancelled)
        let items = try container.decode([RunningProcessItem].self, forKey: .items)
        self.items = items
        // Bu alanlardan önce yazılmış özetlerde dinleyici bilgisi hiç toplanmamıştır; "yok" yerine "okunamadı" sayılır.
        self.eventTapsAvailable = try container.decodeIfPresent(Bool.self, forKey: .eventTapsAvailable) ?? false
        self.keyboardTapProcessCount = try container.decodeIfPresent(Int.self, forKey: .keyboardTapProcessCount)
            ?? items.filter(\.hasEnabledKeyboardTap).count
    }

    /// Toplanmış açık dosya yollarını `maskPath` ile maskelenmiş bir kopya döndürür.
    public func redactingOpenFiles(using masker: DiagnosticMasker) -> RunningProcessesAuditSummary {
        RunningProcessesAuditSummary(
            scannedAt: scannedAt,
            items: items.map { $0.redactingOpenFiles(using: masker) },
            uniqueBinariesCount: uniqueBinariesCount,
            wasCancelled: wasCancelled,
            eventTapsAvailable: eventTapsAvailable
        )
    }

    public func jsonData(prettyPrinted: Bool = true) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = prettyPrinted ? [.prettyPrinted, .sortedKeys] : [.sortedKeys]
        return try encoder.encode(self)
    }
}

public enum SystemAudit {
    private struct BinaryForensicBaseline: Sendable {
        let teamIdentifier: String
        let authorities: [String]
        let hasOfficialAppleChain: Bool
        let isAdhoc: Bool
        let isUnsigned: Bool
        let isQuarantined: Bool
        let isMachO: Bool
        let verdict: IntegrityVerdict
        let findings: [ForensicFinding]
    }

    // MARK: - Persistence (LaunchAgents, LaunchDaemons, PrivilegedHelperTools)

    public static func defaultPersistenceDirectories() -> [(scope: PersistenceScope, url: URL)] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return [
            (.userAgent, home.appendingPathComponent("Library/LaunchAgents", isDirectory: true)),
            (.systemAgent, URL(fileURLWithPath: "/Library/LaunchAgents", isDirectory: true)),
            (.systemDaemon, URL(fileURLWithPath: "/Library/LaunchDaemons", isDirectory: true)),
            (.privilegedHelper, URL(fileURLWithPath: "/Library/PrivilegedHelperTools", isDirectory: true)),
        ]
    }

    public static func auditPersistence(
        directories: [(scope: PersistenceScope, url: URL)]? = nil,
        options: ScanOptions = ScanOptions(),
        cancellation: ScanCancellationToken? = nil,
        kernelInventory: KernelExtensionInventorySnapshot? = nil,
        locationScan: PersistenceLocationScan? = nil,
        btmResult: BTMReadResult? = nil,
        onProgress: (@Sendable (_ index: Int, _ total: Int, _ label: String) -> Void)? = nil
    ) -> PersistenceAuditSummary {
        let fm = FileManager.default
        let dirs = directories ?? defaultPersistenceDirectories()
        // Canlı envanter yalnızca gerçek sistem denetiminde okunur; özel dizin verilen çağrılar bu Mac'in uzantılarını görmez.
        let inventory = kernelInventory ?? (directories == nil ? KernelExtensionInventory.collect(cancellation: cancellation) : nil)
        let installedKexts = inventory?.installed.extensions ?? []
        let systemExtensionRecords = inventory?.systemExtensions.extensions ?? []
        let locations = locationScan ?? (directories == nil ? scanPersistenceLocations(cancellation: cancellation) : nil)
        let locationItems = locations?.items ?? []
        let backgroundTasks = btmResult ?? (directories == nil ? BackgroundTaskManagement.read() : nil)
        let btmItems: [BTMItem]
        if case .ok(let database) = backgroundTasks {
            btmItems = database.items.filter { $0.type.kind != .app && $0.type.kind != .developer }
        } else {
            btmItems = []
        }
        let extensionCount = installedKexts.count + systemExtensionRecords.count + locationItems.count + btmItems.count

        var entries: [(scope: PersistenceScope, url: URL)] = []
        for (scope, dirURL) in dirs {
            guard let rawEntries = DirectoryEntries.list(at: dirURL, includeHidden: true) else { continue }
            for entry in rawEntries {
                let fileName = entry.name
                if fileName == ".DS_Store" || fileName == ".localized" { continue }
                if fileName.hasPrefix("._") && AppleDoubleDetector.isAppleDoubleMagic(at: entry.url) { continue }
                let fileURL = entry.url
                if scope == .privilegedHelper {
                    var isDir: ObjCBool = false
                    guard fm.fileExists(atPath: fileURL.path, isDirectory: &isDir), !isDir.boolValue else { continue }
                    entries.append((scope, fileURL))
                } else if fileName.lowercased().hasSuffix(".plist") {
                    entries.append((scope, fileURL))
                }
            }
        }

        var items: [PersistenceAuditItem] = []
        items.reserveCapacity(entries.count + extensionCount)
        var binaryCache: [String: BinaryForensicBaseline] = [:]
        let totalSteps = entries.count + extensionCount

        for (idx, entry) in entries.enumerated() {
            if cancellation?.isCancelled == true { break }
            let name = entry.url.lastPathComponent
            onProgress?(idx + 1, totalSteps, name)

            if entry.scope == .privilegedHelper {
                let item = auditPrivilegedHelper(at: entry.url, options: options, cancellation: cancellation, cache: &binaryCache)
                items.append(item)
            } else if let item = auditLaunchPlist(at: entry.url, scope: entry.scope, options: options, cancellation: cancellation, cache: &binaryCache) {
                items.append(item)
            }
        }

        for (idx, kext) in installedKexts.enumerated() {
            if cancellation?.isCancelled == true { break }
            onProgress?(entries.count + idx + 1, totalSteps, URL(fileURLWithPath: kext.bundlePath).lastPathComponent)
            items.append(auditInstalledKernelExtension(kext, options: options, cancellation: cancellation, cache: &binaryCache))
        }
        for (idx, record) in systemExtensionRecords.enumerated() {
            if cancellation?.isCancelled == true { break }
            onProgress?(entries.count + installedKexts.count + idx + 1, totalSteps, record.identifier)
            items.append(auditSystemExtension(record, options: options, cancellation: cancellation, cache: &binaryCache))
        }
        for (idx, location) in locationItems.enumerated() {
            if cancellation?.isCancelled == true { break }
            // Cron öğesinin adı komut satırı olabilir; ilerleme satırında yalnızca dosya adı gösterilir.
            onProgress?(entries.count + installedKexts.count + systemExtensionRecords.count + idx + 1, totalSteps, URL(fileURLWithPath: location.path).lastPathComponent)
            items.append(auditPersistenceLocation(location, options: options, cancellation: cancellation, cache: &binaryCache))
        }
        for (idx, record) in btmItems.enumerated() {
            if cancellation?.isCancelled == true { break }
            onProgress?(entries.count + installedKexts.count + systemExtensionRecords.count + locationItems.count + idx + 1, totalSteps, record.name ?? record.identifier ?? "BTM")
            let detail = PersistenceBTMDetail(record)
            let normalizedFile = record.filePath.flatMap { URL(fileURLWithPath: $0).standardizedFileURL.path }
            let normalizedExecutable = record.executablePath.flatMap { URL(fileURLWithPath: $0).standardizedFileURL.path }
            if let existingIndex = items.firstIndex(where: { item in
                let plistMatch = normalizedFile != nil && item.plistPath.map { URL(fileURLWithPath: $0).standardizedFileURL.path } == normalizedFile
                let programMatch = normalizedExecutable != nil && item.programPath.map { URL(fileURLWithPath: $0).standardizedFileURL.path } == normalizedExecutable
                let launchdIdentifierMatch = item.plistPath != nil && record.identifier.map { identifier in
                    identifier == item.label || identifier.hasSuffix(".\(item.label)")
                } == true
                return plistMatch || programMatch || launchdIdentifierMatch
            }) {
                items[existingIndex] = items[existingIndex].withBTMDetail(detail)
            } else {
                items.append(auditBackgroundTask(record, options: options, cancellation: cancellation, cache: &binaryCache))
            }
        }

        let sorted = items.sorted { lhs, rhs in
            if verdictRank(lhs.verdict) != verdictRank(rhs.verdict) {
                return verdictRank(lhs.verdict) > verdictRank(rhs.verdict)
            }
            if lhs.isInformational != rhs.isInformational {
                return !lhs.isInformational
            }
            if lhs.executableExists != rhs.executableExists {
                return !lhs.executableExists
            }
            return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
        }

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return PersistenceAuditSummary(
            scannedAt: formatter.string(from: Date()),
            items: sorted,
            wasCancelled: cancellation?.isCancelled == true,
            kernelExtensionOutcome: inventory?.installed.outcome,
            systemExtensionOutcome: inventory?.systemExtensions.outcome,
            locationStatuses: locations?.locations,
            btmOutcome: backgroundTasks.map(PersistenceBTMOutcome.init)
        )
    }

    // MARK: - Persistence (cron, shell configs, plugins, browser extensions)

    /// Tarayıcı profil klasörleri yalnızca Tam Disk Erişimi zaten verilmişse okunur; erişim hiçbir zaman istenmez.
    public static func scanPersistenceLocations(
        roots: PersistenceLocationRoots = PersistenceLocationRoots(),
        fullDiskAccessGranted: Bool = FullDiskAccess.isGranted,
        cancellation: ScanCancellationToken? = nil
    ) -> PersistenceLocationScan {
        PersistenceLocations.scan(roots: roots, allowProtectedAppData: fullDiskAccessGranted, cancellation: cancellation)
    }

    private static func auditPersistenceLocation(
        _ location: PersistenceLocationItem,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem {
        let isSignable: Bool
        switch location.kind {
        case .authorizationPlugin, .directoryServicesPlugin, .dockTilePlugin, .spotlightImporter:
            isSignable = true
        case .cronJob:
            isSignable = location.programPath != nil
        case .periodicScript, .shellConfig, .browserExtension:
            isSignable = false
        }
        let presetReason: PersistenceInformationalReason? = !location.isActiveMechanism
            ? .inactiveMechanism
            : (isSignable ? nil : .notSignable)
        return extensionItem(
            id: "location:\(location.id)",
            scope: PersistenceScope(location.kind),
            label: location.name,
            plistPath: nil,
            bundlePath: location.path,
            executablePath: location.programPath,
            declaredTeamIdentifier: nil,
            presetReason: presetReason,
            systemExtensionState: nil,
            locationDetail: PersistenceLocationDetail(
                path: location.path,
                hostPath: location.hostPath,
                identifier: location.identifier,
                version: location.version,
                command: location.command,
                schedule: location.schedule,
                user: location.user,
                browser: location.browser,
                profile: location.profile
            ),
            options: options,
            cancellation: cancellation,
            cache: &cache
        )
    }

    private static func auditBackgroundTask(
        _ record: BTMItem,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem {
        let filePath = record.filePath
        let executablePath = record.executablePath
            ?? filePath.flatMap { path in
                let url = URL(fileURLWithPath: path, isDirectory: true)
                return path.lowercased().hasSuffix(".app") ? Bundle(url: url)?.executableURL?.path : nil
            }
        let item = extensionItem(
            id: "btm:\(record.userIdentifier):\(record.identifier ?? record.uuid?.uuidString ?? record.generation.description)",
            scope: .backgroundTask,
            label: record.name ?? record.identifier ?? URL(fileURLWithPath: filePath ?? executablePath ?? "unknown").lastPathComponent,
            plistPath: filePath?.lowercased().hasSuffix(".plist") == true ? filePath : nil,
            bundlePath: filePath,
            executablePath: executablePath,
            declaredTeamIdentifier: record.teamIdentifier,
            presetReason: executablePath == nil ? .notSignable : nil,
            systemExtensionState: nil,
            options: options,
            cancellation: cancellation,
            cache: &cache
        )
        return item.withBTMDetail(PersistenceBTMDetail(record))
    }

    // MARK: - Persistence (kernel extensions & system extensions)

    private static func auditInstalledKernelExtension(
        _ kext: InstalledKernelExtension,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem {
        extensionItem(
            id: "kext:\(kext.bundlePath)",
            scope: .kernelExtension,
            label: kext.bundleIdentifier ?? URL(fileURLWithPath: kext.bundlePath).lastPathComponent,
            plistPath: kext.infoPlistPath,
            bundlePath: kext.bundlePath,
            executablePath: kext.executablePath,
            declaredTeamIdentifier: nil,
            presetReason: nil,
            systemExtensionState: nil,
            options: options,
            cancellation: cancellation,
            cache: &cache
        )
    }

    private static func auditSystemExtension(
        _ record: SystemExtensionRecord,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem {
        let stagedExists = record.stagedBundlePath.map { FileManager.default.fileExists(atPath: $0) } ?? false
        let presetReason: PersistenceInformationalReason? = !record.state.isActivated
            ? .notActivated
            : (stagedExists ? nil : .stagedBundleMissing)
        let executablePath = stagedExists
            ? record.stagedBundlePath.flatMap { Bundle(url: URL(fileURLWithPath: $0, isDirectory: true))?.executableURL?.path }
            : nil
        return extensionItem(
            id: "sysext:\(record.id)",
            scope: .systemExtension,
            label: record.displayName ?? record.identifier,
            plistPath: nil,
            bundlePath: record.stagedBundlePath,
            executablePath: executablePath,
            declaredTeamIdentifier: record.teamIdentifier,
            presetReason: presetReason,
            systemExtensionState: record.state,
            options: options,
            cancellation: cancellation,
            cache: &cache
        )
    }

    /// Uzantının varlığı bulgu değildir: hüküm yalnızca çalıştırılabilirin mevcut imza incelemesinden gelir.
    private static func extensionItem(
        id: String,
        scope: PersistenceScope,
        label: String,
        plistPath: String?,
        bundlePath: String?,
        executablePath: String?,
        declaredTeamIdentifier: String?,
        presetReason: PersistenceInformationalReason?,
        systemExtensionState: SystemExtensionState?,
        locationDetail: PersistenceLocationDetail? = nil,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem {
        let executableExists = executablePath.map { FileManager.default.fileExists(atPath: $0) } ?? false
        let reason = presetReason ?? (executableExists ? nil : .noExecutable)
        var baseline: BinaryForensicBaseline?
        if reason == nil, let executablePath {
            baseline = inspectExecutableCached(atPath: executablePath, options: options, cancellation: cancellation, cache: &cache)
        }
        return PersistenceAuditItem(
            id: id,
            scope: scope,
            label: label,
            plistPath: plistPath,
            programPath: executablePath ?? bundlePath,
            executableExists: executableExists,
            runAtLoad: false,
            isDisabled: false,
            hasDyldInsertEnv: false,
            dyldInsertValue: nil,
            isMachO: baseline?.isMachO ?? false,
            teamIdentifier: baseline?.teamIdentifier ?? declaredTeamIdentifier ?? "not set",
            authorities: baseline?.authorities ?? [],
            hasOfficialAppleChain: baseline?.hasOfficialAppleChain ?? false,
            isQuarantined: baseline?.isQuarantined ?? false,
            verdict: baseline?.verdict ?? .clean,
            findings: baseline?.findings ?? [],
            informationalReason: reason,
            systemExtensionState: systemExtensionState,
            locationDetail: locationDetail
        )
    }

    private static func auditLaunchPlist(
        at plistURL: URL,
        scope: PersistenceScope,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem? {
        let fm = FileManager.default
        let fallbackLabel = plistURL.deletingPathExtension().lastPathComponent
        var label = fallbackLabel
        var programPath: String?
        var runAtLoad = false
        var isDisabled = false
        var dyldInsertValue: String?

        if let data = try? Data(contentsOf: plistURL),
           let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
            // Skip retired empty `<dict/>` tombstone plists (e.g. Chrome Keystone -> GoogleUpdater migration stubs)
            let hasLaunchdKeys = plist["Label"] != nil
                || plist["Program"] != nil
                || plist["ProgramArguments"] != nil
                || plist["BundleProgram"] != nil
                || plist["MachServices"] != nil
                || plist["Sockets"] != nil
                || plist["EnvironmentVariables"] != nil
            if plist.isEmpty || !hasLaunchdKeys {
                return nil
            }
            if let rawLabel = plist["Label"] as? String, !rawLabel.isEmpty {
                label = rawLabel
            }
            if let program = plist["Program"] as? String, !program.isEmpty {
                programPath = program
            } else if let args = plist["ProgramArguments"] as? [String], let first = args.first, !first.isEmpty {
                programPath = first
            }
            runAtLoad = (plist["RunAtLoad"] as? Bool) ?? false
            isDisabled = (plist["Disabled"] as? Bool) ?? false
            if let env = plist["EnvironmentVariables"] as? [String: Any],
               let dyld = env["DYLD_INSERT_LIBRARIES"] as? String,
               !dyld.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                dyldInsertValue = dyld
            }
        }

        let resolvedProgram = programPath.map { expandUserPath($0) }
        let exists: Bool
        if let resolvedProgram {
            exists = fm.fileExists(atPath: resolvedProgram)
        } else {
            exists = false
        }

        var baseline: BinaryForensicBaseline?
        if let resolvedProgram, exists {
            baseline = inspectExecutableCached(atPath: resolvedProgram, options: options, cancellation: cancellation, cache: &cache)
        }

        var findings: [ForensicFinding] = baseline?.findings ?? []
        let plistQuarantined = ForensicScanner.hasQuarantineAttribute(at: plistURL.path)
        let isQuarantined = (baseline?.isQuarantined ?? false) || plistQuarantined

        if let dyldInsertValue {
            findings.insert(
                ForensicFinding(
                    severity: .critical,
                    titleKey: .persistencePlistDyldEnv,
                    descKey: .runningDyldEnvDetected,
                    detailSuffix: dyldInsertValue
                ),
                at: 0
            )
        }

        if let resolvedProgram, !exists {
            findings.append(
                ForensicFinding(
                    severity: .warning,
                    titleKey: .persistenceExecutableMissing,
                    descKey: .persistenceExecutableMissing,
                    detailSuffix: resolvedProgram
                )
            )
        }

        let hasOfficialChain = baseline?.hasOfficialAppleChain ?? false
        if plistQuarantined && !(baseline?.isQuarantined ?? false) {
            findings.append(
                ForensicFinding(
                    severity: hasOfficialChain ? .info : .warning,
                    titleKey: .fieldQuarantine,
                    descKey: .valueQuarantined,
                    detailSuffix: " (\(plistURL.lastPathComponent))"
                )
            )
        }

        let deceptiveNames = OpenSafety.collectDeceptiveNames(
            in: [label, plistURL.lastPathComponent] + (resolvedProgram.map { [URL(fileURLWithPath: $0).lastPathComponent] } ?? [])
        )
        if !deceptiveNames.isEmpty {
            findings.append(
                ForensicFinding(
                    severity: .warning,
                    titleKey: .findingNameSpoofingTitle,
                    descKey: .findingNameSpoofingDesc,
                    detailSuffix: deceptiveNames.joined(separator: ", ")
                )
            )
        }

        let verdict: IntegrityVerdict
        if dyldInsertValue != nil || baseline?.verdict == .tampered || findings.contains(where: { $0.severity == .critical }) {
            verdict = .tampered
        } else if !exists || (isQuarantined && !hasOfficialChain) || !deceptiveNames.isEmpty || baseline?.verdict == .warning || findings.contains(where: { $0.severity == .warning }) {
            verdict = .warning
        } else {
            verdict = .clean
        }

        return PersistenceAuditItem(
            id: plistURL.path,
            scope: scope,
            label: label,
            plistPath: plistURL.path,
            programPath: resolvedProgram,
            executableExists: exists,
            runAtLoad: runAtLoad,
            isDisabled: isDisabled,
            hasDyldInsertEnv: dyldInsertValue != nil,
            dyldInsertValue: dyldInsertValue,
            isMachO: baseline?.isMachO ?? false,
            teamIdentifier: baseline?.teamIdentifier ?? "not set",
            authorities: baseline?.authorities ?? [],
            hasOfficialAppleChain: baseline?.hasOfficialAppleChain ?? false,
            isQuarantined: isQuarantined,
            verdict: verdict,
            findings: findings
        )
    }

    private static func auditPrivilegedHelper(
        at helperURL: URL,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> PersistenceAuditItem {
        let baseline = inspectExecutableCached(atPath: helperURL.path, options: options, cancellation: cancellation, cache: &cache)
        var findings = baseline.findings
        let deceptiveNames = OpenSafety.collectDeceptiveNames(in: [helperURL.lastPathComponent])
        if !deceptiveNames.isEmpty {
            findings.append(
                ForensicFinding(
                    severity: .warning,
                    titleKey: .findingNameSpoofingTitle,
                    descKey: .findingNameSpoofingDesc,
                    detailSuffix: deceptiveNames.joined(separator: ", ")
                )
            )
        }
        let verdict: IntegrityVerdict
        if baseline.verdict == .tampered {
            verdict = .tampered
        } else if (baseline.isQuarantined && !baseline.hasOfficialAppleChain) || baseline.isUnsigned || !deceptiveNames.isEmpty || baseline.verdict == .warning {
            if baseline.isUnsigned {
                findings.append(
                    ForensicFinding(
                        severity: .warning,
                        titleKey: .findingUnsignedBundledLibTitle,
                        descKey: .findingUnsignedBundledLibDesc,
                        detailSuffix: helperURL.lastPathComponent
                    )
                )
            }
            verdict = .warning
        } else {
            verdict = .clean
        }

        return PersistenceAuditItem(
            id: helperURL.path,
            scope: .privilegedHelper,
            label: helperURL.lastPathComponent,
            plistPath: nil,
            programPath: helperURL.path,
            executableExists: true,
            runAtLoad: true,
            isDisabled: false,
            hasDyldInsertEnv: false,
            dyldInsertValue: nil,
            isMachO: baseline.isMachO,
            teamIdentifier: baseline.teamIdentifier,
            authorities: baseline.authorities,
            hasOfficialAppleChain: baseline.hasOfficialAppleChain,
            isQuarantined: baseline.isQuarantined,
            verdict: verdict,
            findings: findings
        )
    }

    // MARK: - Running Processes (Darwin proc_listallpids + KERN_PROCARGS2)

    /// `onlyPIDs` verilirse denetim yalnızca bu süreçlerle sınırlanır (`nil` = tüm süreçler);
    /// testlerin her çağrıda tüm sistemi taramaması içindir.
    public static func auditRunningProcesses(
        options: ScanOptions = ScanOptions(),
        cancellation: ScanCancellationToken? = nil,
        maxConcurrentExecScans: Int = 8,
        includeOpenFiles: Bool = false,
        eventTapSnapshot: EventTapList.ReadResult? = nil,
        onlyPIDs: Set<Int32>? = nil,
        onProgress: (@Sendable (_ index: Int, _ total: Int, _ processName: String) -> Void)? = nil
    ) -> RunningProcessesAuditSummary {
        let rawProcesses = enumerateProcesses().filter { onlyPIDs?.contains($0.pid) ?? true }
        var uniquePaths: [String] = []
        var seenPaths: Set<String> = []

        for proc in rawProcesses where !proc.executablePath.isEmpty {
            let std = URL(fileURLWithPath: proc.executablePath).standardizedFileURL.path
            if !seenPaths.contains(std) {
                seenPaths.insert(std)
                uniquePaths.append(std)
            }
        }

        final class ExecCacheBox: @unchecked Sendable {
            private let lock = NSLock()
            private var map: [String: BinaryForensicBaseline] = [:]
            private var cursor = 0

            func nextPath(from list: [String]) -> (index: Int, path: String)? {
                lock.withLock {
                    guard cursor < list.count else { return nil }
                    let idx = cursor
                    cursor += 1
                    return (idx, list[idx])
                }
            }

            func store(_ baseline: BinaryForensicBaseline, for path: String) {
                lock.withLock { map[path] = baseline }
            }

            func lookup(_ path: String) -> BinaryForensicBaseline? {
                lock.withLock { map[path] }
            }
        }

        let snapshotUniquePaths = uniquePaths
        let cacheBox = ExecCacheBox()
        let workerCount = max(1, min(maxConcurrentExecScans, snapshotUniquePaths.count))
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "com.babadogantech.verificator.process-audit", attributes: .concurrent)

        for _ in 0..<workerCount {
            group.enter()
            queue.async {
                defer { group.leave() }
                while let next = cacheBox.nextPath(from: snapshotUniquePaths) {
                    if cancellation?.isCancelled == true { break }
                    let execName = URL(fileURLWithPath: next.path).lastPathComponent
                    onProgress?(next.index + 1, snapshotUniquePaths.count, execName)
                    let baseline = inspectProcessExecutable(atPath: next.path, options: options, cancellation: cancellation)
                    cacheBox.store(baseline, for: next.path)
                }
            }
        }
        group.wait()

        let socketsByPid = cancellation?.isCancelled == true
            ? [:]
            : KernelSocketList.socketsByPID(forPids: rawProcesses.map(\.pid))

        // Olay dinleyicileri tur başına bir kez okunur (`eventTapSnapshot` testlerde listeyi enjekte eder).
        // Yalnızca bilgi amaçlıdır: aşağıdaki hüküm ve bulgu mantığına girmez.
        let tapsByInstallerPid: [Int32: [EventTapInfo]]
        let eventTapsAvailable: Bool
        switch eventTapSnapshot ?? EventTapList.read() {
        case .taps(let taps):
            tapsByInstallerPid = Dictionary(grouping: taps, by: \.tappingPID)
            eventTapsAvailable = true
        case .unavailable:
            tapsByInstallerPid = [:]
            eventTapsAvailable = false
        }

        final class ProcessResultBox: @unchecked Sendable {
            private let lock = NSLock()
            private var cursor = 0
            private var collected: [RunningProcessItem] = []

            init(capacity: Int) {
                collected.reserveCapacity(capacity)
            }

            func nextEntry(from list: [RawProcessEntry]) -> RawProcessEntry? {
                lock.withLock {
                    guard cursor < list.count else { return nil }
                    let idx = cursor
                    cursor += 1
                    return list[idx]
                }
            }

            func append(_ item: RunningProcessItem) {
                lock.withLock { collected.append(item) }
            }

            func allItems() -> [RunningProcessItem] {
                lock.withLock { collected }
            }
        }

        let liveBox = ProcessResultBox(capacity: rawProcesses.count)
        let liveGroup = DispatchGroup()
        let liveWorkers = max(1, min(maxConcurrentExecScans, rawProcesses.count))

        for _ in 0..<liveWorkers {
            liveGroup.enter()
            queue.async {
                defer { liveGroup.leave() }
                while let proc = liveBox.nextEntry(from: rawProcesses) {
                    if cancellation?.isCancelled == true { break }
                    let stdPath = URL(fileURLWithPath: proc.executablePath).standardizedFileURL.path
                    let baseline = cacheBox.lookup(stdPath) ?? BinaryForensicBaseline(
                        teamIdentifier: "not set",
                        authorities: [],
                        hasOfficialAppleChain: false,
                        isAdhoc: false,
                        isUnsigned: true,
                        isQuarantined: false,
                        isMachO: false,
                        verdict: .warning,
                        findings: []
                    )
                    let enclosingApp = enclosingAppBundlePath(forExecutablePath: proc.executablePath)
                    let parentInfo = LiveProcessInspector.parentProcess(of: proc.pid)
                    let liveVerification = LiveProcessInspector.verifyLiveProcess(
                        pid: proc.pid,
                        executablePath: proc.executablePath,
                        parentHasOfficialChain: baseline.hasOfficialAppleChain,
                        isParentAdhoc: baseline.isAdhoc
                    )

                    var findings = baseline.findings
                    if !proc.dyldInsertLibraries.isEmpty {
                        findings.insert(
                            ForensicFinding(
                                severity: .critical,
                                titleKey: .persistencePlistDyldEnv,
                                descKey: .runningDyldEnvDetected,
                                detailSuffix: proc.dyldInsertLibraries.joined(separator: ":")
                            ),
                            at: 0
                        )
                    }
                    if liveVerification.hasDynamicSignatureMismatch {
                        findings.insert(
                            ForensicFinding(
                                severity: .critical,
                                titleKey: .runningDynamicSigMismatchTitle,
                                descKey: .runningDynamicSigMismatchDesc
                            ),
                            at: 0
                        )
                    }
                    if !liveVerification.unsignedMappedLibraries.isEmpty {
                        findings.append(
                            ForensicFinding(
                                severity: .warning,
                                titleKey: .runningUnsignedMappedLibTitle,
                                descKey: .runningUnsignedMappedLibDesc,
                                detailSuffix: liveVerification.unsignedMappedLibraries.joined(separator: ", ")
                            )
                        )
                    }

                    let deceptiveNames = OpenSafety.collectDeceptiveNames(
                        in: [proc.name, URL(fileURLWithPath: proc.executablePath).lastPathComponent]
                    )
                    if !deceptiveNames.isEmpty {
                        findings.append(
                            ForensicFinding(
                                severity: .warning,
                                titleKey: .findingNameSpoofingTitle,
                                descKey: .findingNameSpoofingDesc,
                                detailSuffix: deceptiveNames.joined(separator: ", ")
                            )
                        )
                    }

                    let verdict: IntegrityVerdict
                    if !proc.dyldInsertLibraries.isEmpty || baseline.verdict == .tampered || liveVerification.hasDynamicSignatureMismatch {
                        verdict = .tampered
                    } else if (baseline.isQuarantined && !baseline.hasOfficialAppleChain) || !deceptiveNames.isEmpty || baseline.verdict == .warning || !liveVerification.unsignedMappedLibraries.isEmpty {
                        verdict = .warning
                    } else {
                        verdict = .clean
                    }

                    // Açık dosyalar yalnızca açıkça istendiğinde toplanır (çoğu yol kullanıcının ev dizinindedir).
                    var openFiles: ProcessOpenFiles.Listing?
                    var openFilesFailure: ProcessOpenFiles.Failure?
                    if includeOpenFiles {
                        switch ProcessOpenFiles.read(pid: proc.pid) {
                        case .files(let listing): openFiles = listing
                        case .unreadable(let failure, _): openFilesFailure = failure
                        }
                    }

                    liveBox.append(
                        RunningProcessItem(
                            pid: proc.pid,
                            name: proc.name,
                            executablePath: proc.executablePath,
                            bundlePath: enclosingApp,
                            teamIdentifier: baseline.teamIdentifier,
                            authorities: baseline.authorities,
                            hasOfficialAppleChain: baseline.hasOfficialAppleChain,
                            isQuarantined: baseline.isQuarantined,
                            dyldInsertLibraries: proc.dyldInsertLibraries,
                            envReadable: proc.envReadable,
                            parentPid: parentInfo?.pid,
                            parentName: parentInfo?.name,
                            dynamicSignatureMismatch: liveVerification.hasDynamicSignatureMismatch,
                            unsignedMappedLibraries: liveVerification.unsignedMappedLibraries,
                            networkSockets: socketsByPid[proc.pid] ?? [],
                            eventTaps: tapsByInstallerPid[proc.pid] ?? [],
                            openFiles: openFiles,
                            openFilesFailure: openFilesFailure,
                            verdict: verdict,
                            findings: findings
                        )
                    )
                }
            }
        }
        liveGroup.wait()
        let items = liveBox.allItems()

        let sorted = items.sorted { lhs, rhs in
            if verdictRank(lhs.verdict) != verdictRank(rhs.verdict) {
                return verdictRank(lhs.verdict) > verdictRank(rhs.verdict)
            }
            if lhs.dyldInsertLibraries.isEmpty != rhs.dyldInsertLibraries.isEmpty {
                return !lhs.dyldInsertLibraries.isEmpty
            }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return RunningProcessesAuditSummary(
            scannedAt: formatter.string(from: Date()),
            items: sorted,
            uniqueBinariesCount: uniquePaths.count,
            wasCancelled: cancellation?.isCancelled == true,
            eventTapsAvailable: eventTapsAvailable
        )
    }

    /// İstek üzerine tek bir sürecin açık dosyalarını okur. Taramadan sonra PID başka bir sürece
    /// geçmiş olabileceğinden önce yürütülebilir yolun tarama anındakiyle aynı olduğu doğrulanır;
    /// değilse yanlış sürecin dosyalarını göstermek yerine "süreç bulunamadı" döner.
    public static func readOpenFiles(
        for item: RunningProcessItem,
        limit: Int = ProcessOpenFiles.defaultLimit
    ) -> ProcessOpenFiles.ReadResult {
        var pathBuffer = [CChar](repeating: 0, count: 4096)
        let pathLen = proc_pidpath(item.pid, &pathBuffer, UInt32(pathBuffer.count))
        let currentPath = pathBuffer.withUnsafeBufferPointer { ptr -> String in
            let rawBytes = UnsafeRawBufferPointer(start: ptr.baseAddress, count: Int(max(0, pathLen)))
            return String(decoding: rawBytes, as: UTF8.self)
        }
        guard currentPath == item.executablePath else {
            return .unreadable(.processNotFound, errno: ESRCH)
        }
        return ProcessOpenFiles.read(pid: item.pid, limit: limit)
    }

    private struct RawProcessEntry {
        let pid: Int32
        let name: String
        let executablePath: String
        let dyldInsertLibraries: [String]
        let envReadable: Bool
    }

    private static func enumerateProcesses() -> [RawProcessEntry] {
        // proc_listallpids returns the number of PID entries (unlike proc_listpids which returns byte count).
        let estimatedCount = proc_listallpids(nil, 0)
        guard estimatedCount > 0 else { return [] }
        let capacity = Int(estimatedCount) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let actualCount = pids.withUnsafeMutableBytes { buf in
            proc_listallpids(buf.baseAddress, Int32(buf.count))
        }
        guard actualCount > 0 else { return [] }
        let count = min(capacity, Int(actualCount))

        var result: [RawProcessEntry] = []
        result.reserveCapacity(count)

        var pathBuffer = [CChar](repeating: 0, count: 4096)
        for idx in 0..<count {
            let pid = pids[idx]
            guard pid > 0 else { continue }
            let pathLen = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
            guard pathLen > 0 else { continue }
            let path = pathBuffer.withUnsafeBufferPointer { ptr -> String in
                let rawBytes = UnsafeRawBufferPointer(start: ptr.baseAddress, count: Int(pathLen))
                return String(decoding: rawBytes, as: UTF8.self)
            }
            guard !path.isEmpty else { continue }
            let procName = URL(fileURLWithPath: path).lastPathComponent
            let envInfo = readDyldInsertEnv(for: pid)
            result.append(
                RawProcessEntry(
                    pid: pid,
                    name: procName,
                    executablePath: path,
                    dyldInsertLibraries: envInfo.libraries,
                    envReadable: envInfo.readable
                )
            )
        }
        return result
    }

    internal static func readDyldInsertEnv(for pid: Int32) -> (libraries: [String], readable: Bool) {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: Int = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return ([], false)
        }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return ([], false)
        }

        let data = Data(buffer.prefix(size))
        let argc = data.withUnsafeBytes { raw -> Int32 in
            raw.loadUnaligned(as: Int32.self)
        }
        guard argc >= 0 && argc < 8192 else {
            return ([], false)
        }

        var cursor = MemoryLayout<Int32>.size

        // Skip executable path
        while cursor < data.count && data[cursor] != 0 { cursor += 1 }
        // Skip trailing NUL padding between exec_path and argv[0]
        while cursor < data.count && data[cursor] == 0 { cursor += 1 }

        // Skip argv[0..<argc]
        for _ in 0..<argc {
            while cursor < data.count && data[cursor] != 0 { cursor += 1 }
            if cursor < data.count { cursor += 1 }
        }

        var libraries: [String] = []
        while cursor < data.count {
            let start = cursor
            while cursor < data.count && data[cursor] != 0 { cursor += 1 }
            if cursor > start {
                let entry = String(decoding: data[start..<cursor], as: UTF8.self)
                if let range = entry.range(of: "DYLD_INSERT_LIBRARIES=") {
                    let rawVal = String(entry[range.upperBound...])
                    let parts = rawVal
                        .split(separator: ":")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }
                    libraries.append(contentsOf: parts)
                }
            }
            if cursor < data.count { cursor += 1 }
        }
        return (libraries, true)
    }

    // MARK: - Shared Forensic Helpers (0% FP Calibration)

    private static func inspectExecutableCached(
        atPath path: String,
        options: ScanOptions,
        cancellation: ScanCancellationToken?,
        cache: inout [String: BinaryForensicBaseline]
    ) -> BinaryForensicBaseline {
        let std = URL(fileURLWithPath: path).standardizedFileURL.path
        if let cached = cache[std] {
            return cached
        }
        let baseline = inspectProcessExecutable(atPath: std, options: options, cancellation: cancellation)
        cache[std] = baseline
        return baseline
    }

    private static func inspectProcessExecutable(
        atPath path: String,
        options: ScanOptions,
        cancellation: ScanCancellationToken?
    ) -> BinaryForensicBaseline {
        let url = URL(fileURLWithPath: path)
        let isMachO = ForensicScanner.isMachOBinary(at: url)
        let bundlePath = enclosingAppBundlePath(forExecutablePath: path)
        let quarantineTarget = bundlePath ?? path
        let isQuarantined = ForensicScanner.hasQuarantineAttribute(at: quarantineTarget, executablePath: path)

        guard isMachO else {
            let findings: [ForensicFinding] = isQuarantined
                ? [ForensicFinding(severity: .warning, titleKey: .fieldQuarantine, descKey: .valueQuarantined)]
                : []
            return BinaryForensicBaseline(
                teamIdentifier: "not set",
                authorities: [],
                hasOfficialAppleChain: false,
                isAdhoc: false,
                isUnsigned: false,
                isQuarantined: isQuarantined,
                isMachO: false,
                verdict: isQuarantined ? .warning : .clean,
                findings: findings
            )
        }

        let sigTarget = bundlePath ?? path
        let (sig, _) = ForensicScanner.parseSignature(for: sigTarget, cancellation: cancellation)

        var findings: [ForensicFinding] = []
        var verdict: IntegrityVerdict = .clean

        // Gömülü sertifika adları tek başına kanıt değildir: resmi zincir, ikilinin kendi imzası ve kod sayfaları
        // `anchor apple generic` ile doğrulandıktan sonra geçerli sayılır (yerinde yamalanmış ikili temiz listelenmez).
        var hasOfficialAppleChain = sig.hasOfficialAppleChain
        var officialSignatureFailure: String?
        if hasOfficialAppleChain && cancellation?.isCancelled != true {
            switch ForensicScanner.validateAppleAnchoredExecutable(atPath: path) {
            case .valid:
                break
            case .notAppleAnchored:
                hasOfficialAppleChain = false
            case .invalid(let detail):
                officialSignatureFailure = detail
            }
        }

        if let officialSignatureFailure {
            findings.append(
                ForensicFinding(
                    severity: .critical,
                    titleKey: .findingVerifyFailedTitle,
                    descKey: .findingVerifyFailedDesc,
                    detailSuffix: officialSignatureFailure
                )
            )
            verdict = .tampered
        } else if !sig.authorities.isEmpty && !sig.hasOfficialAppleChain {
            findings.append(
                ForensicFinding(
                    severity: .critical,
                    titleKey: .findingUnofficialAuthorityTitle,
                    descKey: .findingUnofficialAuthorityDesc,
                    detailSuffix: sig.authorities.joined(separator: " → ")
                )
            )
            verdict = .tampered
        } else if !hasOfficialAppleChain {
            // Only inspect codesign verify / hook symbols when not protected by official Apple root chain.
            let verification = ForensicScanner.verifyCodeSignature(
                at: path,
                isUnsigned: sig.isUnsigned,
                isAdhoc: sig.isAdhoc,
                timeoutSeconds: ForensicScanner.executableVerifyTimeoutSeconds,
                cancellation: cancellation
            )
            ForensicScanner.appendVerificationFindings(verification.outcome, findings: &findings)
            if case .failed(let detail) = verification.outcome, !detail.isEmpty {
                verdict = .tampered
            } else {
                if case .timedOut = verification.outcome, verdict == .clean {
                    verdict = .warning
                }
                if case .adhocUnsealedBundle = verification.outcome, verdict == .clean {
                    verdict = .warning
                }
                let analysis = ForensicScanner.analyzeMachOHooks(
                    binaryPath: path,
                    libraryName: url.lastPathComponent,
                    isDylib: false,
                    parentHasOfficialChain: false,
                    extractTargetStrings: options.extractTargetStrings,
                    cancellation: cancellation
                )
                if analysis.isInjectedCrack {
                    verdict = .tampered
                    if analysis.categories.contains(where: { $0.categoryKey == .symbolCatMemory }) {
                        findings.append(ForensicFinding(severity: .critical, titleKey: .findingMachPatchingTitle, descKey: .findingMachPatchingDesc))
                    }
                    if analysis.categories.contains(where: { $0.categoryKey == .symbolCatDyld }) {
                        findings.append(ForensicFinding(severity: .critical, titleKey: .findingDyldSlideTitle, descKey: .findingDyldSlideDesc))
                    }
                }
            }
        }

        if isQuarantined {
            findings.append(
                ForensicFinding(
                    severity: .warning,
                    titleKey: .fieldQuarantine,
                    descKey: .valueQuarantined
                )
            )
            if verdict == .clean {
                verdict = .warning
            }
        }

        return BinaryForensicBaseline(
            teamIdentifier: sig.teamId,
            authorities: sig.authorities,
            hasOfficialAppleChain: hasOfficialAppleChain,
            isAdhoc: sig.isAdhoc,
            isUnsigned: sig.isUnsigned,
            isQuarantined: isQuarantined,
            isMachO: true,
            verdict: verdict,
            findings: findings
        )
    }

    public static func enclosingAppBundlePath(forExecutablePath path: String) -> String? {
        let components = URL(fileURLWithPath: path).standardizedFileURL.pathComponents
        for idx in stride(from: components.count - 1, through: 0, by: -1) {
            if components[idx].lowercased().hasSuffix(".app") {
                return NSString.path(withComponents: Array(components.prefix(idx + 1)))
            }
        }
        return nil
    }

    private static func expandUserPath(_ path: String) -> String {
        if path.hasPrefix("~/") {
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            return home + String(path.dropFirst(1))
        }
        return path
    }

    private static func verdictRank(_ verdict: IntegrityVerdict) -> Int {
        switch verdict {
        case .clean: return 0
        case .warning: return 1
        case .tampered: return 2
        }
    }
}
