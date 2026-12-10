// SPDX-License-Identifier: GPL-3.0-only
import AppKit
import VerificatorCore
import SwiftUI

private enum RunningProcessFilter: String, CaseIterable, Identifiable {
    case all
    case issues
    case dyldEnv
    case sockets
    case keyboardTaps

    var id: String { rawValue }

    var titleKey: LKey {
        switch self {
        case .all: return .filterAll
        case .issues: return .runningFilterIssues
        case .dyldEnv: return .runningFilterDyldEnv
        case .sockets: return .runningFilterSockets
        case .keyboardTaps: return .runningFilterKeyboardTaps
        }
    }
}

private enum PersistenceFilter: String, CaseIterable, Identifiable {
    case all
    case issues
    case missing
    case extensions
    case otherLocations

    var id: String { rawValue }

    var titleKey: LKey {
        switch self {
        case .all: return .filterAll
        case .issues: return .persistenceFilterIssues
        case .missing: return .persistenceFilterMissing
        case .extensions: return .persistenceFilterExtensions
        case .otherLocations: return .persistenceFilterOtherLocations
        }
    }
}

struct RunningProcessesAuditView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppSettings.self) private var settings
    @State private var searchText = ""
    @State private var filter: RunningProcessFilter = .all
    /// Yalnızca kullanıcının istediği süreçler için, istek anında okunan açık dosya sonuçları (PID → sonuç).
    @State private var openFilesByPID: [Int32: ProcessOpenFiles.ReadResult] = [:]

    var body: some View {
        VStack(spacing: 0) {
            if model.isScanningRunning {
                scanningView
            } else if let summary = model.runningSummary {
                resultsView(summary)
            } else {
                emptyView
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        // Yeni taramada PID'ler başka süreçlere ait olabilir; eski sonuçlar gösterilmez.
        .onChange(of: model.isScanningRunning) {
            openFilesByPID = [:]
        }
    }

    private var emptyView: some View {
        VStack(spacing: 16) {
            Image(systemName: "cpu")
                .font(.system(size: 52))
                .foregroundStyle(.blue)
            Text(settings.t(.runningTitle))
                .font(.title2.bold())
            Text(settings.t(.runningEmptyHint))
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 580)
            Button {
                model.startRunningProcessesScan()
            } label: {
                Label(settings.t(.runningScanButton), systemImage: "play.fill")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(32)
    }

    private var scanningView: some View {
        VStack(spacing: 14) {
            let total = max(1, model.runningProgress.total)
            ProgressView(value: Double(model.runningProgress.current), total: Double(total))
                .frame(maxWidth: 360)
            Text(settings.t(.runningScanningProgress, model.runningProgress.current, model.runningProgress.total))
                .font(.headline)
            if !model.runningProgress.name.isEmpty {
                Text(model.runningProgress.name)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            Button(role: .cancel) {
                model.cancelRunningProcessesScan()
            } label: {
                Label(settings.t(.actionCancelScan), systemImage: "xmark.circle")
            }
            .buttonStyle(.bordered)
        }
        .padding(32)
    }

    @ViewBuilder
    private func resultsView(_ summary: RunningProcessesAuditSummary) -> some View {
        let filtered = filteredItems(from: summary)

        VStack(spacing: 0) {
            HStack(spacing: 10) {
                TextField(settings.t(.runningSearchPlaceholder), text: $searchText)
                    .textFieldStyle(.roundedBorder)

                Picker("", selection: $filter) {
                    ForEach(RunningProcessFilter.allCases) { item in
                        Text(settings.t(item.titleKey)).tag(item)
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 180)

                Button {
                    model.startRunningProcessesScan()
                } label: {
                    Label(settings.t(.runningRescanButton), systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            HStack {
                Text(
                    settings.t(
                        .runningSummaryStats,
                        summary.totalCount,
                        summary.cleanCount,
                        summary.warningCount,
                        summary.tamperedCount,
                        summary.uniqueBinariesCount
                    )
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                if summary.processesWithSocketsCount > 0 {
                    TagCapsule(
                        text: "\(settings.t(.runningFilterSockets)): \(summary.processesWithSocketsCount)",
                        color: .blue
                    )
                }
                if !summary.eventTapsAvailable {
                    TagCapsule(text: settings.t(.runningEventTapsUnavailable), color: .secondary)
                } else if summary.keyboardTapProcessCount > 0 {
                    TagCapsule(
                        text: "\(settings.t(.runningFilterKeyboardTaps)): \(summary.keyboardTapProcessCount)",
                        color: .blue
                    )
                }
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 8)

            Divider()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    ForEach(filtered) { proc in
                        processCard(proc)
                    }
                }
                .padding(16)
            }
        }
    }

    private func filteredItems(from summary: RunningProcessesAuditSummary) -> [RunningProcessItem] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return summary.items.filter { item in
            switch filter {
            case .all:
                break
            case .issues:
                if item.verdict == .clean && item.dyldInsertLibraries.isEmpty { return false }
            case .dyldEnv:
                if item.dyldInsertLibraries.isEmpty { return false }
            case .sockets:
                if item.networkSockets.isEmpty { return false }
            case .keyboardTaps:
                if !item.hasEnabledKeyboardTap { return false }
            }

            if query.isEmpty { return true }
            return item.name.localizedCaseInsensitiveContains(query)
                || "\(item.pid)".contains(query)
                || item.executablePath.localizedCaseInsensitiveContains(query)
                || item.teamIdentifier.localizedCaseInsensitiveContains(query)
                || item.networkSockets.contains { $0.endpointSummary.localizedCaseInsensitiveContains(query) }
        }
    }

    private func processCard(_ proc: RunningProcessItem) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VerdictBadgeIcon(verdict: proc.verdict)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(OpenSafety.visibleName(proc.name))
                        .font(.subheadline.bold())
                    Text(settings.t(.runningColPid, Int(proc.pid)))
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())

                    if let parentName = proc.parentName, let parentPid = proc.parentPid {
                        Text(settings.t(.runningParentProcessLabel, parentName, Int(parentPid)))
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }

                    if proc.teamIdentifier != "not set" {
                        Text(proc.teamIdentifier)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }

                    if proc.isQuarantined {
                        TagCapsule(text: settings.t(.valueQuarantined), color: .orange)
                    }

                    if proc.dynamicSignatureMismatch {
                        TagCapsule(text: settings.t(.runningDynamicSigMismatchTitle), color: .red)
                    }

                    if !proc.unsignedMappedLibraries.isEmpty {
                        TagCapsule(text: settings.t(.runningUnsignedMappedLibTitle), color: .orange)
                    }

                    if !proc.envReadable {
                        TagCapsule(text: settings.t(.runningEnvUnreadable), color: .secondary)
                    }

                    if proc.networkSockets.contains(where: \.isListening) {
                        TagCapsule(text: settings.t(.runningSocketListeningBadge), color: .blue)
                    }

                    if proc.hasEnabledKeyboardTap {
                        TagCapsule(text: settings.t(.runningEventTapKeyboardBadge), color: .blue)
                    }
                }

                Text(proc.executablePath)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                if !proc.networkSockets.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(settings.t(.runningSocketsSection) + " (\(proc.networkSockets.count))")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.blue)
                        ForEach(Array(proc.networkSockets.prefix(6))) { sock in
                            Text(sock.endpointSummary)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        if proc.networkSockets.count > 6 {
                            Text("+\(proc.networkSockets.count - 6)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .padding(.top, 2)
                }

                if !proc.eventTaps.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(settings.t(.runningEventTapsSection) + " (\(proc.eventTaps.count))")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.blue)
                        ForEach(proc.eventTaps) { tap in
                            Text(eventTapSummary(tap))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.top, 2)
                }

                if !proc.dyldInsertLibraries.isEmpty {
                    Text(settings.t(.runningDyldEnvDetected, proc.dyldInsertLibraries.joined(separator: ":")))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }

                if !proc.unsignedMappedLibraries.isEmpty {
                    Text(settings.t(.runningUnsignedMappedLibDesc) + proc.unsignedMappedLibraries.joined(separator: ", "))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.orange)
                        .textSelection(.enabled)
                }

                if !proc.authorities.isEmpty {
                    Text(proc.authorities.joined(separator: " → "))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                openFilesSection(proc)
            }

            Spacer()

            Button {
                model.inspectSystemAuditTarget(at: proc.inspectionTargetPath)
            } label: {
                Label(settings.t(.runningOpenInInspector), systemImage: "magnifyingglass")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(10)
        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
    }

    /// Tek bir olay dinleyicisinin yerelleştirilmiş, tek satırlık bilgi özeti.
    private func eventTapSummary(_ tap: EventTapInfo) -> String {
        let mode: LKey = switch tap.mode {
        case .listenOnly: .runningEventTapModeListenOnly
        case .activeFilter: .runningEventTapModeActiveFilter
        case .unknown: .runningEventTapModeUnknown
        }
        return [
            "#\(tap.tapID)",
            settings.t(tap.isEnabled ? .runningEventTapEnabled : .runningEventTapDisabled),
            settings.t(mode),
            tap.isSystemWide ? settings.t(.runningEventTapSystemWide) : settings.t(.runningEventTapTargetPid, Int(tap.targetPID)),
            settings.t(tap.coversKeyboardEvents ? .runningEventTapKeyboard : .runningEventTapNoKeyboard),
        ].joined(separator: " · ")
    }

    /// Açık dosyalar varsayılan olarak toplanmaz; kullanıcı istediğinde yalnızca bu süreç için okunur.
    @ViewBuilder
    private func openFilesSection(_ proc: RunningProcessItem) -> some View {
        let result = openFilesByPID[proc.pid]

        Button {
            // Tek süreç okuması milisaniyenin altındadır; alt süreç başlatmaz ve izin istemi göstermez.
            openFilesByPID[proc.pid] = result == nil ? SystemAudit.readOpenFiles(for: proc) : nil
        } label: {
            Label(
                settings.t(result == nil ? .runningOpenFilesShow : .runningOpenFilesHide),
                systemImage: result == nil ? "doc.text.magnifyingglass" : "chevron.up"
            )
        }
        .buttonStyle(.link)
        .controlSize(.small)
        .padding(.top, 2)

        switch result {
        case .files(let listing) where listing.paths.isEmpty:
            Text(settings.t(.runningOpenFilesNone))
                .font(.caption2)
                .foregroundStyle(.secondary)
        case .files(let listing):
            VStack(alignment: .leading, spacing: 2) {
                Text(settings.t(.runningOpenFilesSection) + " (\(listing.paths.count))")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.blue)
                ForEach(listing.paths, id: \.self) { path in
                    Text(OpenSafety.visibleName(path))
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                if listing.isTruncated {
                    Text(settings.t(.runningOpenFilesTruncated, listing.paths.count))
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        case .unreadable(.permissionDenied, _):
            Text(settings.t(.runningOpenFilesDenied))
                .font(.caption2)
                .foregroundStyle(.secondary)
        case .unreadable:
            Text(settings.t(.runningOpenFilesUnreadable))
                .font(.caption2)
                .foregroundStyle(.secondary)
        case nil:
            EmptyView()
        }
    }
}

struct PersistenceAuditView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppSettings.self) private var settings
    @State private var searchText = ""
    @State private var filter: PersistenceFilter = .all

    var body: some View {
        VStack(spacing: 0) {
            if model.isScanningPersistence {
                scanningView
            } else if let summary = model.persistenceSummary {
                resultsView(summary)
            } else {
                emptyView
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            model.refreshSystemSecurityStatus()
        }
    }

    @ViewBuilder
    private var fdaBanner: some View {
        if !model.isFullDiskAccessGranted {
            HStack(spacing: 10) {
                Image(systemName: "lock.trianglebadge.exclamationmark")
                    .foregroundStyle(.orange)
                Text(settings.t(.fdaPersistenceHint))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button(settings.t(.fdaOpenSettings)) {
                    FullDiskAccess.openSystemSettings()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(10)
            .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    private var emptyView: some View {
        VStack(spacing: 16) {
            Image(systemName: "checklist")
                .font(.system(size: 52))
                .foregroundStyle(.blue)
            Text(settings.t(.persistenceTitle))
                .font(.title2.bold())
            Text(settings.t(.persistenceEmptyHint))
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 580)
            fdaBanner
                .frame(maxWidth: 580)
            Button {
                model.startPersistenceScan()
            } label: {
                Label(settings.t(.persistenceScanButton), systemImage: "play.fill")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(32)
    }

    private var scanningView: some View {
        VStack(spacing: 14) {
            let total = max(1, model.persistenceProgress.total)
            ProgressView(value: Double(model.persistenceProgress.current), total: Double(total))
                .frame(maxWidth: 360)
            Text(settings.t(.persistenceScanningProgress, model.persistenceProgress.current, model.persistenceProgress.total))
                .font(.headline)
            if !model.persistenceProgress.name.isEmpty {
                Text(model.persistenceProgress.name)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            Button(role: .cancel) {
                model.cancelPersistenceScan()
            } label: {
                Label(settings.t(.actionCancelScan), systemImage: "xmark.circle")
            }
            .buttonStyle(.bordered)
        }
        .padding(32)
    }

    @ViewBuilder
    private func resultsView(_ summary: PersistenceAuditSummary) -> some View {
        let filtered = filteredItems(from: summary)

        VStack(spacing: 0) {
            HStack(spacing: 10) {
                TextField(settings.t(.persistenceSearchPlaceholder), text: $searchText)
                    .textFieldStyle(.roundedBorder)

                Picker("", selection: $filter) {
                    ForEach(PersistenceFilter.allCases) { item in
                        Text(settings.t(item.titleKey)).tag(item)
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 180)

                Button {
                    model.startPersistenceScan()
                } label: {
                    Label(settings.t(.persistenceRescanButton), systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            HStack {
                Text(
                    settings.t(
                        .persistenceSummaryStats,
                        summary.totalCount,
                        summary.cleanCount,
                        summary.warningCount,
                        summary.tamperedCount,
                        summary.missingExecutableCount
                    )
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 8)

            // Okunamayan uzantı kaynağı "uzantı yok" gibi görünmemelidir.
            ForEach(unreadableExtensionSources(in: summary), id: \.self) { key in
                HStack {
                    Text(settings.t(key))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 8)
            }

            // Taranmayan ya da okunamayan konum "öğe yok" gibi görünmemelidir.
            ForEach(locationNotices(in: summary), id: \.self) { notice in
                HStack {
                    Text(notice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 8)
            }

            if let outcome = summary.btmOutcome, outcome != .ok {
                HStack {
                    Text(settings.t(btmOutcomeLabel(outcome)))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 8)
            }

            Divider()

            if !model.isFullDiskAccessGranted {
                fdaBanner
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
            }

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    ForEach(filtered) { item in
                        persistenceCard(item)
                    }
                }
                .padding(16)
            }
        }
    }

    private func unreadableExtensionSources(in summary: PersistenceAuditSummary) -> [LKey] {
        var keys: [LKey] = []
        if let outcome = summary.kernelExtensionOutcome, outcome.status != .ok { keys.append(.postureExtInstalledUnreadable) }
        if let outcome = summary.systemExtensionOutcome, outcome.status != .ok { keys.append(.postureExtSystemUnreadable) }
        return keys
    }

    private func btmOutcomeLabel(_ outcome: PersistenceBTMOutcome) -> LKey {
        switch outcome {
        case .ok: .persistenceBTMEnabled
        case .databaseNotFound: .persistenceBTMNotFound
        case .accessDenied: .persistenceBTMAccessDenied
        case .unsupportedFormat: .persistenceBTMUnsupported
        }
    }

    private func locationNotices(in summary: PersistenceAuditSummary) -> [String] {
        guard let statuses = summary.locationStatuses else { return [] }
        let counts: [(LKey, Int)] = [
            (.persistenceLocationsSkipped, statuses.filter { $0.state == .skipped }.count),
            (.persistenceLocationsUnreadable, statuses.filter { $0.state == .unreadable }.count),
            (.persistenceLocationsTruncated, statuses.filter(\.isTruncated).count),
        ]
        return counts.filter { $0.1 > 0 }.map { settings.t($0.0, $0.1) }
    }

    private func locationDetailLines(_ detail: PersistenceLocationDetail, programPath: String?) -> [String] {
        var lines: [String] = []
        if detail.path != programPath { lines.append(OpenSafety.visibleName(detail.path)) }
        if let hostPath = detail.hostPath { lines.append(OpenSafety.visibleName(hostPath)) }
        let facts = [detail.browser?.rawValue.capitalized, detail.profile, detail.identifier, detail.version, detail.user, detail.schedule]
            .compactMap { $0 }
            .map(OpenSafety.visibleName)
        if !facts.isEmpty { lines.append(facts.joined(separator: " · ")) }
        if let command = detail.command { lines.append(OpenSafety.visibleName(command)) }
        return lines
    }

    private func filteredItems(from summary: PersistenceAuditSummary) -> [PersistenceAuditItem] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return summary.items.filter { item in
            switch filter {
            case .all:
                break
            case .issues:
                if item.verdict == .clean { return false }
            case .missing:
                if item.executableExists || item.isInformational { return false }
            case .extensions:
                if item.scope != .kernelExtension && item.scope != .systemExtension { return false }
            case .otherLocations:
                if item.locationDetail == nil && item.scope != .backgroundTask { return false }
            }

            if query.isEmpty { return true }
            return item.label.localizedCaseInsensitiveContains(query)
                || (item.programPath?.localizedCaseInsensitiveContains(query) ?? false)
                || (item.plistPath?.localizedCaseInsensitiveContains(query) ?? false)
                || item.teamIdentifier.localizedCaseInsensitiveContains(query)
                || (item.locationDetail?.path.localizedCaseInsensitiveContains(query) ?? false)
                || (item.locationDetail?.identifier?.localizedCaseInsensitiveContains(query) ?? false)
        }
    }

    private func persistenceCard(_ item: PersistenceAuditItem) -> some View {
        HStack(alignment: .top, spacing: 12) {
            if item.isInformational {
                // İmzası incelenmemiş öğe hüküm simgesi taşımaz.
                Image(systemName: "info.circle.fill")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .padding(.top, 2)
            } else {
                VerdictBadgeIcon(verdict: item.verdict)
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(OpenSafety.visibleName(item.label))
                        .font(.subheadline.bold())

                    TagCapsule(text: settings.t(item.scope.labelKey), color: .blue)

                    if let state = item.systemExtensionState {
                        TagCapsule(text: settings.t(state.labelKey), color: .secondary)
                    }
                    if let detail = item.btmDetail {
                        TagCapsule(text: settings.t(detail.enabled ? .persistenceBTMEnabled : .persistenceBTMDisabled), color: .secondary)
                        TagCapsule(text: settings.t(detail.allowed ? .persistenceBTMAllowed : .persistenceBTMBlocked), color: .secondary)
                        if detail.legacy { TagCapsule(text: settings.t(.persistenceBTMLegacy), color: .secondary) }
                        if detail.managed { TagCapsule(text: settings.t(.persistenceBTMManaged), color: .secondary) }
                    }

                    if item.teamIdentifier != "not set" {
                        Text(item.teamIdentifier)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    if item.runAtLoad {
                        TagCapsule(text: settings.t(.persistenceRunAtLoadBadge), color: .secondary)
                    }
                    if item.isDisabled {
                        TagCapsule(text: settings.t(.persistenceDisabledBadge), color: .secondary)
                    }
                    if item.hasDyldInsertEnv {
                        TagCapsule(text: settings.t(.persistencePlistDyldEnv), color: .red)
                    }
                    if item.isQuarantined {
                        TagCapsule(text: settings.t(.valueQuarantined), color: .orange)
                    }
                }

                if let reason = item.informationalReason {
                    Text(settings.t(reason.labelKey))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let programPath = item.programPath {
                        Text(OpenSafety.visibleName(programPath))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                } else if let programPath = item.programPath {
                    if !item.executableExists {
                        Text(settings.t(.persistenceExecutableMissing, programPath))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.orange)
                            .textSelection(.enabled)
                    } else {
                        Text(OpenSafety.visibleName(programPath))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                } else {
                    Text(settings.t(.runningBinaryMissing))
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                if let dyld = item.dyldInsertValue {
                    Text(settings.t(.runningDyldEnvDetected, dyld))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.red)
                }

                if let detail = item.btmDetail {
                    let identity = [detail.developerName, detail.teamIdentifier, detail.identifier]
                        .compactMap { $0 }
                        .map(OpenSafety.visibleName)
                    if !identity.isEmpty {
                        Text(identity.joined(separator: " · "))
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }

                if let detail = item.locationDetail {
                    ForEach(locationDetailLines(detail, programPath: item.programPath), id: \.self) { line in
                        Text(line)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }

                if !item.authorities.isEmpty {
                    Text(item.authorities.joined(separator: " → "))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 6) {
                if let programPath = item.programPath, item.executableExists, item.isMachO {
                    let inspectTarget = SystemAudit.enclosingAppBundlePath(forExecutablePath: programPath) ?? programPath
                    Button {
                        model.inspectSystemAuditTarget(at: inspectTarget)
                    } label: {
                        Label(settings.t(.runningOpenInInspector), systemImage: "magnifyingglass")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if let plistPath = item.plistPath {
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: plistPath)])
                    } label: {
                        Label(settings.t(.persistenceRevealPlist), systemImage: "folder")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
    }
}

private struct VerdictBadgeIcon: View {
    let verdict: IntegrityVerdict

    var body: some View {
        Image(systemName: iconName)
            .font(.title3)
            .foregroundStyle(color)
            .padding(.top, 2)
    }

    private var iconName: String {
        switch verdict {
        case .clean: return "checkmark.seal.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .tampered: return "xmark.octagon.fill"
        }
    }

    private var color: Color {
        switch verdict {
        case .clean: return .green
        case .warning: return .orange
        case .tampered: return .red
        }
    }
}

struct TagCapsule: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2.bold())
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }
}

struct SystemPostureAuditView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppSettings.self) private var settings
    @State private var copiedReceiptId: String?

    var body: some View {
        VStack(spacing: 0) {
            if model.isScanningPosture && model.systemPosture == nil {
                VStack(spacing: 14) {
                    ProgressView().controlSize(.large)
                    Text(settings.t(.postureScanningProgress))
                        .font(.headline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let posture = model.systemPosture {
                postureContent(posture)
            } else {
                VStack(spacing: 14) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 48))
                        .foregroundStyle(.blue)
                    Text(settings.t(.postureTitle))
                        .font(.title2.bold())
                    Button {
                        model.refreshSystemPosture()
                    } label: {
                        Label(settings.t(.postureRefreshButton), systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear {
            model.refreshSystemSecurityStatus()
            if model.systemPosture == nil && !model.isScanningPosture {
                model.refreshSystemPosture()
            }
        }
    }

    private func postureContent(_ posture: SystemSecurityPosture) -> some View {
        let fdaGranted = model.isFullDiskAccessGranted || posture.fullDiskAccessGranted
        return ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    Label("\(posture.hardwareModel) · \(posture.macOSVersion) · \(posture.cpuArchitecture)", systemImage: "desktopcomputer")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        model.openDiagnosticReportSheet()
                    } label: {
                        Label(settings.t(.diagnosticsButtonTitle), systemImage: "stethoscope")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        model.refreshSystemPosture()
                    } label: {
                        if model.isScanningPosture {
                            ProgressView().controlSize(.small)
                        } else {
                            Label(settings.t(.postureRefreshButton), systemImage: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isScanningPosture)
                    .accessibilityLabel(settings.t(.postureRefreshButton))
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 245), spacing: 12)], spacing: 12) {
                    postureCard(
                        title: settings.t(.postureCardSIP),
                        stateText: label(for: posture.sipStatus),
                        detail: sipDetailText(for: posture),
                        rawTooltip: posture.sipDetail,
                        icon: "lock.shield.fill",
                        tint: tint(for: posture.sipStatus)
                    )
                    postureCard(
                        title: settings.t(.postureCardSSV),
                        stateText: label(for: posture.ssvStatus),
                        detail: ssvDetailText(for: posture),
                        rawTooltip: posture.ssvDetail,
                        icon: "internaldrive.fill",
                        tint: tint(for: posture.ssvStatus)
                    )
                    postureCard(
                        title: settings.t(.postureCardGatekeeper),
                        stateText: label(for: posture.gatekeeperMasterStatus),
                        detail: gatekeeperDetailText(for: posture),
                        rawTooltip: posture.gatekeeperDetail,
                        icon: "checkmark.seal.fill",
                        tint: tint(for: posture.gatekeeperMasterStatus)
                    )
                    postureCard(
                        title: settings.t(.postureCardFileVault),
                        stateText: settings.t(
                            posture.fileVaultBootEncrypted == true
                                ? .postureStateEncrypted
                                : (posture.fileVaultBootEncrypted == false ? .postureStateUnencrypted : .postureStateUnknown)
                        ),
                        detail: "\(posture.bootVolumeName) (\(posture.bootVolumeFormat))",
                        icon: "key.fill",
                        tint: posture.fileVaultBootEncrypted == true ? .green : (posture.fileVaultBootEncrypted == false ? .orange : .secondary)
                    )
                    postureCard(
                        title: settings.t(.postureCardFirewall),
                        stateText: settings.t(
                            posture.firewallEnabled == true
                                ? .postureStateEnabled
                                : (posture.firewallEnabled == false ? .postureStateDisabled : .postureStateUnknown)
                        ),
                        detail: settings.t(posture.firewallStealthMode == true ? .firewallStatusStealthOn : .firewallStatusStealthOff),
                        icon: "flame.fill",
                        tint: posture.firewallEnabled == true ? .green : (posture.firewallEnabled == false ? .orange : .secondary)
                    )
                    postureCard(
                        title: settings.t(.postureCardSmart),
                        stateText: label(for: posture.smartHealthStatus),
                        detail: smartDetailText(for: posture),
                        rawTooltip: posture.smartDetail,
                        icon: "externaldrive.badge.checkmark",
                        tint: tint(for: posture.smartHealthStatus)
                    )
                    postureCard(
                        title: settings.t(.postureCardFDA),
                        stateText: settings.t(fdaGranted ? .postureStateGranted : .postureStateNotGranted),
                        detail: settings.t(fdaGranted ? .fdaStatusGranted : .fdaStatusMissing),
                        icon: fdaGranted ? "lock.open.fill" : "lock.fill",
                        tint: fdaGranted ? .green : .orange,
                        actionTitle: fdaGranted ? nil : settings.t(.fdaOpenSettings),
                        action: { FullDiskAccess.openSystemSettings() }
                    )
                    postureCard(
                        title: settings.t(.postureCardReceipts),
                        stateText: "\(posture.orphanedReceipts.count) / \(posture.receiptsAuditedCount)",
                        detail: posture.orphanedReceipts.isEmpty
                            ? settings.t(.postureOrphanReceiptsEmpty)
                            : settings.t(.postureOrphanReceiptsSection, posture.orphanedReceipts.count, posture.receiptsAuditedCount),
                        icon: "shippingbox.fill",
                        tint: posture.orphanedReceipts.isEmpty ? .green : .orange
                    )
                    if let inventory = posture.kernelExtensionInventory {
                        postureCard(
                            title: settings.t(.postureCardKernelExtensions),
                            stateText: settings.t(.entitlementRiskInfo),
                            detail: extensionCountLines(for: inventory).joined(separator: "\n"),
                            icon: "puzzlepiece.extension.fill",
                            tint: .secondary,
                            detailLineLimit: 6
                        )
                    }
                }

                if let inventory = posture.kernelExtensionInventory {
                    extensionInventoryBox(inventory)
                }

                GroupBox(
                    label: Label(
                        settings.t(.postureOrphanReceiptsSection, posture.orphanedReceipts.count, posture.receiptsAuditedCount),
                        systemImage: "tray.full"
                    ).font(.headline)
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(settings.t(.postureOrphanReceiptsNote))
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if posture.orphanedReceipts.isEmpty {
                            Label(settings.t(.postureOrphanReceiptsEmpty), systemImage: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                                .font(.callout)
                        } else {
                            ForEach(posture.orphanedReceipts) { receipt in
                                HStack(alignment: .top, spacing: 10) {
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 8) {
                                            Text(receipt.packageIdentifier)
                                                .font(.subheadline.bold())
                                                .textSelection(.enabled)
                                            Text(receipt.version)
                                                .font(.caption2.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                        }
                                        Text(receipt.receiptPlistPath)
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .textSelection(.enabled)
                                        Text(receipt.forgetCommand)
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.orange)
                                            .textSelection(.enabled)
                                    }
                                    Spacer()
                                    Button {
                                        model.copyForgetCommand(receipt.forgetCommand)
                                        copiedReceiptId = receipt.id
                                        Task { @MainActor in
                                            try? await Task.sleep(for: .seconds(1.8))
                                            if copiedReceiptId == receipt.id { copiedReceiptId = nil }
                                        }
                                    } label: {
                                        Label(
                                            settings.t(copiedReceiptId == receipt.id ? .actionCopied : .postureOrphanForgetCopy),
                                            systemImage: copiedReceiptId == receipt.id ? "checkmark" : "doc.on.doc"
                                        )
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                                .padding(10)
                                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                    .padding(.top, 6)
                }
            }
            .padding(20)
        }
    }

    /// Üç sayım satırı; okunamayan kaynak sıfır yerine "okunamadı" olarak yazılır.
    private func extensionCountLines(for inventory: KernelExtensionInventorySnapshot) -> [String] {
        let unreadable = settings.t(.postureExtUnreadableShort)
        return [
            settings.t(
                .postureExtInstalledLine,
                inventory.installed.outcome.status == .ok ? "\(inventory.installed.extensions.count)" : unreadable
            ),
            settings.t(
                .postureExtLoadedLine,
                inventory.loaded.outcome.status == .ok
                    ? settings.t(.postureExtLoadedOfTotal, inventory.loaded.extensions.count, inventory.loaded.totalLoadedCount)
                    : unreadable
            ),
            settings.t(
                .postureExtSystemLine,
                inventory.systemExtensions.outcome.status == .ok ? "\(inventory.systemExtensions.extensions.count)" : unreadable
            ),
        ]
    }

    private func extensionInventoryBox(_ inventory: KernelExtensionInventorySnapshot) -> some View {
        GroupBox(
            label: Label(settings.t(.postureCardKernelExtensions), systemImage: "puzzlepiece.extension").font(.headline)
        ) {
            VStack(alignment: .leading, spacing: 10) {
                Text(settings.t(.postureExtensionsNote))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                ForEach(extensionCountLines(for: inventory), id: \.self) { line in
                    Text(line)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Text(settings.t(.postureExtSystemSection))
                    .font(.subheadline.bold())
                if inventory.systemExtensions.outcome.status != .ok {
                    Text(settings.t(.postureExtSystemUnreadable))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if inventory.systemExtensions.extensions.isEmpty {
                    Text(settings.t(.postureExtNone))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(inventory.systemExtensions.extensions) { record in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(OpenSafety.visibleName(record.displayName ?? record.identifier))
                                    .font(.subheadline.bold())
                                    .textSelection(.enabled)
                                TagCapsule(text: settings.t(record.state.labelKey), color: .secondary)
                                ForEach(Array(record.categories.enumerated()), id: \.offset) { _, category in
                                    TagCapsule(text: settings.t(category.labelKey), color: .secondary)
                                }
                            }
                            Text(
                                [
                                    OpenSafety.visibleName(record.identifier),
                                    record.teamIdentifier.map(OpenSafety.visibleName),
                                    Self.versionText(short: record.shortVersion, build: record.buildVersion),
                                ].compactMap { $0 }.joined(separator: " · ")
                            )
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                    }
                }

                Text(settings.t(.postureExtKextSection))
                    .font(.subheadline.bold())
                if inventory.installed.outcome.status != .ok {
                    Text(settings.t(.postureExtInstalledUnreadable))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if inventory.installed.extensions.isEmpty {
                    Text(settings.t(.postureExtNone))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(inventory.installed.extensions) { kext in
                        Text(
                            [
                                OpenSafety.visibleName(kext.bundleIdentifier ?? URL(fileURLWithPath: kext.bundlePath).lastPathComponent),
                                Self.versionText(short: kext.shortVersion, build: kext.version),
                            ].compactMap { $0 }.joined(separator: " · ")
                        )
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            .padding(.top, 6)
        }
    }

    private static func versionText(short: String?, build: String?) -> String? {
        switch (short, build) {
        case let (short?, build?) where short != build: return OpenSafety.visibleName("\(short) (\(build))")
        case let (short?, _): return OpenSafety.visibleName(short)
        case let (nil, build?): return OpenSafety.visibleName(build)
        case (nil, nil): return nil
        }
    }

    private func label(for state: PostureCheckState) -> String {
        switch state {
        case .enabled: return settings.t(.postureStateEnabled)
        case .disabled: return settings.t(.postureStateDisabled)
        case .custom: return settings.t(.postureStateCustom)
        case .verified: return settings.t(.postureStateVerified)
        case .failing: return settings.t(.postureStateFailing)
        case .unknown: return settings.t(.postureStateUnknown)
        }
    }

    private func tint(for state: PostureCheckState) -> Color {
        switch state {
        case .enabled, .verified: return .green
        case .disabled, .failing: return .red
        case .custom: return .orange
        case .unknown: return .secondary
        }
    }

    private func sipDetailText(for posture: SystemSecurityPosture) -> String {
        switch posture.sipStatus {
        case .enabled: return settings.t(.postureDetailSIPEnabled)
        case .disabled: return settings.t(.postureDetailSIPDisabled)
        case .custom: return settings.t(.postureDetailSIPCustom)
        default: return posture.sipDetail
        }
    }

    private func ssvDetailText(for posture: SystemSecurityPosture) -> String {
        switch posture.ssvStatus {
        case .enabled: return settings.t(.postureDetailSSVEnabled)
        case .disabled: return settings.t(.postureDetailSSVDisabled)
        default: return posture.ssvDetail
        }
    }

    private func gatekeeperDetailText(for posture: SystemSecurityPosture) -> String {
        switch posture.gatekeeperMasterStatus {
        case .enabled: return settings.t(.postureDetailGatekeeperEnabled)
        case .disabled: return settings.t(.postureDetailGatekeeperDisabled)
        default: return posture.gatekeeperDetail
        }
    }

    private func smartDetailText(for posture: SystemSecurityPosture) -> String {
        switch posture.smartHealthStatus {
        case .verified: return settings.t(.postureDetailSmartVerified)
        case .failing: return settings.t(.postureDetailSmartFailing)
        default: return posture.smartDetail
        }
    }

    private func postureCard(
        title: String,
        stateText: String,
        detail: String,
        rawTooltip: String? = nil,
        icon: String,
        tint: Color,
        detailLineLimit: Int = 3,
        actionTitle: String? = nil,
        action: (() -> Void)? = nil
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: icon)
                    .foregroundStyle(tint)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            Text(stateText)
                .font(.headline)
                .foregroundStyle(tint)
            Text(detail)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(detailLineLimit)
                .fixedSize(horizontal: false, vertical: true)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .padding(.top, 2)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
        .help(rawTooltip ?? detail)
    }
}
