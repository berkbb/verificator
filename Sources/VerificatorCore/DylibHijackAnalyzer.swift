// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation
import MachO

/// Bir Mach-O imajının bağımlı kitaplık yükleme komutu (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB` vb.).
public struct DylibDependency: Sendable, Equatable, Hashable, Codable {
    /// Yükleme komutundaki ham yol (`@rpath/…`, `@executable_path/…`, `@loader_path/…` veya mutlak yol).
    public let loadPath: String
    /// `LC_LOAD_WEAK_DYLIB` (veya `weak` seçenekli `dylib_use_command`) ise `true`.
    public let isWeak: Bool

    public init(loadPath: String, isWeak: Bool) {
        self.loadPath = loadPath
        self.isWeak = isWeak
    }
}

/// dyld arama kurallarına göre dylib ele geçirmeye (hijack) açık tek bir yükleme yolu. Yalnızca bilgilendirme verisidir.
public struct DylibHijackExposure: Sendable, Equatable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable, CaseIterable {
        /// Zayıf (weak) bağımlılık hiçbir aday konumda yok; oraya yazabilen biri kendi kitaplığını yükletebilir.
        case weakMissing
        /// `@rpath` bağımlılığı dyld'nin daha önce aradığı bir dizinde yok, daha sonraki bir dizinde var.
        case rpathOrder
    }

    public let kind: Kind
    /// Yükleme komutundaki ham yol.
    public let loadPath: String
    public let isWeak: Bool
    /// dyld'nin sırayla denediği çözümlenmiş aday yollar.
    public let candidatePaths: [String]
    /// Yerleştirilen bir dosyanın dyld tarafından ilk olarak alınacağı yol.
    public let hijackPath: String
    /// dyld'nin bugün kitaplığı bulduğu yol (`rpathOrder`); `weakMissing` için `nil`.
    public let resolvedPath: String?

    public init(
        kind: Kind,
        loadPath: String,
        isWeak: Bool,
        candidatePaths: [String],
        hijackPath: String,
        resolvedPath: String?
    ) {
        self.kind = kind
        self.loadPath = loadPath
        self.isWeak = isWeak
        self.candidatePaths = candidatePaths
        self.hijackPath = hijackPath
        self.resolvedPath = resolvedPath
    }
}

/// Dylib ele geçirme yüzeyi analizi (Objective-See DylibHijackScanner tekniğinin Swift yeniden yazımı).
/// Salt-okunurdur; `IntegrityVerdict` üzerinde hiçbir etkisi yoktur.
public enum DylibHijackAnalyzer {
    /// Dosya sistemi gözlemleri; testlerde sahte kapanışlarla değiştirilir.
    public struct Probe: Sendable {
        /// Yol dyld için "mevcut" mu (diskte ya da dyld paylaşımlı önbelleğinde).
        public let pathExists: @Sendable (String) -> Bool
        /// Yol (veya var olan en yakın üst dizini) salt-okunur / mühürlü bir birimde mi.
        public let isOnReadOnlyVolume: @Sendable (String) -> Bool

        public init(
            pathExists: @escaping @Sendable (String) -> Bool,
            isOnReadOnlyVolume: @escaping @Sendable (String) -> Bool = { _ in false }
        ) {
            self.pathExists = pathExists
            self.isOnReadOnlyVolume = isOnReadOnlyVolume
        }

        /// Gerçek dosya sistemi ve dyld paylaşımlı önbelleği.
        public static let live = Probe(
            pathExists: { DylibHijackAnalyzer.livePathExists($0) },
            isOnReadOnlyVolume: { DylibHijackAnalyzer.liveIsOnReadOnlyVolume($0) }
        )
    }

    /// `otool -l` çıktısından ayrıştırılan yükleme bilgisi.
    public struct LoadInfo: Sendable, Equatable {
        public let dependencies: [DylibDependency]
        public let rpaths: [String]

        public init(dependencies: [DylibDependency], rpaths: [String]) {
            self.dependencies = dependencies
            self.rpaths = rpaths
        }
    }

    // MARK: - Saf analiz

    /// Tek bir imajın ele geçirmeye açık yükleme yollarını döndürür.
    ///
    /// - Parameters:
    ///   - imagePath: Yükleme komutlarını taşıyan imajın gerçek (sembolik bağları çözülmüş) yolu; `@loader_path` buna göre çözülür.
    ///   - executableDirectory: Ana çalıştırılabilir dosyanın gerçek dizini; `@executable_path` buna göre çözülür.
    ///   - dependencies: Yükleme komutu sırasıyla bağımlılıklar.
    ///   - rpaths: İmajın `LC_RPATH` girdileri, dyld arama sırasıyla.
    public static func exposures(
        imagePath: String,
        executableDirectory: String,
        dependencies: [DylibDependency],
        rpaths: [String],
        probe: Probe = .live
    ) -> [DylibHijackExposure] {
        var results: [DylibHijackExposure] = []
        var seenLoadPaths: Set<String> = []

        for dependency in dependencies where seenLoadPaths.insert(dependency.loadPath).inserted {
            let candidates = candidatePaths(
                forLoadPath: dependency.loadPath,
                imagePath: imagePath,
                executableDirectory: executableDirectory,
                rpaths: rpaths
            )

            // dyld adayları sırayla dener: ilk mevcut olan kazanır. Ondan önceki, yazılabilir olabilecek
            // her eksik aday bir yerleştirme noktasıdır; korumalı / salt-okunur konumlar atlanır.
            var plantable: [String] = []
            var resolved: String?
            for candidate in candidates {
                if probe.pathExists(candidate) {
                    resolved = candidate
                    break
                }
                if isSystemProtectedPath(candidate) || probe.isOnReadOnlyVolume(candidate) {
                    continue
                }
                plantable.append(candidate)
            }

            guard let hijackPath = plantable.first else { continue }
            // Zayıf olmayan ve hiçbir yerde bulunmayan bağımlılık raporlanmaz: süreç zaten başlayamaz
            // ya da çözümleme (yükleyici zincirinden miras rpath gibi) elimizdeki veriyle tamamlanamıyordur.
            guard resolved != nil || dependency.isWeak else { continue }

            results.append(DylibHijackExposure(
                kind: resolved == nil ? .weakMissing : .rpathOrder,
                loadPath: dependency.loadPath,
                isWeak: dependency.isWeak,
                candidatePaths: candidates,
                hijackPath: hijackPath,
                resolvedPath: resolved
            ))
        }
        return results
    }

    /// Bir yükleme yolunu dyld'nin deneyeceği mutlak aday yollara çevirir (arama sırasıyla, yinelenenler atılmış).
    /// Statik olarak çözülemeyen (göreli) yollar için boş dizi döner.
    public static func candidatePaths(
        forLoadPath loadPath: String,
        imagePath: String,
        executableDirectory: String,
        rpaths: [String]
    ) -> [String] {
        let imageDirectory = (imagePath as NSString).deletingLastPathComponent
        let rpathPrefix = "@rpath/"
        guard loadPath.hasPrefix(rpathPrefix) else {
            let expanded = expandAnchoredPath(loadPath, imageDirectory: imageDirectory, executableDirectory: executableDirectory)
            return expanded.map { [$0] } ?? []
        }

        let tail = String(loadPath.dropFirst(rpathPrefix.count))
        var seen: Set<String> = []
        var candidates: [String] = []
        for rpath in rpaths {
            guard let base = expandAnchoredPath(rpath, imageDirectory: imageDirectory, executableDirectory: executableDirectory) else {
                continue
            }
            let candidate = normalizedAbsolutePath(base + "/" + tail)
            if seen.insert(candidate).inserted {
                candidates.append(candidate)
            }
        }
        return candidates
    }

    /// `@executable_path` / `@loader_path` önekli ya da mutlak bir yolu (yükleme yolu veya `LC_RPATH` girdisi) mutlak yola çevirir.
    /// Göreli yollar dyld tarafından çalışma dizinine göre çözüldüğünden statik olarak bilinemez; `nil` döner.
    public static func expandAnchoredPath(
        _ path: String,
        imageDirectory: String,
        executableDirectory: String
    ) -> String? {
        let anchors = [("@executable_path", executableDirectory), ("@loader_path", imageDirectory)]
        for (anchor, base) in anchors {
            if path == anchor {
                return normalizedAbsolutePath(base)
            }
            if path.hasPrefix(anchor + "/") {
                return normalizedAbsolutePath(base + "/" + path.dropFirst(anchor.count + 1))
            }
        }
        return path.hasPrefix("/") ? normalizedAbsolutePath(path) : nil
    }

    /// SIP / mühürlü sistem birimi (SSV) altındaki konumlar: yönetici bile dosya yerleştiremez.
    public static func isSystemProtectedPath(_ path: String) -> Bool {
        if path.hasPrefix("/System/") {
            // /System/Volumes/Data yazılabilir veri birimidir.
            return !path.hasPrefix("/System/Volumes/")
        }
        if path.hasPrefix("/usr/") {
            return !path.hasPrefix("/usr/local/")
        }
        return path.hasPrefix("/bin/") || path.hasPrefix("/sbin/") || path.hasPrefix("/Library/Apple/")
    }

    // MARK: - otool ayrıştırma

    private static let dependencyCommands: Set<String> = [
        "LC_LOAD_DYLIB",
        "LC_LOAD_WEAK_DYLIB",
        "LC_REEXPORT_DYLIB",
        "LC_LOAD_UPWARD_DYLIB",
        "LC_LAZY_LOAD_DYLIB",
    ]

    /// Evrensel ikililerde bu Mac'te çalışacak dilimin seçim sırası (Apple Silicon çekirdeği, ardından Rosetta).
    private static let preferredArchitectures = ["arm64", "x86_64"]

    /// `otool -l` çıktısından bağımlılıkları (zayıf işaretiyle) ve `LC_RPATH` girdilerini komut sırasıyla çıkarır.
    /// `LC_ID_DYLIB` (imajın kendi kurulum adı) bağımlılık sayılmaz. Çıktı birden çok mimari dilimi içeriyorsa
    /// dilimler karıştırılmaz; yalnızca bu Mac'te yüklenecek dilim ayrıştırılır.
    public static func parseLoadCommands(_ otoolOutput: String) -> LoadInfo {
        // otool, ana makine mimarisini içermeyen evrensel dosyalarda her dilimi "yol (architecture X):" başlığıyla basar.
        var slices: [(architecture: String, lines: [String])] = [("", [])]
        for line in otoolOutput.components(separatedBy: .newlines) {
            if line.hasSuffix("):"), let marker = line.range(of: " (architecture ", options: .backwards) {
                slices.append((String(line[marker.upperBound...].dropLast(2)), []))
            } else {
                slices[slices.count - 1].lines.append(line)
            }
        }
        let preferred = preferredArchitectures.lazy.compactMap { architecture in
            slices.first { $0.architecture == architecture }
        }.first
        let selected = preferred ?? (slices.count > 1 ? slices[1] : slices[0])

        var dependencies: [DylibDependency] = []
        var rpaths: [String] = []
        var currentCommand = ""
        var currentDependencyIndex: Int?

        for line in selected.lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("cmd ") {
                currentCommand = String(trimmed.dropFirst("cmd ".count))
                currentDependencyIndex = nil
            } else if trimmed.hasPrefix("name "), dependencyCommands.contains(currentCommand), currentDependencyIndex == nil {
                let path = strippingOffsetSuffix(trimmed.dropFirst("name ".count))
                guard !path.isEmpty else { continue }
                dependencies.append(DylibDependency(loadPath: path, isWeak: currentCommand == "LC_LOAD_WEAK_DYLIB"))
                currentDependencyIndex = dependencies.count - 1
            } else if trimmed.hasPrefix("options "), let index = currentDependencyIndex {
                // `dylib_use_command` bayrakları (ör. "options weak delay-init").
                let options = trimmed.dropFirst("options ".count).split(separator: " ")
                if options.contains("weak") {
                    dependencies[index] = DylibDependency(loadPath: dependencies[index].loadPath, isWeak: true)
                }
            } else if trimmed.hasPrefix("path "), currentCommand == "LC_RPATH" {
                let path = strippingOffsetSuffix(trimmed.dropFirst("path ".count))
                if !path.isEmpty {
                    rpaths.append(path)
                }
                currentCommand = ""
            }
        }
        return LoadInfo(dependencies: dependencies, rpaths: rpaths)
    }

    /// Diskteki bir Mach-O imajının yükleme bilgisini `otool -l` ile okur (salt-okunur). Okunamazsa `nil`.
    public static func loadInfo(
        forImageAt imagePath: String,
        cancellation: ScanCancellationToken? = nil
    ) -> LoadInfo? {
        let result = ForensicScanner.runTool("/usr/bin/otool", args: ["-l", imagePath], timeoutSeconds: 10, cancellation: cancellation)
        guard result.exitCode == 0 else { return nil }
        return parseLoadCommands(result.output)
    }

    /// Diskteki bir imajı gerçek dosya sistemiyle analiz eder. Yollar dyld gibi `realpath` ile çözülür.
    public static func exposures(
        forImageAt imageURL: URL,
        mainExecutableURL: URL,
        cancellation: ScanCancellationToken? = nil
    ) -> [DylibHijackExposure] {
        let imagePath = realPath(imageURL.path)
        guard let info = loadInfo(forImageAt: imagePath, cancellation: cancellation) else { return [] }
        let executableDirectory = (realPath(mainExecutableURL.path) as NSString).deletingLastPathComponent
        return exposures(
            imagePath: imagePath,
            executableDirectory: executableDirectory,
            dependencies: info.dependencies,
            rpaths: info.rpaths
        )
    }

    // MARK: - Gerçek dosya sistemi gözlemleri

    /// Yol dyld paylaşımlı önbelleğinde mi (macOS 11+ sistem kitaplıkları diskte bulunmaz).
    public static func sharedCacheContains(_ path: String) -> Bool {
        _dyld_shared_cache_contains_path(path)
    }

    internal static func livePathExists(_ path: String) -> Bool {
        var info = stat()
        if stat(path, &info) == 0 { return true }
        // Erişim reddi gibi belirsiz durumlarda "yok" denemez; sahte pozitif üretmemek için mevcut sayılır.
        if errno != ENOENT && errno != ENOTDIR { return true }
        return sharedCacheContains(path)
    }

    internal static func liveIsOnReadOnlyVolume(_ path: String) -> Bool {
        var current = path
        var info = statfs()
        // Var olan en yakın üst dizine çık; planted dosyanın oluşturulacağı birim odur.
        while statfs(current, &info) != 0 {
            // Belirsiz hata: yazılabilir olduğu kanıtlanamıyor, açık sayma.
            guard errno == ENOENT || errno == ENOTDIR else { return true }
            let parent = (current as NSString).deletingLastPathComponent
            guard parent != current, !parent.isEmpty else { return true }
            current = parent
        }
        return (info.f_flags & UInt32(MNT_RDONLY)) != 0
    }

    // MARK: - Yardımcılar

    /// `.` ve `..` bileşenlerini sözcüksel olarak sadeleştirir (dosya sistemine dokunmaz).
    internal static func normalizedAbsolutePath(_ path: String) -> String {
        var components: [Substring] = []
        for component in path.split(separator: "/", omittingEmptySubsequences: true) {
            switch component {
            case ".":
                continue
            case "..":
                if !components.isEmpty { components.removeLast() }
            default:
                components.append(component)
            }
        }
        return "/" + components.joined(separator: "/")
    }

    private static func strippingOffsetSuffix(_ value: Substring) -> String {
        guard let range = value.range(of: " (offset ", options: .backwards) else {
            return value.trimmingCharacters(in: .whitespaces)
        }
        return value[..<range.lowerBound].trimmingCharacters(in: .whitespaces)
    }

    private static func realPath(_ path: String) -> String {
        guard let resolved = realpath(path, nil) else { return path }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}
