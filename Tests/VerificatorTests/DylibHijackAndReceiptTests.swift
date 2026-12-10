// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Testing
@testable import VerificatorCore

@Suite("Dylib Hijack Exposure and App Store Receipt Tests")
struct DylibHijackAndReceiptTests {

    // MARK: - Sahte paket düzeni

    private static let bundle = "/Apps/Demo.app/Contents"
    private static let mainImage = "\(bundle)/MacOS/Demo"
    private static let executableDirectory = "\(bundle)/MacOS"
    private static let nestedImage = "\(bundle)/Frameworks/Kit.framework/Versions/A/Kit"

    private static func fakeProbe(existing: Set<String>, readOnlyPrefixes: [String] = []) -> DylibHijackAnalyzer.Probe {
        DylibHijackAnalyzer.Probe(
            pathExists: { existing.contains($0) },
            isOnReadOnlyVolume: { path in readOnlyPrefixes.contains { path.hasPrefix($0) } }
        )
    }

    // MARK: - Yol çözümleme

    struct ResolutionCase: Sendable, CustomTestStringConvertible {
        let label: String
        let loadPath: String
        let imagePath: String
        let rpaths: [String]
        let expected: [String]
        var testDescription: String { label }
    }

    static let resolutionCases: [ResolutionCase] = [
        ResolutionCase(
            label: "@executable_path with parent hop",
            loadPath: "@executable_path/../Frameworks/libA.dylib",
            imagePath: mainImage,
            rpaths: [],
            expected: ["\(bundle)/Frameworks/libA.dylib"]
        ),
        ResolutionCase(
            label: "@executable_path from a nested image still anchors at the main executable",
            loadPath: "@executable_path/libA.dylib",
            imagePath: nestedImage,
            rpaths: [],
            expected: ["\(bundle)/MacOS/libA.dylib"]
        ),
        ResolutionCase(
            label: "@loader_path anchors at the loading image, not the executable",
            loadPath: "@loader_path/Frameworks/libB.dylib",
            imagePath: nestedImage,
            rpaths: [],
            expected: ["\(bundle)/Frameworks/Kit.framework/Versions/A/Frameworks/libB.dylib"]
        ),
        ResolutionCase(
            label: "@loader_path with parent hops",
            loadPath: "@loader_path/../../../libB.dylib",
            imagePath: nestedImage,
            rpaths: [],
            expected: ["\(bundle)/Frameworks/libB.dylib"]
        ),
        ResolutionCase(
            label: "@rpath expands every run path in order",
            loadPath: "@rpath/Sub/libC.dylib",
            imagePath: nestedImage,
            rpaths: ["@executable_path/../Frameworks", "@loader_path/Frameworks", "/opt/vendor/lib", "@loader_path", "@executable_path"],
            expected: [
                "\(bundle)/Frameworks/Sub/libC.dylib",
                "\(bundle)/Frameworks/Kit.framework/Versions/A/Frameworks/Sub/libC.dylib",
                "/opt/vendor/lib/Sub/libC.dylib",
                "\(bundle)/Frameworks/Kit.framework/Versions/A/Sub/libC.dylib",
                "\(bundle)/MacOS/Sub/libC.dylib",
            ]
        ),
        ResolutionCase(
            label: "@rpath drops duplicate and equivalent run paths, keeping first position",
            loadPath: "@rpath/libC.dylib",
            imagePath: mainImage,
            rpaths: ["@executable_path/../Frameworks", "@loader_path/../Frameworks/", "/opt/vendor/lib", "@executable_path/../Frameworks"],
            expected: ["\(bundle)/Frameworks/libC.dylib", "/opt/vendor/lib/libC.dylib"]
        ),
        ResolutionCase(
            label: "@rpath skips relative run paths that depend on the working directory",
            loadPath: "@rpath/libC.dylib",
            imagePath: mainImage,
            rpaths: ["build/lib", "@executable_path/../Frameworks"],
            expected: ["\(bundle)/Frameworks/libC.dylib"]
        ),
        ResolutionCase(
            label: "@rpath without any run path has no candidate",
            loadPath: "@rpath/libC.dylib",
            imagePath: mainImage,
            rpaths: [],
            expected: []
        ),
        ResolutionCase(
            label: "absolute path is used as is",
            loadPath: "/opt/vendor/lib/./libD.dylib",
            imagePath: mainImage,
            rpaths: ["@executable_path/../Frameworks"],
            expected: ["/opt/vendor/lib/libD.dylib"]
        ),
        ResolutionCase(
            label: "relative load path cannot be resolved statically",
            loadPath: "libE.dylib",
            imagePath: mainImage,
            rpaths: ["@executable_path/../Frameworks"],
            expected: []
        ),
    ]

    @Test("Load paths resolve the way dyld does", arguments: resolutionCases)
    func resolvesCandidatePaths(_ testCase: ResolutionCase) {
        let candidates = DylibHijackAnalyzer.candidatePaths(
            forLoadPath: testCase.loadPath,
            imagePath: testCase.imagePath,
            executableDirectory: Self.executableDirectory,
            rpaths: testCase.rpaths
        )
        #expect(candidates == testCase.expected)
    }

    // MARK: - Açıklık analizi

    struct Expected: Sendable, Equatable {
        let kind: DylibHijackExposure.Kind
        let loadPath: String
        let hijackPath: String
        let resolvedPath: String?
    }

    struct ExposureCase: Sendable, CustomTestStringConvertible {
        let label: String
        let dependencies: [DylibDependency]
        let rpaths: [String]
        var existing: Set<String> = []
        var readOnlyPrefixes: [String] = []
        var expected: [Expected] = []
        var testDescription: String { label }
    }

    private static let frameworksRpath = "@executable_path/../Frameworks"

    static let exposureCases: [ExposureCase] = [
        // Zayıf bağımlılıklar
        ExposureCase(
            label: "weak @executable_path dependency that is missing is exposed",
            dependencies: [DylibDependency(loadPath: "@executable_path/../Frameworks/libOpt.dylib", isWeak: true)],
            rpaths: [],
            expected: [Expected(kind: .weakMissing, loadPath: "@executable_path/../Frameworks/libOpt.dylib", hijackPath: "\(bundle)/Frameworks/libOpt.dylib", resolvedPath: nil)]
        ),
        ExposureCase(
            label: "weak dependency that exists is not exposed",
            dependencies: [DylibDependency(loadPath: "@executable_path/../Frameworks/libOpt.dylib", isWeak: true)],
            rpaths: [],
            existing: ["\(bundle)/Frameworks/libOpt.dylib"]
        ),
        ExposureCase(
            label: "weak @loader_path dependency that is missing is exposed",
            dependencies: [DylibDependency(loadPath: "@loader_path/libOpt.dylib", isWeak: true)],
            rpaths: [],
            expected: [Expected(kind: .weakMissing, loadPath: "@loader_path/libOpt.dylib", hijackPath: "\(bundle)/MacOS/libOpt.dylib", resolvedPath: nil)]
        ),
        ExposureCase(
            label: "weak @rpath dependency missing in every run path is exposed at the first one",
            dependencies: [DylibDependency(loadPath: "@rpath/Opt.framework/Versions/B/Opt", isWeak: true)],
            rpaths: [frameworksRpath, "@executable_path"],
            expected: [Expected(kind: .weakMissing, loadPath: "@rpath/Opt.framework/Versions/B/Opt", hijackPath: "\(bundle)/Frameworks/Opt.framework/Versions/B/Opt", resolvedPath: nil)]
        ),
        ExposureCase(
            label: "weak absolute non-system dependency that is missing is exposed",
            dependencies: [DylibDependency(loadPath: "/opt/vendor/lib/libOpt.dylib", isWeak: true)],
            rpaths: [],
            expected: [Expected(kind: .weakMissing, loadPath: "/opt/vendor/lib/libOpt.dylib", hijackPath: "/opt/vendor/lib/libOpt.dylib", resolvedPath: nil)]
        ),
        ExposureCase(
            label: "strong dependency that is missing everywhere is not reported",
            dependencies: [
                DylibDependency(loadPath: "@rpath/libGone.dylib", isWeak: false),
                DylibDependency(loadPath: "@executable_path/libGone.dylib", isWeak: false),
            ],
            rpaths: [frameworksRpath]
        ),

        // rpath sırası
        ExposureCase(
            label: "@rpath dependency absent from the first run path but present later is exposed",
            dependencies: [DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: false)],
            rpaths: ["@executable_path", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libTbb.dylib"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libTbb.dylib", hijackPath: "\(bundle)/MacOS/libTbb.dylib", resolvedPath: "\(bundle)/Frameworks/libTbb.dylib")]
        ),
        ExposureCase(
            label: "@rpath dependency present in the first run path is not exposed",
            dependencies: [DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: false)],
            rpaths: [frameworksRpath, "@executable_path"],
            existing: ["\(bundle)/Frameworks/libTbb.dylib", "\(bundle)/MacOS/libTbb.dylib"]
        ),
        ExposureCase(
            label: "weak @rpath dependency present only in a later run path is an ordering exposure",
            dependencies: [DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: true)],
            rpaths: ["@executable_path", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libTbb.dylib"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libTbb.dylib", hijackPath: "\(bundle)/MacOS/libTbb.dylib", resolvedPath: "\(bundle)/Frameworks/libTbb.dylib")]
        ),
        ExposureCase(
            label: "same load path listed twice yields one exposure",
            dependencies: [
                DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: false),
                DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: false),
            ],
            rpaths: ["@executable_path", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libTbb.dylib"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libTbb.dylib", hijackPath: "\(bundle)/MacOS/libTbb.dylib", resolvedPath: "\(bundle)/Frameworks/libTbb.dylib")]
        ),

        // Sahte pozitif tuzağı: dyld paylaşımlı önbelleği ve mutlak sistem yolları
        ExposureCase(
            label: "FP trap: weak /usr/lib library absent on disk is not exposed",
            dependencies: [DylibDependency(loadPath: "/usr/lib/libNotOnDisk.dylib", isWeak: true)],
            rpaths: []
        ),
        ExposureCase(
            label: "FP trap: weak /System/Library framework absent on disk is not exposed",
            dependencies: [DylibDependency(loadPath: "/System/Library/Frameworks/Future.framework/Versions/A/Future", isWeak: true)],
            rpaths: []
        ),
        ExposureCase(
            label: "FP trap: weak dependency under other SIP locations is not exposed",
            dependencies: [
                DylibDependency(loadPath: "/Library/Apple/usr/lib/libOpt.dylib", isWeak: true),
                DylibDependency(loadPath: "/bin/libOpt.dylib", isWeak: true),
                DylibDependency(loadPath: "/sbin/libOpt.dylib", isWeak: true),
            ],
            rpaths: []
        ),
        ExposureCase(
            label: "/usr/local and the data volume are not SIP protected",
            dependencies: [
                DylibDependency(loadPath: "/usr/local/lib/libOpt.dylib", isWeak: true),
                DylibDependency(loadPath: "/System/Volumes/Data/opt/libOpt.dylib", isWeak: true),
            ],
            rpaths: [],
            expected: [
                Expected(kind: .weakMissing, loadPath: "/usr/local/lib/libOpt.dylib", hijackPath: "/usr/local/lib/libOpt.dylib", resolvedPath: nil),
                Expected(kind: .weakMissing, loadPath: "/System/Volumes/Data/opt/libOpt.dylib", hijackPath: "/System/Volumes/Data/opt/libOpt.dylib", resolvedPath: nil),
            ]
        ),
        ExposureCase(
            label: "FP trap: system run path first, library served from the shared cache",
            dependencies: [DylibDependency(loadPath: "@rpath/libswiftCore.dylib", isWeak: true)],
            rpaths: ["/usr/lib/swift", frameworksRpath],
            existing: ["/usr/lib/swift/libswiftCore.dylib"]
        ),
        ExposureCase(
            label: "FP trap: missing candidate under a system run path is skipped, bundled copy wins",
            dependencies: [DylibDependency(loadPath: "@rpath/Kit.framework/Versions/A/Kit", isWeak: false)],
            rpaths: ["/usr/lib/swift", frameworksRpath],
            existing: ["\(bundle)/Frameworks/Kit.framework/Versions/A/Kit"]
        ),
        ExposureCase(
            label: "system run path is skipped but a later writable gap is still reported",
            dependencies: [DylibDependency(loadPath: "@rpath/Kit.framework/Versions/A/Kit", isWeak: false)],
            rpaths: ["/usr/lib/swift", "@executable_path/Frameworks", frameworksRpath],
            existing: ["\(bundle)/Frameworks/Kit.framework/Versions/A/Kit"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/Kit.framework/Versions/A/Kit", hijackPath: "\(bundle)/MacOS/Frameworks/Kit.framework/Versions/A/Kit", resolvedPath: "\(bundle)/Frameworks/Kit.framework/Versions/A/Kit")]
        ),
        ExposureCase(
            label: "weak @rpath dependency whose only missing candidates are system paths is not exposed",
            dependencies: [DylibDependency(loadPath: "@rpath/libswiftFuture.dylib", isWeak: true)],
            rpaths: ["/usr/lib/swift"]
        ),
        ExposureCase(
            label: "bundle run path ahead of a shared-cache library is a genuine ordering exposure",
            dependencies: [DylibDependency(loadPath: "@rpath/libswiftCore.dylib", isWeak: false)],
            rpaths: [frameworksRpath, "/usr/lib/swift"],
            existing: ["/usr/lib/swift/libswiftCore.dylib"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libswiftCore.dylib", hijackPath: "\(bundle)/Frameworks/libswiftCore.dylib", resolvedPath: "/usr/lib/swift/libswiftCore.dylib")]
        ),

        // Sahte pozitif tuzağı: yinelenen rpath girdileri
        ExposureCase(
            label: "FP trap: duplicate run paths do not create a later hit for a library found first",
            dependencies: [DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: false)],
            rpaths: [frameworksRpath, frameworksRpath, "@loader_path/../Frameworks", "@executable_path", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libTbb.dylib"]
        ),
        ExposureCase(
            label: "duplicate run paths ahead of the hit are reported once",
            dependencies: [DylibDependency(loadPath: "@rpath/libTbb.dylib", isWeak: false)],
            rpaths: ["@executable_path", "@loader_path", "@executable_path", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libTbb.dylib"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libTbb.dylib", hijackPath: "\(bundle)/MacOS/libTbb.dylib", resolvedPath: "\(bundle)/Frameworks/libTbb.dylib")]
        ),

        // Sahte pozitif tuzağı: paket dışına çözülen rpath girdileri
        ExposureCase(
            label: "FP trap: run path outside the bundle that already holds the library is not exposed",
            dependencies: [DylibDependency(loadPath: "@rpath/libVendor.dylib", isWeak: false)],
            rpaths: ["/opt/vendor/lib", frameworksRpath],
            existing: ["/opt/vendor/lib/libVendor.dylib", "\(bundle)/Frameworks/libVendor.dylib"]
        ),
        ExposureCase(
            label: "FP trap: run path escaping the bundle after the hit is irrelevant",
            dependencies: [DylibDependency(loadPath: "@rpath/libVendor.dylib", isWeak: false)],
            rpaths: [frameworksRpath, "@executable_path/../../..", "/opt/vendor/lib"],
            existing: ["\(bundle)/Frameworks/libVendor.dylib"]
        ),
        ExposureCase(
            label: "run path outside the bundle ahead of the hit is resolved without clamping to the bundle",
            dependencies: [DylibDependency(loadPath: "@rpath/libVendor.dylib", isWeak: false)],
            rpaths: ["@executable_path/../../..", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libVendor.dylib"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libVendor.dylib", hijackPath: "/Apps/libVendor.dylib", resolvedPath: "\(bundle)/Frameworks/libVendor.dylib")]
        ),

        // Sahte pozitif tuzağı: salt-okunur / mühürlü birimdeki var olmayan rpath dizinleri
        ExposureCase(
            label: "FP trap: missing run path directory on a read-only volume is not a planting point",
            dependencies: [DylibDependency(loadPath: "@rpath/libVendor.dylib", isWeak: false)],
            rpaths: ["/Volumes/Installer/build/lib", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libVendor.dylib"],
            readOnlyPrefixes: ["/Volumes/Installer/"]
        ),
        ExposureCase(
            label: "FP trap: weak dependency missing on a read-only volume is not exposed",
            dependencies: [DylibDependency(loadPath: "@rpath/libOpt.dylib", isWeak: true)],
            rpaths: ["/Volumes/Installer/build/lib"],
            readOnlyPrefixes: ["/Volumes/Installer/"]
        ),
        ExposureCase(
            label: "read-only run path is skipped but the next writable gap is reported",
            dependencies: [DylibDependency(loadPath: "@rpath/libVendor.dylib", isWeak: false)],
            rpaths: ["/Volumes/Installer/build/lib", "@executable_path", frameworksRpath],
            existing: ["\(bundle)/Frameworks/libVendor.dylib"],
            readOnlyPrefixes: ["/Volumes/Installer/"],
            expected: [Expected(kind: .rpathOrder, loadPath: "@rpath/libVendor.dylib", hijackPath: "\(bundle)/MacOS/libVendor.dylib", resolvedPath: "\(bundle)/Frameworks/libVendor.dylib")]
        ),

        // Statik olarak çözülemeyenler
        ExposureCase(
            label: "relative load paths and relative run paths are never reported",
            dependencies: [
                DylibDependency(loadPath: "libRelative.dylib", isWeak: true),
                DylibDependency(loadPath: "@rpath/libOpt.dylib", isWeak: true),
            ],
            rpaths: ["build/lib"]
        ),
    ]

    @Test("Hijack exposure analysis over a fake file system", arguments: exposureCases)
    func analysesExposures(_ testCase: ExposureCase) {
        let found = DylibHijackAnalyzer.exposures(
            imagePath: Self.mainImage,
            executableDirectory: Self.executableDirectory,
            dependencies: testCase.dependencies,
            rpaths: testCase.rpaths,
            probe: Self.fakeProbe(existing: testCase.existing, readOnlyPrefixes: testCase.readOnlyPrefixes)
        )
        let summary = found.map {
            Expected(kind: $0.kind, loadPath: $0.loadPath, hijackPath: $0.hijackPath, resolvedPath: $0.resolvedPath)
        }
        #expect(summary == testCase.expected)
        for exposure in found {
            // Yerleştirme yolu her zaman adaylardan biridir ve bugünkü çözümden önce gelir.
            let hijackIndex = exposure.candidatePaths.firstIndex(of: exposure.hijackPath)
            #expect(hijackIndex != nil)
            if let resolved = exposure.resolvedPath, let hijackIndex {
                #expect(exposure.candidatePaths.firstIndex(of: resolved).map { $0 > hijackIndex } == true)
            }
            #expect(Set(exposure.candidatePaths).count == exposure.candidatePaths.count)
        }
    }

    @Test("Exposure carries weak flag and ordered candidates")
    func exposureCarriesRawData() {
        let dependency = DylibDependency(loadPath: "@rpath/Opt.framework/Opt", isWeak: true)
        let found = DylibHijackAnalyzer.exposures(
            imagePath: Self.mainImage,
            executableDirectory: Self.executableDirectory,
            dependencies: [dependency],
            rpaths: ["/usr/lib/swift", Self.frameworksRpath, "@executable_path"],
            probe: Self.fakeProbe(existing: [])
        )
        #expect(found == [
            DylibHijackExposure(
                kind: .weakMissing,
                loadPath: "@rpath/Opt.framework/Opt",
                isWeak: true,
                candidatePaths: [
                    "/usr/lib/swift/Opt.framework/Opt",
                    "\(Self.bundle)/Frameworks/Opt.framework/Opt",
                    "\(Self.bundle)/MacOS/Opt.framework/Opt",
                ],
                hijackPath: "\(Self.bundle)/Frameworks/Opt.framework/Opt",
                resolvedPath: nil
            ),
        ])
    }

    // MARK: - otool ayrıştırma

    @Test("otool -l parsing separates weak, strong, install name and run paths")
    func parsesLoadCommands() {
        let output = """
        /Apps/Demo.app/Contents/Frameworks/Kit.framework/Versions/A/Kit:
        Load command 4
                  cmd LC_ID_DYLIB
              cmdsize 64
                 name @rpath/Kit.framework/Versions/A/Kit (offset 24)
           time stamp 1 Thu Jan  1 02:00:01 1970
        Load command 10
                  cmd LC_LOAD_DYLINKER
              cmdsize 32
                 name /usr/lib/dyld (offset 12)
        Load command 12
                  cmd LC_LOAD_DYLIB
              cmdsize 80
                 name @rpath/Demo Helper.framework/Versions/A/Demo Helper (offset 24)
           time stamp 2 Thu Jan  1 02:00:02 1970
        Load command 13
                  cmd LC_LOAD_WEAK_DYLIB
              cmdsize 72
                 name @rpath/Sparkle.framework/Versions/B/Sparkle (offset 24)
        Load command 14
                  cmd LC_LOAD_DYLIB
              cmdsize 56
                 name @rpath/libDelay.dylib (offset 28)
              options weak delay-init
              current version 0.0.0
        Load command 15
                  cmd LC_REEXPORT_DYLIB
              cmdsize 56
                 name /usr/lib/libSystem.B.dylib (offset 24)
        Load command 20
                  cmd LC_RPATH
              cmdsize 48
                 path /usr/lib/swift (offset 12)
        Load command 21
                  cmd LC_RPATH
              cmdsize 48
                 path @executable_path/../Shared Frameworks (offset 12)
        Load command 22
              cmd LC_FUNCTION_STARTS
        """
        let info = DylibHijackAnalyzer.parseLoadCommands(output)
        #expect(info.dependencies == [
            DylibDependency(loadPath: "@rpath/Demo Helper.framework/Versions/A/Demo Helper", isWeak: false),
            DylibDependency(loadPath: "@rpath/Sparkle.framework/Versions/B/Sparkle", isWeak: true),
            DylibDependency(loadPath: "@rpath/libDelay.dylib", isWeak: true),
            DylibDependency(loadPath: "/usr/lib/libSystem.B.dylib", isWeak: false),
        ])
        #expect(info.rpaths == ["/usr/lib/swift", "@executable_path/../Shared Frameworks"])
    }

    @Test("otool -l parsing keeps universal slices apart and prefers the native one")
    func parsesPreferredArchitectureSlice() {
        func slice(_ architecture: String, rpaths: [String], library: String) -> String {
            var text = "/Apps/Demo.app/Contents/MacOS/Demo (architecture \(architecture)):\n"
            text += "Load command 1\n      cmd LC_LOAD_DYLIB\n     name \(library) (offset 24)\n"
            for rpath in rpaths {
                text += "Load command 2\n      cmd LC_RPATH\n     path \(rpath) (offset 12)\n"
            }
            return text
        }
        let intel = slice("x86_64", rpaths: ["@executable_path", "@executable_path/../Frameworks"], library: "@rpath/libIntel.dylib")
        let arm = slice("arm64", rpaths: ["@executable_path/../Frameworks"], library: "@rpath/libArm.dylib")

        let universal = DylibHijackAnalyzer.parseLoadCommands(intel + arm)
        #expect(universal.dependencies == [DylibDependency(loadPath: "@rpath/libArm.dylib", isWeak: false)])
        #expect(universal.rpaths == ["@executable_path/../Frameworks"])

        let intelOnly = DylibHijackAnalyzer.parseLoadCommands(slice("x86_64h", rpaths: [], library: "@rpath/libH.dylib") + intel)
        #expect(intelOnly.dependencies == [DylibDependency(loadPath: "@rpath/libIntel.dylib", isWeak: false)])

        let unknownOnly = DylibHijackAnalyzer.parseLoadCommands(slice("ppc", rpaths: ["/a"], library: "/b") + slice("i386", rpaths: ["/c"], library: "/d"))
        #expect(unknownOnly.rpaths == ["/a"])
    }

    // MARK: - Gerçek dosya sistemi

    @Test("Live probe: shared-cache system libraries count as present and are never exposed")
    func liveSharedCacheLibrariesAreNotExposed() throws {
        let systemLibrary = "/usr/lib/libSystem.B.dylib"
        #expect(DylibHijackAnalyzer.sharedCacheContains(systemLibrary))
        #expect(DylibHijackAnalyzer.livePathExists(systemLibrary))
        #expect(!DylibHijackAnalyzer.sharedCacheContains("/usr/lib/libVerificatorMissing-\(UUID().uuidString).dylib"))

        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("DylibHijack-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let image = tmp.appendingPathComponent("tool").path

        let weakSystem = DylibHijackAnalyzer.exposures(
            imagePath: image,
            executableDirectory: tmp.path,
            dependencies: [
                DylibDependency(loadPath: systemLibrary, isWeak: true),
                DylibDependency(loadPath: "@rpath/libSystem.B.dylib", isWeak: true),
            ],
            rpaths: ["/usr/lib", "@executable_path"]
        )
        #expect(weakSystem.isEmpty)

        // Önbellekteki kitaplık "mevcut" sayıldığı için önündeki yazılabilir boş dizin gerçek bir sıra açıklığıdır.
        let ordering = DylibHijackAnalyzer.exposures(
            imagePath: image,
            executableDirectory: tmp.path,
            dependencies: [DylibDependency(loadPath: "@rpath/libSystem.B.dylib", isWeak: false)],
            rpaths: ["@executable_path", "/usr/lib"]
        )
        #expect(ordering.map(\.kind) == [.rpathOrder])
        #expect(ordering.first?.resolvedPath == systemLibrary)
        #expect(ordering.first?.hijackPath == DylibHijackAnalyzer.normalizedAbsolutePath(tmp.path + "/libSystem.B.dylib"))
    }

    @Test("Live probe: sealed system volume and missing root-level directories are read-only")
    func liveReadOnlyVolumeDetection() throws {
        #expect(DylibHijackAnalyzer.liveIsOnReadOnlyVolume("/usr/lib/swift/Missing.framework/Versions/A/Missing"))
        #expect(DylibHijackAnalyzer.liveIsOnReadOnlyVolume("/verificator-missing-\(UUID().uuidString)/build/lib/libX.dylib"))

        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("DylibHijack-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        #expect(!DylibHijackAnalyzer.liveIsOnReadOnlyVolume(tmp.appendingPathComponent("not/yet/there/libX.dylib").path))
        #expect(!DylibHijackAnalyzer.livePathExists(tmp.appendingPathComponent("libX.dylib").path))

        // Mühürlü kök birimdeki var olmayan derleme dizini yerleştirme noktası değildir.
        let libraries = tmp.appendingPathComponent("lib", isDirectory: true)
        try FileManager.default.createDirectory(at: libraries, withIntermediateDirectories: true)
        try Data([0]).write(to: libraries.appendingPathComponent("libX.dylib"))
        let found = DylibHijackAnalyzer.exposures(
            imagePath: tmp.appendingPathComponent("tool").path,
            executableDirectory: tmp.path,
            dependencies: [DylibDependency(loadPath: "@rpath/libX.dylib", isWeak: false)],
            rpaths: ["/verificator-missing-\(UUID().uuidString)/build/lib", "@executable_path/lib"]
        )
        #expect(found.isEmpty)
    }

    @Test("Temp bundle fixture with real file existence")
    func tempBundleFixture() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("DylibHijack-\(UUID().uuidString)", isDirectory: true)
        let contents = tmp.appendingPathComponent("Fixture.app/Contents", isDirectory: true)
        let macOS = contents.appendingPathComponent("MacOS", isDirectory: true)
        let frameworks = contents.appendingPathComponent("Frameworks", isDirectory: true)
        let nested = frameworks.appendingPathComponent("Kit.framework/Versions/A", isDirectory: true)
        for directory in [macOS, nested, nested.appendingPathComponent("Frameworks", isDirectory: true)] {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        }
        defer { try? fm.removeItem(at: tmp) }

        let placeholder = Data([0xCF, 0xFA, 0xED, 0xFE])
        try placeholder.write(to: macOS.appendingPathComponent("Fixture"))
        try placeholder.write(to: frameworks.appendingPathComponent("libPresent.dylib"))
        try placeholder.write(to: nested.appendingPathComponent("Kit"))
        try placeholder.write(to: nested.appendingPathComponent("Frameworks/libInner.dylib"))

        let imagePath = macOS.appendingPathComponent("Fixture").path
        let dependencies = [
            DylibDependency(loadPath: "@rpath/libPresent.dylib", isWeak: false),
            DylibDependency(loadPath: "@rpath/libInner.dylib", isWeak: false),
            DylibDependency(loadPath: "@rpath/Kit.framework/Versions/A/Kit", isWeak: false),
            DylibDependency(loadPath: "@executable_path/../Frameworks/libOptional.dylib", isWeak: true),
            DylibDependency(loadPath: "@executable_path/../Frameworks/libPresent.dylib", isWeak: true),
            DylibDependency(loadPath: "/usr/lib/libSystem.B.dylib", isWeak: false),
            DylibDependency(loadPath: "/usr/lib/swift/libswiftVerificatorMissing.dylib", isWeak: true),
        ]
        let rpaths = [
            "/usr/lib/swift",
            "@executable_path/../Frameworks",
            "@loader_path/../Frameworks",
            "@executable_path/../Frameworks/Kit.framework/Versions/A/Frameworks",
        ]
        let found = DylibHijackAnalyzer.exposures(
            imagePath: imagePath,
            executableDirectory: macOS.path,
            dependencies: dependencies,
            rpaths: rpaths
        )

        let frameworksPath = DylibHijackAnalyzer.normalizedAbsolutePath(frameworks.path)
        #expect(found.count == 2)
        let ordering = try #require(found.first { $0.kind == .rpathOrder })
        #expect(ordering.loadPath == "@rpath/libInner.dylib")
        #expect(ordering.hijackPath == "\(frameworksPath)/libInner.dylib")
        #expect(ordering.resolvedPath == "\(frameworksPath)/Kit.framework/Versions/A/Frameworks/libInner.dylib")
        #expect(ordering.candidatePaths.count == 3)

        let weak = try #require(found.first { $0.kind == .weakMissing })
        #expect(weak.loadPath == "@executable_path/../Frameworks/libOptional.dylib")
        #expect(weak.hijackPath == "\(frameworksPath)/libOptional.dylib")
        #expect(weak.resolvedPath == nil)

        // Eksik dosyalar yerleştirildiğinde açıklık kalmaz.
        try placeholder.write(to: frameworks.appendingPathComponent("libInner.dylib"))
        try placeholder.write(to: frameworks.appendingPathComponent("libOptional.dylib"))
        let afterFix = DylibHijackAnalyzer.exposures(
            imagePath: imagePath,
            executableDirectory: macOS.path,
            dependencies: dependencies,
            rpaths: rpaths
        )
        #expect(afterFix.isEmpty)
    }

    @Test("Reading a real system binary through otool finds no exposure")
    func realSystemBinaryHasNoExposure() throws {
        let tool = URL(fileURLWithPath: "/bin/ls")
        let info = try #require(DylibHijackAnalyzer.loadInfo(forImageAt: tool.path))
        #expect(info.dependencies.contains(DylibDependency(loadPath: "/usr/lib/libSystem.B.dylib", isWeak: false)))
        #expect(DylibHijackAnalyzer.exposures(forImageAt: tool, mainExecutableURL: tool).isEmpty)
        #expect(DylibHijackAnalyzer.loadInfo(forImageAt: "/verificator-missing-\(UUID().uuidString)") == nil)
    }

    // MARK: - Mac App Store makbuzu

    /// `SEQUENCE { OID pkcs7-signedData, … }` başlıklı, bildirilen uzunluğu dosyaya uyan sentetik veri.
    private static func syntheticReceipt(payloadLength: Int = 300) -> Data {
        let oid: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]
        let body = oid + [UInt8](repeating: 0xA0, count: payloadLength)
        let header: [UInt8] = [0x30, 0x82, UInt8(body.count >> 8), UInt8(body.count & 0xFF)]
        return Data(header + body)
    }

    private static func makeBundle(receipt: Data?) throws -> (root: URL, bundle: URL) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Receipt-\(UUID().uuidString)", isDirectory: true)
        let bundle = root.appendingPathComponent("Store.app", isDirectory: true)
        try FileManager.default.createDirectory(at: bundle.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        if let receipt {
            let directory = bundle.appendingPathComponent("Contents/_MASReceipt", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try receipt.write(to: directory.appendingPathComponent("receipt"))
        }
        return (root, bundle)
    }

    @Test("Receipt: bundle without _MASReceipt reports absence")
    func receiptMissing() throws {
        let fixture = try Self.makeBundle(receipt: nil)
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let info = AppStoreReceiptInfo.inspect(bundleAt: fixture.bundle)
        #expect(!info.exists)
        #expect(info.byteSize == 0)
        #expect(!info.looksLikePKCS7)
        #expect(info.receiptPath.hasSuffix("Store.app/Contents/_MASReceipt/receipt"))
    }

    @Test("Receipt: PKCS#7 shaped receipt is recognised with its size")
    func receiptPresent() throws {
        let data = Self.syntheticReceipt()
        let fixture = try Self.makeBundle(receipt: data)
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let info = AppStoreReceiptInfo.inspect(bundleAt: fixture.bundle)
        #expect(info == AppStoreReceiptInfo(
            receiptPath: fixture.bundle.appendingPathComponent("Contents/_MASReceipt/receipt").path,
            exists: true,
            byteSize: Int64(data.count),
            looksLikePKCS7: true
        ))
    }

    @Test("Receipt: empty file exists but is not a container")
    func receiptEmpty() throws {
        let fixture = try Self.makeBundle(receipt: Data())
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let info = AppStoreReceiptInfo.inspect(bundleAt: fixture.bundle)
        #expect(info.exists)
        #expect(info.byteSize == 0)
        #expect(!info.looksLikePKCS7)
    }

    static let rejectedReceipts: [Data] = {
        let text = Data("this is not a receipt at all, just text".utf8)
        let truncated = Data(syntheticReceipt().prefix(120))
        let wrongContent = Data([0x30, 0x82, 0x00, 0x10] + [UInt8](repeating: 0x02, count: 16))
        let tagOnly = Data([0x30])
        let oversizedLength = Data([0x30, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05] + [UInt8](repeating: 0x00, count: 32))
        return [text, truncated, wrongContent, tagOnly, oversizedLength]
    }()

    @Test("Receipt: non-DER, truncated and wrong-content bytes are rejected", arguments: rejectedReceipts)
    func receiptRejected(_ bytes: Data) throws {
        let fixture = try Self.makeBundle(receipt: bytes)
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let info = AppStoreReceiptInfo.inspect(bundleAt: fixture.bundle)
        #expect(info.exists)
        #expect(info.byteSize == Int64(bytes.count))
        #expect(!info.looksLikePKCS7)
    }

    @Test("Receipt: header check accepts short, long and indefinite length encodings")
    func receiptHeaderEncodings() {
        let oid: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]
        let short = Data([0x30, UInt8(oid.count)] + oid)
        #expect(AppStoreReceiptInfo.looksLikePKCS7Container(header: short, totalSize: Int64(short.count)))
        #expect(!AppStoreReceiptInfo.looksLikePKCS7Container(header: short, totalSize: Int64(short.count) - 1))

        let indefinite = Data([0x30, 0x80] + oid + [0xA0, 0x80])
        #expect(AppStoreReceiptInfo.looksLikePKCS7Container(header: indefinite, totalSize: 4096))

        let long = Self.syntheticReceipt()
        #expect(AppStoreReceiptInfo.looksLikePKCS7Container(header: long.prefix(32), totalSize: Int64(long.count)))
        #expect(!AppStoreReceiptInfo.looksLikePKCS7Container(header: Data(), totalSize: 0))
    }

    @Test("Receipt: a directory at the receipt path is not a receipt")
    func receiptPathIsDirectory() throws {
        let fixture = try Self.makeBundle(receipt: nil)
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        try FileManager.default.createDirectory(
            at: fixture.bundle.appendingPathComponent("Contents/_MASReceipt/receipt", isDirectory: true),
            withIntermediateDirectories: true
        )
        let info = AppStoreReceiptInfo.inspect(bundleAt: fixture.bundle)
        #expect(!info.exists)
        #expect(!info.looksLikePKCS7)
    }
}
