// SPDX-License-Identifier: GPL-3.0-only
import CryptoKit
import Foundation
import os
import Testing
@testable import VerificatorCore
@testable import VerificatorKit

/// Güvenlik denetimi bulgularının (F1–F8) geri dönmesini engelleyen testler.
/// Tüm test paketleri yalnızca geçici dizinlerde oluşturulur.
@Suite("Security Audit Findings Regression Tests")
struct AuditFindingsRegressionTests {

    private func makeTempDirectory(prefix: String) throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private func makeIsolatedDefaults() -> (suiteName: String, defaults: UserDefaults) {
        let suiteName = "com.babadogantech.verificator.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        return (suiteName, defaults)
    }

    /// Apple imzalı `/usr/bin/true` kopyası (imza kopyada da geçerlidir).
    @discardableResult
    private func copyAppleSignedBinary(to url: URL) throws -> URL {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: url)
        return url
    }

    private func adhocSign(_ path: String, identifier: String? = nil) {
        var args = ["--force", "--sign", "-"]
        if let identifier {
            args += ["--identifier", identifier]
        }
        let result = ForensicScanner.runTool("/usr/bin/codesign", args: args + [path])
        #expect(result.exitCode == 0, "ad-hoc signing of the test fixture must succeed: \(result.output)")
    }

    /// Her mimari diliminin imzalı ilk kod sayfasında bir baytı yerinde değiştirir; gömülü imza ve sertifikalar aynı kalır.
    private func patchCodePagesInPlace(at url: URL) throws {
        var data = try Data(contentsOf: url)
        func bigEndian32(_ offset: Int) -> Int {
            Int(data[offset]) << 24 | Int(data[offset + 1]) << 16 | Int(data[offset + 2]) << 8 | Int(data[offset + 3])
        }
        var sliceOffsets = [0]
        if data.count > 8, bigEndian32(0) == 0xCAFE_BABE {
            sliceOffsets = (0..<bigEndian32(4)).map { bigEndian32(8 + $0 * 20 + 8) }
        }
        for offset in sliceOffsets where offset + 0x2000 < data.count {
            data[offset + 0x2000] ^= 0xFF
        }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.write(contentsOf: data)
    }

    private func makeSyntheticApp(named name: String, in directory: URL) throws -> URL {
        let appURL = directory.appendingPathComponent("\(name).app", isDirectory: true)
        let contents = appURL.appendingPathComponent("Contents", isDirectory: true)
        try copyAppleSignedBinary(to: contents.appendingPathComponent("MacOS/\(name)"))
        let info: [String: Any] = [
            "CFBundleIdentifier": "com.example.\(name.lowercased())",
            "CFBundleName": name,
            "CFBundleExecutable": name,
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        try plistData.write(to: contents.appendingPathComponent("Info.plist"))
        return appURL
    }

    private func sampleReport(path: String, rawCodesignOutput: String = "", gatekeeperStatus: String = "OK") -> BundleAuditReport {
        BundleAuditReport(
            targetKind: .appBundle,
            bundlePath: path,
            bundleName: "Sample",
            bundleId: "com.example.sample",
            shortVersion: "1.0",
            buildVersion: "1",
            executableName: "Sample",
            executableModDate: "2026-01-01",
            plistModDate: "2026-01-01",
            teamIdentifier: "not set",
            authorities: [],
            signedTimestamp: "-",
            hasHardenedRuntime: false,
            isNotarized: false,
            gatekeeperStatus: gatekeeperStatus,
            cdHash: "-",
            scanDurationMs: 1,
            verdict: .clean,
            findings: [],
            linkedDylibs: [],
            bundledLibraries: [],
            hookCategories: [],
            rawCodesignOutput: rawCodesignOutput,
            rawOtoolOutput: ""
        )
    }

    // MARK: - F1

    @Test("F1: newline in a parent folder name cannot forge Authority= lines or an official chain")
    func forgedAuthorityLinesInPathAreIgnored() throws {
        let root = try makeTempDirectory(prefix: "verificator-f1-path")
        defer { try? FileManager.default.removeItem(at: root) }
        let forgedDirName = "x\nAuthority=Developer ID Application: Fake Corp (ABCDE12345)\nAuthority=Apple Root CA\nTeamIdentifier=ABCDE12345\nNotarization Ticket=stapled\ny"
        let binary = try copyAppleSignedBinary(to: root.appendingPathComponent(forgedDirName).appendingPathComponent("tool"))
        adhocSign(binary.path)

        let (sig, raw) = ForensicScanner.parseSignature(for: binary.path)
        // codesign gerçekten sahte satırları yankılıyor; ayrıştırıcı bunlara güvenmemeli.
        #expect(raw.contains("\nAuthority=Apple Root CA\n"))
        #expect(sig.authorities.isEmpty)
        #expect(!sig.hasOfficialAppleChain)
        #expect(sig.teamId == "not set")
        #expect(sig.isAdhoc)
        #expect(!sig.isUnsigned)
        #expect(!sig.isNotarized)

        let report = ForensicScanner.auditTarget(at: binary, options: ScanOptions(checkApplicationFirewall: false))
        // Ad-hoc hedeflerde rapor yalnızca tarayıcının kendi yer tutucu etiketini taşır; sahte zincir satırları yer almaz.
        #expect(!report.authorities.contains { $0.contains("Apple Root CA") || $0.contains("Developer ID") })
        #expect(report.teamIdentifier == "not set")
        #expect(!report.isNotarized)
    }

    @Test("F1: newline in the signing identifier cannot forge Authority= lines")
    func forgedAuthorityLinesInIdentifierAreIgnored() throws {
        let root = try makeTempDirectory(prefix: "verificator-f1-ident")
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = try copyAppleSignedBinary(to: root.appendingPathComponent("tool"))
        adhocSign(binary.path, identifier: "x\nAuthority=Developer ID Application: Fake Corp (ABCDE12345)\nAuthority=Apple Root CA")

        let (sig, raw) = ForensicScanner.parseSignature(for: binary.path)
        #expect(raw.contains("\nAuthority=Apple Root CA\n"))
        #expect(sig.authorities.isEmpty)
        #expect(!sig.hasOfficialAppleChain)
        #expect(sig.isAdhoc)
    }

    @Test("F1: tool status markers in a file or folder name cannot change the signature outcome")
    func statusMarkersInPathAreIgnored() throws {
        let root = try makeTempDirectory(prefix: "verificator-f1-marker")
        defer { try? FileManager.default.removeItem(at: root) }

        // "imzasız" iletisini taşıyan klasör adı, bozuk imzalı ikiliyi "imzasız yerel derleme" gibi gösterememeli.
        let binary = try copyAppleSignedBinary(
            to: root.appendingPathComponent(ForensicScanner.unsignedCodeMarker).appendingPathComponent("tool")
        )
        try patchCodePagesInPlace(at: binary)
        let (sig, _) = ForensicScanner.parseSignature(for: binary.path)
        #expect(!sig.isUnsigned)
        let verification = ForensicScanner.verifyCodeSignature(
            at: binary.path,
            isUnsigned: sig.isUnsigned,
            isAdhoc: sig.isAdhoc,
            timeoutSeconds: ForensicScanner.executableVerifyTimeoutSeconds
        )
        #expect(!verification.isUnsigned)
        guard case .failed = verification.outcome else {
            Issue.record("patched binary must fail verification, got \(verification.outcome)")
            return
        }

        // Ad-hoc "mühürsüz paket" iletisini taşıyan klasör adı gerçek hatayı uyarıya düşürememeli.
        let markerPath = "/tmp/\(ForensicScanner.adhocUnsealedBundleMarker)/tool"
        let message = "\(markerPath): invalid signature (code or signature have been modified)"
        #expect(
            ForensicScanner.evaluateVerifyResult((output: message, exitCode: 1), path: markerPath, isUnsigned: false, isAdhoc: true)
                == .failed(message)
        )

        // spctl "accepted" yalnızca `<yol>: accepted` önekinde kabul edilir.
        #expect(!ForensicScanner.toolOutput("/tmp/accepted/App.app: rejected", reports: "accepted", forPath: "/tmp/accepted/App.app"))
        #expect(ForensicScanner.toolOutput("/tmp/accepted/App.app: accepted\nsource=Apple System", reports: "accepted", forPath: "/tmp/accepted/App.app"))
    }

    @Test("F1: an Apple-looking certificate name is official only when the chain is anchored to Apple")
    func officialChainRequiresAppleAnchor() throws {
        var forged = ForensicScanner.SignatureInfo()
        forged.authorities = ["Developer ID Application: Fake Corp (ABCDE12345)", "Apple Root CA"]
        forged.appleAnchorVerified = false
        #expect(!forged.hasOfficialAppleChain)

        let genuine = ForensicScanner.parseSignature(for: "/usr/bin/true").info
        #expect(genuine.appleAnchorVerified == true)
        #expect(genuine.hasOfficialAppleChain)
        #expect(genuine.authorities.last == "Apple Root CA")
        #expect(genuine.identifier == "com.apple.true")
        #expect(genuine.cdHash.count == 40)
    }

    // MARK: - F2

    @Test("F2: persistence audit does not list a patched Apple-signed binary as clean")
    func persistenceAuditVerifiesOfficialChainBinaries() throws {
        let root = try makeTempDirectory(prefix: "verificator-f2")
        defer { try? FileManager.default.removeItem(at: root) }
        let agents = root.appendingPathComponent("LaunchAgents", isDirectory: true)
        try FileManager.default.createDirectory(at: agents, withIntermediateDirectories: true)

        let intact = try copyAppleSignedBinary(to: root.appendingPathComponent("bin/intact-helper"))
        let patched = try copyAppleSignedBinary(to: root.appendingPathComponent("bin/patched-helper"))
        try patchCodePagesInPlace(at: patched)
        // Gömülü sertifika adları yamadan sonra da Apple zincirini gösterir.
        #expect(ForensicScanner.parseSignature(for: patched.path).info.authorities.contains("Apple Root CA"))

        for (label, binary) in [("com.example.intact", intact), ("com.example.patched", patched)] {
            let plist: [String: Any] = ["Label": label, "ProgramArguments": [binary.path], "RunAtLoad": true]
            let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            try data.write(to: agents.appendingPathComponent("\(label).plist"))
        }

        let summary = SystemAudit.auditPersistence(directories: [(.userAgent, agents)])
        let intactItem = try #require(summary.items.first { $0.label == "com.example.intact" })
        let patchedItem = try #require(summary.items.first { $0.label == "com.example.patched" })
        #expect(intactItem.verdict == .clean)
        #expect(intactItem.hasOfficialAppleChain)
        #expect(patchedItem.verdict == .tampered)
        #expect(patchedItem.findings.contains { $0.titleKey == .findingVerifyFailedTitle && $0.severity == .critical })

        #expect(ForensicScanner.validateAppleAnchoredExecutable(atPath: intact.path) == .valid)
        let adhoc = try copyAppleSignedBinary(to: root.appendingPathComponent("bin/adhoc-helper"))
        adhocSign(adhoc.path)
        #expect(ForensicScanner.validateAppleAnchoredExecutable(atPath: adhoc.path) == .notAppleAnchored)
    }

    // MARK: - F3

    @Test("F3: in-app update requires a valid Ed25519 signature and never claims an unverified check")
    func updateRequiresEd25519Signature() async throws {
        final class SignatureMockURLProtocol: URLProtocol {
            nonisolated(unsafe) static var handler: ((URLRequest) -> (HTTPURLResponse, Data))?
            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func startLoading() {
                guard let handler = Self.handler else { return }
                let (resp, data) = handler(request)
                client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: data)
                client?.urlProtocolDidFinishLoading(self)
            }
            override func stopLoading() {}
        }

        let privateKey = Curve25519.Signing.PrivateKey()
        let publicKeyBase64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
        let payload = Data("verificator-update-payload".utf8)
        let legacySigBase64 = try privateKey.signature(for: payload).base64EncodedString()
        let shaHex = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        let sigBase64 = try privateKey.signature(for: UpdateSignature.message(version: "9.9.1", sha256: shaHex)).base64EncodedString()
        let checksumsData = Data("\(shaHex)  Verificator-9.9.1.dmg\n".utf8)

        let dmgURL = URL(string: "https://github.com/berkbb/verificator-mac-universal/releases/download/v9.9.1/Verificator-9.9.1.dmg")!
        let legacySigURL = URL(string: "https://github.com/berkbb/verificator-mac-universal/releases/download/v9.9.1/Verificator-9.9.1.dmg.sig")!
        let sigURL = URL(string: "https://github.com/berkbb/verificator-mac-universal/releases/download/v9.9.1/Verificator-9.9.1.dmg.relsig")!
        let sumURL = URL(string: "https://github.com/berkbb/verificator-mac-universal/releases/download/v9.9.1/SHA256SUMS.txt")!

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [SignatureMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let destDir = try makeTempDirectory(prefix: "verificator-f3")
        defer { try? FileManager.default.removeItem(at: destDir) }

        let requestCount = OSAllocatedUnfairLock(initialState: 0)
        SignatureMockURLProtocol.handler = { req in
            requestCount.withLock { $0 += 1 }
            let url = req.url!
            let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            if url == dmgURL { return (resp, payload) }
            if url == sigURL { return (resp, Data(sigBase64.utf8)) }
            if url == legacySigURL { return (resp, Data(legacySigBase64.utf8)) }
            return (resp, checksumsData)
        }

        // İmza içermeyen, yalnızca eşleşen SHA256SUMS taşıyan sürüm reddedilir ve hedef klasöre hiçbir şey taşınmaz.
        let checksumOnly = AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: dmgURL, signatureURL: nil, checksumsURL: sumURL)
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.missingSignature) {
            _ = try await AppUpdateChecker.downloadAndVerify(
                release: checksumOnly,
                destinationDirectory: destDir,
                publicKeyOverride: publicKeyBase64,
                session: session
            )
        }
        #expect(!FileManager.default.fileExists(atPath: destDir.appendingPathComponent("Verificator-9.9.1.dmg").path))

        // Yalnızca eski tür (geçerli) `.dmg.sig` taşıyan sürüm, hiçbir istek yapılmadan reddedilir.
        let legacyOnly = AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: dmgURL, signatureURL: legacySigURL, checksumsURL: sumURL)
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.missingSignature) {
            _ = try await AppUpdateChecker.downloadAndVerify(
                release: legacyOnly,
                destinationDirectory: destDir,
                publicKeyOverride: publicKeyBase64,
                session: session
            )
        }

        // Gömülü açık anahtarı olmayan yapı ile güvenli olmayan dosya adı ya da sürüm metni de indirmeden önce elenir.
        let signed = AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: dmgURL, signatureURL: legacySigURL, checksumsURL: sumURL, releaseSignatureURL: sigURL)
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.missingPublicKey) {
            _ = try await AppUpdateChecker.downloadAndVerify(release: signed, destinationDirectory: destDir, publicKeyOverride: "", session: session)
        }
        let folderURL = URL(string: "https://github.com/berkbb/verificator-mac-universal/releases/download/v9.9.1/..")!
        #expect(folderURL.lastPathComponent == "..")
        for hostile in [
            AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: folderURL, checksumsURL: sumURL, releaseSignatureURL: sigURL),
            AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: URL(string: "https://github.com")!, checksumsURL: sumURL, releaseSignatureURL: sigURL),
            AppRelease(version: "9.9.1\n9.9.9", pageURL: dmgURL, downloadURL: dmgURL, checksumsURL: sumURL, releaseSignatureURL: sigURL),
        ] {
            await #expect(throws: AppUpdateChecker.VerifiedDownloadError.badFileName) {
                _ = try await AppUpdateChecker.downloadAndVerify(release: hostile, destinationDirectory: destDir, publicKeyOverride: publicKeyBase64, session: session)
            }
        }
        #expect(requestCount.withLock { $0 } == 0, "refusals above must happen before any request")

        // 9.9.1 için imzalanmış dosya 9.9.9 diye sunulursa reddedilir (eski sürümü yeniden oynatma) ve hedefe taşınmaz.
        let replayed = AppRelease(version: "9.9.9", pageURL: dmgURL, downloadURL: dmgURL, checksumsURL: sumURL, releaseSignatureURL: sigURL)
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.signatureInvalid) {
            _ = try await AppUpdateChecker.downloadAndVerify(release: replayed, destinationDirectory: destDir, publicKeyOverride: publicKeyBase64, session: session)
        }
        // Eski tür imza, `.relsig` yerine konsa da geçmez.
        let legacyAsRelease = AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: dmgURL, checksumsURL: sumURL, releaseSignatureURL: legacySigURL)
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.signatureInvalid) {
            _ = try await AppUpdateChecker.downloadAndVerify(release: legacyAsRelease, destinationDirectory: destDir, publicKeyOverride: publicKeyBase64, session: session)
        }
        #expect(!FileManager.default.fileExists(atPath: destDir.appendingPathComponent("Verificator-9.9.1.dmg").path))
        #expect(UpdateSignature.message(version: "9.9.1", sha256: "ABCDEF") == Data("verificator-update-v1\n9.9.1\nabcdef\n".utf8))

        // Yalnızca imza: kabul edilir, ama başarı metni SHA-256 tablosunun doğrulandığını söylemez.
        let signatureOnly = AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: dmgURL, signatureURL: nil, checksumsURL: nil, releaseSignatureURL: sigURL)
        let sigOnlyResult = try await AppUpdateChecker.downloadAndVerify(
            release: signatureOnly,
            destinationDirectory: destDir,
            publicKeyOverride: publicKeyBase64,
            session: session
        )
        #expect(sigOnlyResult.signatureVerified)
        #expect(!sigOnlyResult.checksumVerified)
        #expect(sigOnlyResult.successMessageKey == .appUpdateVerifiedSignatureOnly)

        let both = AppRelease(version: "9.9.1", pageURL: dmgURL, downloadURL: dmgURL, signatureURL: legacySigURL, checksumsURL: sumURL, releaseSignatureURL: sigURL)
        let bothResult = try await AppUpdateChecker.downloadAndVerify(
            release: both,
            destinationDirectory: destDir,
            publicKeyOverride: publicKeyBase64,
            session: session
        )
        #expect(bothResult.signatureVerified && bothResult.checksumVerified)
        #expect(bothResult.successMessageKey == .appUpdateVerifiedSuccess)

        // "SHA-256 ve Ed25519" metni yalnızca ikisi de doğrulandığında kullanılan anahtarda geçer.
        let table = StringTable(bundle: .main)
        for lang in AppLanguage.supportedCodes {
            #expect(!table.format(.appUpdateVerifiedSignatureOnly, language: lang, "abc", "f.dmg").contains("&"))
            #expect(table.format(.appUpdateVerifiedSignatureOnly, language: lang, "abc", "f.dmg").contains("f.dmg"))
            #expect(table.string(.appUpdateMissingSignature, language: lang).contains("Ed25519"))
        }
    }

    @Test("Release scripts sign both signature kinds, refuse unsigned packages and never replace a tag or release")
    func releaseScriptsAreStrict() throws {
        let scripts = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Scripts", isDirectory: true)
        func text(_ name: String) throws -> String { try String(contentsOf: scripts.appendingPathComponent(name), encoding: .utf8) }

        let package = try text("package.sh")
        #expect(package.contains(#"sign "$DMG_PATH" > "$DMG_PATH.sig""#))
        #expect(package.contains(#"sign-release "$VERSION" "$DMG_PATH" > "$DMG_PATH.relsig""#))
        #expect(package.contains(#"verify-release "$VERSION" "$DMG_PATH" "$(cat "$DMG_PATH.relsig")" "$APP_PUBLIC_KEY""#))
        #expect(!package.contains("UYARI"), "a missing or mismatched signing key must stop packaging, not warn")
        #expect(package.components(separatedBy: "exit 1").count - 1 >= 6)

        let release = try text("release.sh")
        for required in [
            #""dist/$NAME.dmg" "dist/$NAME.dmg.sig" "dist/$NAME.dmg.relsig" "dist/SHA256SUMS.txt""#,
            #"[ -z "$(git status --porcelain)" ]"#, #"[ "$BRANCH" = "main" ]"#, #"git rev-parse origin/main"#,
            #"refs/tags/$TAG"#, "git ls-remote --exit-code --tags origin", #"--notes-file "$NOTES""#, "--verify-tag",
            #"-gt 120000"#, #"https://github.com/$REPO/blob/$TAG/CHANGELOG.md"#, "--dry-run", "--draft", "--skip-tests",
        ] {
            #expect(release.contains(required), "release.sh must contain: \(required)")
        }
        for forbidden in ["tag -d", "--delete", "release delete", "--generate-notes", "--force", "push -f", "--clobber"] {
            #expect(!release.contains(forbidden), "release.sh must not contain: \(forbidden)")
        }

        let signing = try text("update_signing.swift")
        #expect(signing.contains(#""\#(UpdateSignature.messagePrefix)\n\(version)\n\(digest)\n""#))
    }

    // MARK: - F4

    @Test("F4: copyable firewall command cannot execute shell metacharacters from a file name")
    func unblockCommandIsShellSafe() throws {
        let root = try makeTempDirectory(prefix: "verificator-f4")
        defer { try? FileManager.default.removeItem(at: root) }
        let marker = root.appendingPathComponent("executed")
        let hostilePath = "/Applications/Tool$(touch \(marker.path)) `touch \(marker.path)` it's \"q\" $HOME;x.app"

        let command = ApplicationFirewall.unblockCommand(for: hostilePath)
        let prefix = "sudo \(ApplicationFirewall.binaryPath) --unblockapp "
        #expect(command.hasPrefix(prefix))

        // Aynı argümanı sudo olmadan kabuğa ver: yol birebir tek argüman olarak geri gelmeli ve hiçbir komut çalışmamalı.
        let argument = String(command.dropFirst(prefix.count))
        let echoed = ForensicScanner.runTool("/bin/sh", args: ["-c", "printf '%s' \(argument)"])
        #expect(echoed.exitCode == 0)
        #expect(echoed.output == hostilePath)
        #expect(!FileManager.default.fileExists(atPath: marker.path))
    }

    // MARK: - F5

    @Test("F5: a cached report is not served after the bundle changed on disk")
    @MainActor
    func cachedReportIsInvalidatedWhenBundleChanges() throws {
        let root = try makeTempDirectory(prefix: "verificator-f5")
        defer { try? FileManager.default.removeItem(at: root) }
        let (suiteName, defaults) = makeIsolatedDefaults()
        defer { UserDefaults.standard.removePersistentDomain(forName: suiteName) }
        let model = AppModel(
            settings: AppSettings(defaults: defaults),
            signatureStore: SignatureTrackerStore(fileURL: root.appendingPathComponent("history.json"))
        )

        let app = try makeSyntheticApp(named: "Cached", in: root).standardizedFileURL
        let executable = app.appendingPathComponent("Contents/MacOS/Cached")
        let cached = sampleReport(path: app.path)
        model.cacheReport(cached, forPath: app.path)

        // Değişmemiş paket önbellekten gelir.
        model.scan(app)
        #expect(model.report == cached)
        #expect(!model.isScanning)

        // Ana ikili yerinde değişir: paket dizininin kendi mtime/inode değeri aynı kalır.
        let handle = try FileHandle(forWritingTo: executable)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("patched".utf8))
        try handle.close()

        #expect(model.freshCachedReport(forPath: app.path) == nil)
        model.cacheReport(cached, forPath: app.path, fingerprint: "stale-fingerprint")
        model.scan(app)
        #expect(model.isScanning, "a changed bundle must be audited again instead of returning the cached report")
        model.cancelCurrentScan()
    }

    // MARK: - F6

    @Test("F6: watched folders re-queue a bundle modified in place and targets whose audit never ran")
    @MainActor
    func watchedFolderDetectsInPlaceBundleModification() throws {
        let root = try makeTempDirectory(prefix: "verificator-f6")
        defer { try? FileManager.default.removeItem(at: root) }
        let app = try makeSyntheticApp(named: "Watched", in: root)
        let frameworks = app.appendingPathComponent("Contents/Frameworks", isDirectory: true)
        try FileManager.default.createDirectory(at: frameworks, withIntermediateDirectories: true)

        let service = WatchedFolderService()
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)

        // Ana ikili yerinde değişir.
        let handle = try FileHandle(forWritingTo: app.appendingPathComponent("Contents/MacOS/Watched"))
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("patched".utf8))
        try handle.close()
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).map(\.lastPathComponent) == ["Watched.app"])
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)

        // Frameworks içine dylib bırakılır.
        try Data("dylib".utf8).write(to: frameworks.appendingPathComponent("hook.dylib"))
        let changed = service.collectChangedTargets(in: [root.path], includeBaseline: false)
        #expect(changed.map(\.lastPathComponent) == ["Watched.app"])

        // Denetimi tamamlanmayan hedef bir sonraki yoklamada yeniden kuyruğa girer.
        service.restoreUnauditedTargets(changed)
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).map(\.lastPathComponent) == ["Watched.app"])
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)
    }

    @Test("F5/F6: a file modified in place inside a nested framework invalidates the cache and re-queues the watched bundle")
    @MainActor
    func nestedFrameworkModificationIsDetected() throws {
        let root = try makeTempDirectory(prefix: "verificator-deep")
        defer { try? FileManager.default.removeItem(at: root) }
        let (suiteName, defaults) = makeIsolatedDefaults()
        defer { UserDefaults.standard.removePersistentDomain(forName: suiteName) }
        let model = AppModel(
            settings: AppSettings(defaults: defaults),
            signatureStore: SignatureTrackerStore(fileURL: root.appendingPathComponent("history.json"))
        )

        let app = try makeSyntheticApp(named: "Deep", in: root).standardizedFileURL
        let version = app.appendingPathComponent("Contents/Frameworks/Inner.framework/Versions/A", isDirectory: true)
        let helper = version.appendingPathComponent("Helpers/Tool.app/Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: helper, withIntermediateDirectories: true)
        let library = version.appendingPathComponent("Inner")
        let tool = helper.appendingPathComponent("Tool")
        try Data("library".utf8).write(to: library)
        try Data("tool".utf8).write(to: tool)

        let cached = sampleReport(path: app.path)
        model.cacheReport(cached, forPath: app.path)
        #expect(model.freshCachedReport(forPath: app.path) == cached)
        let service = WatchedFolderService()
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)
        let before = TargetChangeFingerprint.compute(atPath: app.path)
        #expect(before == TargetChangeFingerprint.compute(atPath: app.path))
        // Gezinti sınırlıdır: açılan dizin ve damgalanan girdi sayısı verilen üst sınırları aşmaz.
        let full = TargetChangeFingerprint.scan(atPath: app.path)
        #expect(full.directories >= 10 && full.directories <= TargetChangeFingerprint.maxDirectories)
        #expect(TargetChangeFingerprint.scan(atPath: app.path, maxDirectories: 3).directories == 3)
        #expect(TargetChangeFingerprint.scan(atPath: app.path, maxEntries: 4).entries <= 5)
        #expect(TargetChangeFingerprint.scan(atPath: app.path, maxDepth: 2).directories < full.directories)

        // Çerçevenin ikilisi yerinde değişir: `Versions/A`, `Inner.framework` ve `Frameworks` dizin girdileri aynı kalır.
        func appendInPlace(_ url: URL) throws {
            let handle = try FileHandle(forWritingTo: url)
            try handle.seekToEnd()
            try handle.write(contentsOf: Data("patched".utf8))
            try handle.close()
        }
        try appendInPlace(library)
        #expect(model.freshCachedReport(forPath: app.path) == nil)
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).map(\.lastPathComponent) == ["Deep.app"])
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).isEmpty)

        // Çerçevenin içindeki yardımcı uygulamanın ikilisi de (daha derinde) yakalanır.
        model.cacheReport(cached, forPath: app.path)
        try appendInPlace(tool)
        #expect(model.freshCachedReport(forPath: app.path) == nil)
        #expect(service.collectChangedTargets(in: [root.path], includeBaseline: false).map(\.lastPathComponent) == ["Deep.app"])
    }

    // MARK: - F7

    @Test("F7: a cancelled batch run cannot overwrite the state of the run that replaced it")
    @MainActor
    func replacedBatchRunDoesNotClobberNewRun() async throws {
        let root = try makeTempDirectory(prefix: "verificator-f7")
        defer { try? FileManager.default.removeItem(at: root) }
        let (suiteName, defaults) = makeIsolatedDefaults()
        defer { UserDefaults.standard.removePersistentDomain(forName: suiteName) }
        let model = AppModel(
            settings: AppSettings(defaults: defaults),
            signatureStore: SignatureTrackerStore(fileURL: root.appendingPathComponent("history.json"))
        )

        let firstDir = root.appendingPathComponent("FirstRun", isDirectory: true)
        let secondDir = root.appendingPathComponent("SecondRun", isDirectory: true)
        for index in 0..<3 {
            _ = try makeSyntheticApp(named: "First\(index)", in: firstDir)
        }
        for index in 0..<8 {
            _ = try makeSyntheticApp(named: "Second\(index)", in: secondDir)
        }

        model.startBatchScan(in: firstDir)
        model.startBatchScan(in: secondDir)

        var sawFirstRunState = false
        var sawIdleWhileSecondRunPending = false
        let deadline = ContinuousClock.now + .seconds(120)
        while ContinuousClock.now < deadline {
            if let summary = model.batchSummary {
                if summary.directoryPath == secondDir.path { break }
                sawFirstRunState = true
            } else if !model.isBatchScanning {
                sawIdleWhileSecondRunPending = true
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        // İptal edilen ilk çalıştırmanın tamamlanma bloğuna zaman tanı.
        try await Task.sleep(for: .milliseconds(300))

        #expect(!sawFirstRunState, "the cancelled first run published its partial summary")
        #expect(!sawIdleWhileSecondRunPending, "the cancelled first run cleared the scanning state of the second run")
        #expect(model.batchSummary?.directoryPath == secondDir.path)
        #expect(model.batchSummary?.totalCount == 8)
        #expect(!model.isBatchScanning)
    }

    // MARK: - F8

    @Test("F8: redacted export does not leak in raw tool output what the path masker hides")
    func redactedReportMasksPathsInsideToolOutput() {
        let masker = DiagnosticMasker(homePath: "/Users/tester", userName: "tester", salt: Data([1, 2, 3, 4]))
        let bundlePath = "/Users/tester/Documents/ClientName/Internal Tool.app"
        let raw = sampleReport(
            path: bundlePath,
            rawCodesignOutput: "Executable=\(bundlePath)/Contents/MacOS/Sample\nIdentifier=com.example.sample\n",
            gatekeeperStatus: "\(bundlePath): invalid signature (code or signature have been modified)"
        )
        let report = BundleAuditReport(
            targetKind: raw.targetKind,
            bundlePath: raw.bundlePath,
            bundleName: raw.bundleName,
            bundleId: raw.bundleId,
            shortVersion: raw.shortVersion,
            buildVersion: raw.buildVersion,
            executableName: raw.executableName,
            executableModDate: raw.executableModDate,
            plistModDate: raw.plistModDate,
            teamIdentifier: raw.teamIdentifier,
            authorities: raw.authorities,
            signedTimestamp: raw.signedTimestamp,
            hasHardenedRuntime: raw.hasHardenedRuntime,
            isNotarized: raw.isNotarized,
            spctlAssessment: "\(bundlePath): rejected",
            gatekeeperStatus: raw.gatekeeperStatus,
            cdHash: raw.cdHash,
            scanDurationMs: raw.scanDurationMs,
            verdict: .tampered,
            findings: [
                ForensicFinding(
                    severity: .critical,
                    titleKey: .findingVerifyFailedTitle,
                    descKey: .findingVerifyFailedDesc,
                    detailSuffix: "\(bundlePath): invalid signature"
                ),
            ],
            linkedDylibs: [],
            bundledLibraries: [],
            hookCategories: [],
            rawCodesignOutput: raw.rawCodesignOutput,
            rawOtoolOutput: "\(bundlePath)/Contents/MacOS/Sample:\n\t/Users/tester/Documents/ClientName/libhelper.dylib (compatibility version 1.0.0)\n",
            firewallAppState: FirewallAppState(targetPath: bundlePath, ruleStatus: .blocked, blockAllIncomingActive: false)
        )

        let redacted = report.redacted(using: masker)
        let maskedPath = masker.maskPath(bundlePath)
        #expect(redacted.bundlePath == maskedPath)
        #expect(redacted.rawCodesignOutput.hasPrefix("Executable=\(maskedPath)/Contents/MacOS/"))
        #expect(redacted.firewallAppState?.unblockCommand == ApplicationFirewall.unblockCommand(for: maskedPath))

        let exported = String(decoding: (try? redacted.jsonData()) ?? Data(), as: UTF8.self)
        #expect(!exported.isEmpty)
        for leaked in ["ClientName", "Internal Tool", "tester"] {
            #expect(!exported.contains(leaked), "redacted export leaks \"\(leaked)\"")
        }
    }
}
