// SPDX-License-Identifier: GPL-3.0-only
import AppKit
import CryptoKit
import Foundation
import os
import SwiftUI
import Testing
@testable import VerificatorCore
@testable import VerificatorKit

/// Güncelleme deneyiminin kardeş uygulamalarla hizalanan çekirdek kuralları: "İndir ve Doğrula" koşulu, güvenli arşiv adı
/// ve İndirilenler'de var olan dosyanın üzerine yazmama. Ağa çıkmaz (sahte `URLProtocol`).
@Suite("App Update Alignment: Core Rules")
struct AppUpdateAlignmentCoreTests {
    private static let base = "https://github.com/\(AppInfo.repository)/releases"

    private final class MockURLProtocol: URLProtocol {
        nonisolated(unsafe) static var handler: ((URLRequest) -> (HTTPURLResponse, Data))?
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func startLoading() {
            guard let handler = Self.handler else { return }
            let (response, data) = handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        }
        override func stopLoading() {}
    }

    @Test("canDownloadAndVerify needs the download address and the version-bound .relsig")
    func canDownloadAndVerifyTruthTable() throws {
        let page = try #require(URL(string: "\(Self.base)/tag/v9.9.2"))
        let dmg = try #require(URL(string: "\(Self.base)/download/v9.9.2/Verificator-9.9.2.dmg"))
        let legacy = try #require(URL(string: "\(Self.base)/download/v9.9.2/Verificator-9.9.2.dmg.sig"))
        let relsig = try #require(URL(string: "\(Self.base)/download/v9.9.2/Verificator-9.9.2.dmg.relsig"))
        let sums = try #require(URL(string: "\(Self.base)/download/v9.9.2/SHA256SUMS.txt"))

        for hasDownload in [false, true] {
            for hasLegacy in [false, true] {
                for hasSums in [false, true] {
                    for hasRelsig in [false, true] {
                        let release = AppRelease(
                            version: "9.9.2",
                            pageURL: page,
                            downloadURL: hasDownload ? dmg : nil,
                            signatureURL: hasLegacy ? legacy : nil,
                            checksumsURL: hasSums ? sums : nil,
                            releaseSignatureURL: hasRelsig ? relsig : nil
                        )
                        #expect(
                            release.canDownloadAndVerify == (hasDownload && hasRelsig),
                            "download=\(hasDownload) legacySig=\(hasLegacy) sums=\(hasSums) relsig=\(hasRelsig)"
                        )
                    }
                }
            }
        }
    }

    @Test("Safe archive file name: ASCII letters, digits and ._- only, at most 128 bytes, no leading dot")
    func safeFileNameTable() throws {
        let longest = String(repeating: "a", count: 124) + ".dmg"
        let accepted = ["Verificator-9.9.2.dmg", "Verificator_9.9.2-beta1.zip", "a.dmg", "UPPER.DMG", longest]
        for name in accepted {
            let url = try #require(URL(string: "\(Self.base)/download/v9.9.2/\(name)"))
            #expect(AppUpdateChecker.safeFileName(of: url) == name, "\(name)")
        }

        // Yüzde kodlaması çözülmüş son bileşen denetlenir: "..%2F..%2Fx.dmg" → "../../x.dmg".
        let rejected = [
            "..%2F..%2Fx.dmg", "%2E%2E", "..", ".hidden.dmg", "Verificator%209.9.2.dmg", "Verificat%C3%B6r.dmg",
            "a%3Ab.dmg", "a%5Cb.dmg", "a%0Ab.dmg", "a%2Bb.dmg", "a" + longest,
        ]
        for name in rejected {
            let url = try #require(URL(string: "\(Self.base)/download/v9.9.2/\(name)"))
            #expect(AppUpdateChecker.safeFileName(of: url) == nil, "\(name)")
        }
        #expect(AppUpdateChecker.safeFileName(of: try #require(URL(string: "https://github.com"))) == nil)
    }

    @Test("A download asset is used only when its address ends in the asset's own safe name")
    func parseDropsDownloadsWhoseAddressDoesNotMatchTheAssetName() throws {
        let repo = AppInfo.repository
        func json(dmgName: String, dmgAddressName: String) -> Data {
            Data("""
            {
              "tag_name": "v9.9.2",
              "html_url": "https://github.com/\(repo)/releases/tag/v9.9.2",
              "draft": false,
              "prerelease": false,
              "assets": [
                { "name": "\(dmgName)", "browser_download_url": "https://github.com/\(repo)/releases/download/v9.9.2/\(dmgAddressName)" },
                { "name": "Verificator-9.9.2.dmg.relsig", "browser_download_url": "https://github.com/\(repo)/releases/download/v9.9.2/Verificator-9.9.2.dmg.relsig" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/\(repo)/releases/download/v9.9.2/SHA256SUMS.txt" }
              ]
            }
            """.utf8)
        }

        let matching = try AppUpdateChecker.parse(json(dmgName: "Verificator-9.9.2.dmg", dmgAddressName: "Verificator-9.9.2.dmg"), repository: repo)
        #expect(matching.downloadURL?.lastPathComponent == "Verificator-9.9.2.dmg")
        #expect(matching.canDownloadAndVerify)

        // Büyük küçük harf farkı aynı ad sayılır (GitHub varlık adını adreste aynen kullanır).
        let caseOnly = try AppUpdateChecker.parse(json(dmgName: "verificator-9.9.2.DMG", dmgAddressName: "Verificator-9.9.2.dmg"), repository: repo)
        #expect(caseOnly.downloadURL != nil)

        // Adres başka bir dosyayı ya da güvenli olmayan bir adı gösteriyorsa indirme adresi yok sayılır; sürüm sayfası kalır.
        for (name, address) in [
            ("Verificator-9.9.2.dmg", "Other-9.9.2.dmg"),
            ("Verificator-9.9.2.dmg", "..%2F..%2FVerificator-9.9.2.dmg"),
            ("Verificator 9.9.2.dmg", "Verificator%209.9.2.dmg"),
            (".Verificator-9.9.2.dmg", ".Verificator-9.9.2.dmg"),
        ] {
            let release = try AppUpdateChecker.parse(json(dmgName: name, dmgAddressName: address), repository: repo)
            #expect(release.downloadURL == nil, "\(name) ← \(address)")
            #expect(release.releaseSignatureURL != nil)
            #expect(!release.canDownloadAndVerify)
            #expect(release.pageURL.absoluteString == "https://github.com/\(repo)/releases/tag/v9.9.2")
        }
    }

    @Test("freeURL keeps a free name and numbers a taken one like Finder")
    func freeURLPicksAnUnusedName() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("VerificatorFreeName-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }

        #expect(AppUpdateChecker.freeURL(for: "Verificator-9.9.2.dmg", in: dir).lastPathComponent == "Verificator-9.9.2.dmg")
        try Data("one".utf8).write(to: dir.appendingPathComponent("Verificator-9.9.2.dmg"))
        #expect(AppUpdateChecker.freeURL(for: "Verificator-9.9.2.dmg", in: dir).lastPathComponent == "Verificator-9.9.2 2.dmg")
        try Data("two".utf8).write(to: dir.appendingPathComponent("Verificator-9.9.2 2.dmg"))
        #expect(AppUpdateChecker.freeURL(for: "Verificator-9.9.2.dmg", in: dir).lastPathComponent == "Verificator-9.9.2 3.dmg")
        // Uzantısız ad da nokta eklenmeden numaralanır.
        try Data("three".utf8).write(to: dir.appendingPathComponent("Verificator"))
        #expect(AppUpdateChecker.freeURL(for: "Verificator", in: dir).lastPathComponent == "Verificator 2")
    }

    @Test("A verified download never replaces a file in the destination and the result points at the saved file")
    func verifiedDownloadKeepsExistingFilesAndReportsTheSavedName() async throws {
        let fm = FileManager.default
        let privateKey = Curve25519.Signing.PrivateKey()
        let publicKeyBase64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
        let payload = Data("verificator-free-name-payload".utf8)
        let shaHex = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        let sigBase64 = try privateKey.signature(for: UpdateSignature.message(version: "9.9.2", sha256: shaHex)).base64EncodedString()
        let checksums = Data("\(shaHex)  Verificator-9.9.2.dmg\n".utf8)

        let dmgURL = try #require(URL(string: "\(Self.base)/download/v9.9.2/Verificator-9.9.2.dmg"))
        let sigURL = try #require(URL(string: "\(Self.base)/download/v9.9.2/Verificator-9.9.2.dmg.relsig"))
        let sumURL = try #require(URL(string: "\(Self.base)/download/v9.9.2/SHA256SUMS.txt"))

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        let session = URLSession(configuration: config)
        let requestCount = OSAllocatedUnfairLock(initialState: 0)
        let servedPayload = OSAllocatedUnfairLock(initialState: payload)
        MockURLProtocol.handler = { request in
            requestCount.withLock { $0 += 1 }
            let url = request.url ?? dmgURL
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            if url == dmgURL { return (response, servedPayload.withLock { $0 }) }
            if url == sigURL { return (response, Data(sigBase64.utf8)) }
            return (response, checksums)
        }
        defer { MockURLProtocol.handler = nil }

        let dest = fm.temporaryDirectory.appendingPathComponent("VerificatorUpdateFreeName-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dest, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dest) }
        let existing = dest.appendingPathComponent("Verificator-9.9.2.dmg")
        let existingData = Data("the user's own file with the same name".utf8)
        try existingData.write(to: existing)

        // Güvenli olmayan dosya adı hiçbir istek yapılmadan reddedilir (var olan hata adıyla).
        let spaced = try #require(URL(string: "\(Self.base)/download/v9.9.2/Verificator%209.9.2.dmg"))
        let unsafe = AppRelease(version: "9.9.2", pageURL: dmgURL, downloadURL: spaced, checksumsURL: sumURL, releaseSignatureURL: sigURL)
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.badFileName) {
            _ = try await AppUpdateChecker.downloadAndVerify(release: unsafe, destinationDirectory: dest, publicKeyOverride: publicKeyBase64, session: session)
        }
        #expect(requestCount.withLock { $0 } == 0)

        let release = AppRelease(version: "9.9.2", pageURL: dmgURL, downloadURL: dmgURL, checksumsURL: sumURL, releaseSignatureURL: sigURL)
        let first = try await AppUpdateChecker.downloadAndVerify(release: release, destinationDirectory: dest, publicKeyOverride: publicKeyBase64, session: session)
        #expect(first.fileURL.lastPathComponent == "Verificator-9.9.2 2.dmg")
        #expect(first.fileURL.deletingLastPathComponent().standardizedFileURL.path == dest.standardizedFileURL.path)
        let existingAfterFirst = try Data(contentsOf: existing)
        #expect(existingAfterFirst == existingData, "the existing file is left untouched")
        // Doğrulanan dosya, kaydedilen dosyadır: sonuçtaki özet o dosyanın özetidir.
        let savedData = try Data(contentsOf: first.fileURL)
        let savedDigest = try UpdateChecksums.sha256(of: first.fileURL)
        #expect(savedData == payload)
        #expect(savedDigest == first.sha256)
        #expect(first.sha256 == shaHex && first.signatureVerified && first.checksumVerified)

        let second = try await AppUpdateChecker.downloadAndVerify(release: release, destinationDirectory: dest, publicKeyOverride: publicKeyBase64, session: session)
        #expect(second.fileURL.lastPathComponent == "Verificator-9.9.2 3.dmg")
        let firstAfterSecond = try Data(contentsOf: first.fileURL)
        #expect(firstAfterSecond == payload)

        // Doğrulanmayan indirme hedefe hiçbir şey bırakmaz ve var olanlara dokunmaz.
        servedPayload.withLock { $0 = Data("tampered".utf8) }
        await #expect(throws: AppUpdateChecker.VerifiedDownloadError.self) {
            _ = try await AppUpdateChecker.downloadAndVerify(release: release, destinationDirectory: dest, publicKeyOverride: publicKeyBase64, session: session)
        }
        let names = try fm.contentsOfDirectory(atPath: dest.path).sorted()
        #expect(names == ["Verificator-9.9.2 2.dmg", "Verificator-9.9.2 3.dmg", "Verificator-9.9.2.dmg"])
        let existingAtEnd = try Data(contentsOf: existing)
        #expect(existingAtEnd == existingData)
    }
}

/// Güncelleme deneyiminin model tarafı: ilk açılıştaki izin sorusu ve ana penceredeki bant. Ağa çıkmaz, pencere açmaz;
/// ayarlar testin geçici klasöründe kalır (`makeTestDefaults`).
@Suite("App Update Alignment: Consent & Banner", .serialized)
@MainActor
struct AppUpdateAlignmentModelTests {
    private static let base = "https://github.com/\(AppInfo.repository)/releases"

    private func release(_ version: String, relsig: Bool = true, checksums: Bool = true, download: Bool = true) -> AppRelease {
        let name = "Verificator-\(version).dmg"
        return AppRelease(
            version: version,
            pageURL: URL(string: "\(Self.base)/tag/v\(version)")!,
            downloadURL: download ? URL(string: "\(Self.base)/download/v\(version)/\(name)") : nil,
            checksumsURL: checksums ? URL(string: "\(Self.base)/download/v\(version)/SHA256SUMS.txt") : nil,
            releaseSignatureURL: relsig ? URL(string: "\(Self.base)/download/v\(version)/\(name).relsig") : nil
        )
    }

    /// Bir "açılış": aynı ayar deposu üzerinde yeni ayarlar ve yeni model. Varsayılan çağrılar ağa çıkar ve uyarı penceresi
    /// açar; ikisi de olay kaydeden sahteleriyle değiştirilir.
    @MainActor
    private final class Launch {
        let settings: AppSettings
        let model: AppModel
        var events: [String] = []
        var answer = true
        var latest: Result<AppRelease, Error> = .failure(URLError(.notConnectedToInternet))
        var lastQuestion: (title: String, message: String, allow: String, deny: String)?

        init(defaults: UserDefaults, storeURL: URL) {
            settings = AppSettings(defaults: defaults)
            // Açılışın yerel yapay zekâ sunucularını (127.0.0.1) yoklamaması için.
            settings.aiSuggestions = false
            model = AppModel(settings: settings, signatureStore: SignatureTrackerStore(fileURL: storeURL))
            model.fetchLatestAppRelease = { [unowned self] in
                self.events.append("fetch")
                return try self.latest.get()
            }
            model.showUpdateConsentAlert = { [unowned self] title, message, allow, deny in
                self.events.append("ask")
                self.lastQuestion = (title, message, allow, deny)
                return self.answer
            }
        }
    }

    private func makeStoreURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("VerificatorUpdateAlignment-\(UUID().uuidString).json")
    }

    @Test("The first launch asks before any request; allowing persists both settings and runs the first check")
    func firstLaunchAsksBeforeAnyRequestAndAllowPersists() async {
        let (_, defaults) = makeTestDefaults("VerificatorUpdateConsentAllow")
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }

        let first = Launch(defaults: defaults, storeURL: storeURL)
        #expect(!first.settings.checkUpdatesAtLaunch && !first.settings.updateConsentAsked)
        first.latest = .success(release("999.0.0"))

        await first.model.launch()
        #expect(first.events.isEmpty, "the launch itself neither asks nor connects")
        #expect(first.model.updateConsentPending)
        #expect(first.model.appUpdateState == .idle)

        await first.model.presentUpdateConsentIfPending()
        #expect(first.events == ["ask", "fetch"], "the question comes before the first request")
        #expect(first.settings.checkUpdatesAtLaunch && first.settings.updateConsentAsked)
        #expect(defaults.object(forKey: VerificatorPreferenceKey.checkUpdatesAtLaunch) as? Bool == true)
        #expect(defaults.object(forKey: VerificatorPreferenceKey.updateConsentAsked) as? Bool == true)
        #expect(first.model.appUpdateState == .available(release("999.0.0")))
        #expect(!first.model.updateConsentPending)

        // Soru yinelenmez.
        await first.model.presentUpdateConsentIfPending()
        #expect(first.events == ["ask", "fetch"])

        // Sonraki açılış: sorulmaz, sessizce denetlenir.
        let second = Launch(defaults: defaults, storeURL: storeURL)
        second.latest = .success(release(AppInfo.version))
        await second.model.launch()
        await second.model.presentUpdateConsentIfPending()
        #expect(second.events == ["fetch"])
        #expect(second.model.appUpdateState == .upToDate)
    }

    @Test("Declining persists both settings and no request is ever made")
    func decliningPersistsAndNeverConnects() async {
        let (_, defaults) = makeTestDefaults("VerificatorUpdateConsentDeny")
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }

        let first = Launch(defaults: defaults, storeURL: storeURL)
        first.answer = false
        await first.model.launch()
        await first.model.presentUpdateConsentIfPending()
        #expect(first.events == ["ask"])
        #expect(!first.settings.checkUpdatesAtLaunch && first.settings.updateConsentAsked)
        #expect(defaults.object(forKey: VerificatorPreferenceKey.checkUpdatesAtLaunch) as? Bool == false)
        #expect(defaults.object(forKey: VerificatorPreferenceKey.updateConsentAsked) as? Bool == true)
        #expect(first.model.appUpdateState == .idle)

        let second = Launch(defaults: defaults, storeURL: storeURL)
        await second.model.launch()
        await second.model.presentUpdateConsentIfPending()
        #expect(second.events.isEmpty, "a declined question is neither repeated nor followed by a request")
    }

    @Test("A managed launch-check preference skips the question and its value applies")
    func managedPreferenceSkipsTheQuestion() async {
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }

        // Kuruluş denetimi kapalı tutuyor: sorulmaz, bağlanılmaz, "soruldu" kaydı yazılmaz.
        let (_, offDefaults) = makeTestDefaults("VerificatorUpdateConsentManagedOff")
        let off = Launch(defaults: offDefaults, storeURL: storeURL)
        off.settings.managedKeysOverride = [VerificatorPreferenceKey.checkUpdatesAtLaunch]
        await off.model.launch()
        #expect(!off.model.updateConsentPending)
        await off.model.presentUpdateConsentIfPending()
        #expect(off.events.isEmpty)
        #expect(!off.settings.updateConsentAsked && !off.settings.checkUpdatesAtLaunch)

        // Kuruluş denetimi zorunlu kılıyor: sorulmadan sessizce denetlenir.
        let (_, onDefaults) = makeTestDefaults("VerificatorUpdateConsentManagedOn")
        onDefaults.set(true, forKey: VerificatorPreferenceKey.checkUpdatesAtLaunch)
        let on = Launch(defaults: onDefaults, storeURL: storeURL)
        on.settings.managedKeysOverride = [VerificatorPreferenceKey.checkUpdatesAtLaunch]
        on.latest = .success(release(AppInfo.version))
        await on.model.launch()
        await on.model.presentUpdateConsentIfPending()
        #expect(on.events == ["fetch"])
        #expect(!on.settings.updateConsentAsked)
    }

    @Test("A launch that opens a file or address leaves the question for the next launch")
    func anIncomingOpenPostponesTheQuestion() async {
        let (_, defaults) = makeTestDefaults("VerificatorUpdateConsentIncoming")
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }

        let opened = Launch(defaults: defaults, storeURL: storeURL)
        // Var olmayan, desteklenmeyen bir dosya: hiçbir denetim başlamaz, ama açılış bir dosyayla gelmiştir.
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent("verificator-missing-\(UUID().uuidString).txt")
        opened.model.handleIncomingURLs([missing])
        #expect(!opened.model.isScanning && opened.model.currentBundleURL == nil)
        await opened.model.launch()
        #expect(!opened.model.updateConsentPending)
        await opened.model.presentUpdateConsentIfPending()
        #expect(opened.events.isEmpty)
        #expect(!opened.settings.updateConsentAsked, "nothing was answered, so the next plain launch still asks")

        let plain = Launch(defaults: defaults, storeURL: storeURL)
        await plain.model.launch()
        await plain.model.presentUpdateConsentIfPending()
        #expect(plain.events.first == "ask")
    }

    @Test("The question is localized, names the Settings tab and mentions no engine")
    func theQuestionIsLocalizedAndNamesOnlyVerificator() async {
        for language in [AppLanguage.tr, .en, .ro] {
            let (_, defaults) = makeTestDefaults("VerificatorUpdateConsentText-\(language.rawValue)")
            let storeURL = makeStoreURL()
            defer { try? FileManager.default.removeItem(at: storeURL) }
            let launch = Launch(defaults: defaults, storeURL: storeURL)
            launch.settings.language = language
            launch.answer = false
            await launch.model.launch()
            await launch.model.presentUpdateConsentIfPending()

            let settings = launch.settings
            let question = launch.lastQuestion
            #expect(question?.title == settings.t(.consentTitle))
            #expect(question?.message == settings.t(.consentMessage, settings.t(.settingsAdvanced)))
            #expect(question?.allow == settings.t(.consentAllow))
            #expect(question?.deny == settings.t(.consentDeny))
            let message = question?.message ?? ""
            #expect(message.contains("Verificator") && message.contains("GitHub"))
            #expect(message.contains("› " + settings.t(.settingsAdvanced)))
            #expect(!message.contains("%") && !message.contains("consentMessage"))
            for word in ["engine", "motor", "7-zip"] {
                #expect(!message.lowercased().contains(word), "\(language.rawValue): \(word)")
            }
            // Dördüncü Ayarlar sekmesi artık bir motoru anmaz.
            #expect(!settings.t(.settingsAdvanced).lowercased().contains("motor"))
            #expect(!settings.t(.settingsAdvanced).lowercased().contains("engine"))
        }
    }

    @Test("The banner shows a newer version until it is verified, and Later hides only that version")
    func bannerVisibilityAndLaterPerVersion() async {
        let (_, defaults) = makeTestDefaults("VerificatorUpdateBanner")
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }
        let launch = Launch(defaults: defaults, storeURL: storeURL)
        let model = launch.model

        #expect(model.appUpdateState == .idle && model.updateBannerRelease == nil)

        // Güncel, sürümü yok ya da başarısız denetim: bant yok.
        launch.latest = .success(release(AppInfo.version))
        await model.checkForAppUpdate(interactive: false)
        #expect(model.appUpdateState == .upToDate && model.updateBannerRelease == nil)
        launch.latest = .failure(AppUpdateChecker.CheckError.noReleases)
        await model.checkForAppUpdate(interactive: false)
        #expect(model.appUpdateState == .noReleases && model.updateBannerRelease == nil)
        launch.latest = .failure(AppUpdateChecker.CheckError.badResponse(500))
        await model.checkForAppUpdate(interactive: false)
        #expect(model.updateBannerRelease == nil)
        model.appUpdateState = .checking
        #expect(model.updateBannerRelease == nil)

        // Yeni sürüm: bant görünür; indirme sürerken ve başarısız olunca da kalır (durumu kendi satırında gösterir).
        let newer = release("999.0.0")
        launch.latest = .success(newer)
        model.appUpdateState = .idle
        await model.checkForAppUpdate(interactive: false)
        #expect(model.updateBannerRelease == newer)
        model.updateDownloadState = .downloading
        #expect(model.updateBannerRelease == newer)
        model.updateDownloadState = .failed("HTTP 503")
        #expect(model.updateBannerRelease == newer)

        // Doğrulanıp indirilen sürümde bant kapanır.
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("Verificator-999.0.0.dmg")
        model.updateDownloadState = .verified(
            VerifiedUpdateResult(fileURL: file, sha256: String(repeating: "ab", count: 32), signatureVerified: true, checksumVerified: true)
        )
        #expect(model.updateBannerRelease == nil)
        model.updateDownloadState = .idle
        #expect(model.updateBannerRelease == newer)

        // "Sonra" yalnızca o sürümü, yalnızca bu oturumda gizler.
        model.dismissUpdateBanner(newer)
        #expect(model.updateBannerRelease == nil)
        await model.checkForAppUpdate(interactive: false)
        #expect(model.appUpdateState == .available(newer) && model.updateBannerRelease == nil)
        let newest = release("999.1.0")
        launch.latest = .success(newest)
        await model.checkForAppUpdate(interactive: false)
        #expect(model.updateBannerRelease == newest)

        let nextSession = Launch(defaults: defaults, storeURL: storeURL)
        nextSession.latest = .success(newer)
        await nextSession.model.checkForAppUpdate(interactive: false)
        #expect(nextSession.model.updateBannerRelease == newer, "Later is not persisted")
        #expect(launch.events.allSatisfy { $0 == "fetch" } && nextSession.events == ["fetch"], "silent checks never ask")
    }

    @Test("The banner view takes room in the window only while there is a version to show")
    func bannerViewLaysOutOnlyWhenThereIsAVersionToShow() async {
        _ = NSApplication.shared
        let (_, defaults) = makeTestDefaults("VerificatorUpdateBannerView")
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }
        let launch = Launch(defaults: defaults, storeURL: storeURL)
        launch.settings.language = .en
        let model = launch.model

        func bannerHeight() -> CGFloat {
            let host = NSHostingView(rootView: UpdateBanner(model: model, settings: launch.settings).frame(width: 720))
            host.layoutSubtreeIfNeeded()
            return host.fittingSize.height
        }

        #expect(bannerHeight() == 0)
        let newer = release("999.0.0")
        launch.latest = .success(newer)
        await model.checkForAppUpdate(interactive: false)
        let shown = bannerHeight()
        #expect(shown > 0)
        // İndirme sürerken ve başarısız olunca bant yerinde kalır (durumu kendi satırında gösterir).
        model.updateDownloadState = .downloading
        #expect(bannerHeight() > 0)
        model.updateDownloadState = .failed("HTTP 503")
        #expect(bannerHeight() > 0)
        model.updateDownloadState = .idle
        model.dismissUpdateBanner(newer)
        #expect(bannerHeight() == 0)
    }

    @Test("The banner offers Download & Verify only for a release that can be verified")
    func bannerActionFollowsCanDownloadAndVerify() {
        let (_, defaults) = makeTestDefaults("VerificatorUpdateBannerAction")
        let storeURL = makeStoreURL()
        defer { try? FileManager.default.removeItem(at: storeURL) }
        let launch = Launch(defaults: defaults, storeURL: storeURL)
        let model = launch.model

        #expect(model.updateBannerActionTitle(release("999.0.0")) == .appUpdateDownloadAndVerify)
        #expect(model.updateBannerActionTitle(release("999.0.0", checksums: false)) == .appUpdateDownloadAndVerify)
        // Yalnızca SHA256SUMS taşıyan sürüm doğrulanamaz: düz indirme (sürüm sayfası) önerilir.
        #expect(model.updateBannerActionTitle(release("999.0.0", relsig: false)) == .appUpdateDownload)
        #expect(model.updateBannerActionTitle(release("999.0.0", relsig: false, checksums: false)) == .appUpdateDownload)
        #expect(model.updateBannerActionTitle(release("999.0.0", download: false)) == .appUpdateDownload)
    }
}
