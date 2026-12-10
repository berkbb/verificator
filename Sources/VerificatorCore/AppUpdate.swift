// SPDX-License-Identifier: GPL-3.0-only
import CryptoKit
import Foundation

/// GitHub Releases'teki bir Verificator sürümü.
public struct AppRelease: Sendable, Equatable {
    public let version: String
    public let pageURL: URL
    public let downloadURL: URL?
    /// Eski tür imza (`.dmg.sig`, yalnızca DMG baytları); önceki sürümler bunu ister, bu sürüm yeterli saymaz.
    public let signatureURL: URL?
    public let checksumsURL: URL?
    /// Sürüm numarasını da kapsayan imza (`.dmg.relsig`); güncelleme için zorunludur.
    public let releaseSignatureURL: URL?

    public init(
        version: String,
        pageURL: URL,
        downloadURL: URL?,
        signatureURL: URL? = nil,
        checksumsURL: URL? = nil,
        releaseSignatureURL: URL? = nil
    ) {
        self.version = version
        self.pageURL = pageURL
        self.downloadURL = downloadURL
        self.signatureURL = signatureURL
        self.checksumsURL = checksumsURL
        self.releaseSignatureURL = releaseSignatureURL
    }

    /// Sürüm uygulama içinde indirilip doğrulanabilir mi? (indirme adresi ve sürüme bağlı Ed25519 imzası; `SHA256SUMS`
    /// tek başına yetmez, `downloadAndVerify` onu `missingSignature` ile reddeder)
    public var canDownloadAndVerify: Bool {
        downloadURL != nil && releaseSignatureURL != nil
    }
}

public struct VerifiedUpdateResult: Sendable, Equatable {
    public let fileURL: URL
    public let sha256: String
    public let signatureVerified: Bool
    public let checksumVerified: Bool

    public init(fileURL: URL, sha256: String, signatureVerified: Bool, checksumVerified: Bool) {
        self.fileURL = fileURL
        self.sha256 = sha256
        self.signatureVerified = signatureVerified
        self.checksumVerified = checksumVerified
    }

    /// Başarı metni yalnızca gerçekten doğrulanan denetimleri anar (SHA-256 tablosu yoksa yalnızca Ed25519).
    public var successMessageKey: LKey {
        checksumVerified ? .appUpdateVerifiedSuccess : .appUpdateVerifiedSignatureOnly
    }
}

/// Verificator güncellemesini GitHub Releases üzerinden denetler ve indirilen sürümü SHA-256 + Ed25519 ile doğrular.
public enum AppUpdateChecker {
    public enum CheckError: Error, Equatable, Sendable {
        case noReleases
        case badResponse(Int)
        case invalidData
    }

    public enum VerifiedDownloadError: Error, Equatable, Sendable, LocalizedError {
        case noDownloadURL
        case downloadFailed(Int)
        case missingPublicKey
        case missingVerificationMetadata
        case missingSignature
        case badFileName
        case checksumMismatch(expected: String, actual: String)
        case signatureInvalid

        public var errorDescription: String? {
            switch self {
            case .noDownloadURL:
                return "No verified download asset URL found."
            case .downloadFailed(let status):
                return "HTTP \(status)"
            case .missingPublicKey:
                return "Embedded Ed25519 public key (VerificatorUpdatePublicEDKey) is missing."
            case .missingVerificationMetadata:
                return "Release does not include .relsig or SHA256SUMS verification metadata."
            case .missingSignature:
                return "Release does not include a version-bound Ed25519 .relsig signature; the update was refused."
            case .badFileName:
                return "Release archive name or version text is not acceptable; the update was refused."
            case .checksumMismatch(let expected, let actual):
                return "SHA-256 mismatch (expected \(expected.prefix(12))..., got \(actual.prefix(12))...)."
            case .signatureInvalid:
                return "Ed25519 signature verification failed."
            }
        }
    }

    public static func latestReleaseURL(repository: String) -> URL? {
        URL(string: "https://api.github.com/repos/\(repository)/releases/latest")
    }

    public static func parse(_ data: Data, repository: String) throws -> AppRelease {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CheckError.invalidData
        }
        if let msg = object["message"] as? String, msg.localizedCaseInsensitiveContains("not found") {
            throw CheckError.noReleases
        }
        guard let tag = object["tag_name"] as? String,
              let page = (object["html_url"] as? String).flatMap(URL.init(string:)),
              object["draft"] as? Bool != true, object["prerelease"] as? Bool != true else {
            throw CheckError.invalidData
        }
        // Sürüm numarası imzalanan iletiye, günlüğe ve uyarıya gider: yalnızca kısa bir sürüm metni kabul edilir.
        guard isVersionText(normalizedVersion(tag)) else { throw CheckError.invalidData }
        guard isReleaseURL(page, repository: repository, download: false) else {
            AppLog.shared.warning(.update, "Ignored a release page outside GitHub releases of \(repository)", detail: page.absoluteString)
            throw CheckError.invalidData
        }
        let assets = (object["assets"] as? [[String: Any]]) ?? []
        func asset(matching predicate: (String) -> Bool) -> URL? {
            guard let url = assets.first(where: {
                guard let name = ($0["name"] as? String)?.lowercased() else { return false }
                return predicate(name)
            })
            .flatMap({ $0["browser_download_url"] as? String })
            .flatMap(URL.init(string:)) else { return nil }
            guard isReleaseURL(url, repository: repository, download: true) else {
                AppLog.shared.warning(.update, "Ignored a download address outside GitHub releases of \(repository)", detail: url.absoluteString)
                return nil
            }
            return url
        }

        // İndirilen dosyanın adı adresin son bileşeninden gelir: yalnızca varlık adıyla aynı, güvenli bir dosya adı taşıyan
        // adres indirilir (öbürü yok sayılır; sürüm sayfası yine açılabilir).
        func download(withSuffix suffix: String) -> URL? {
            guard let name = assets.compactMap({ $0["name"] as? String }).first(where: { $0.lowercased().hasSuffix(suffix) }),
                  let url = asset(matching: { $0.hasSuffix(suffix) }) else { return nil }
            guard safeFileName(of: url)?.lowercased() == name.lowercased() else {
                AppLog.shared.warning(.update, "Ignored a download whose address does not end in a safe asset name", detail: url.absoluteString)
                return nil
            }
            return url
        }

        let dmgURL = download(withSuffix: ".dmg")
        let zipURL = download(withSuffix: ".zip")
        let sigURL = asset { $0.hasSuffix(".dmg.sig") } ?? asset { $0.hasSuffix(".sig") }
        let relsigURL = asset { $0.hasSuffix(".dmg.relsig") }
        let checksumURL = asset { $0 == "sha256sums.txt" || $0 == "sha256sums" }

        return AppRelease(
            version: normalizedVersion(tag),
            pageURL: page,
            downloadURL: dmgURL ?? zipURL,
            signatureURL: sigURL,
            checksumsURL: checksumURL,
            releaseSignatureURL: relsigURL
        )
    }

    public static func isReleaseURL(_ url: URL, repository: String, download: Bool) -> Bool {
        guard url.scheme?.lowercased() == "https", url.host?.lowercased() == "github.com",
              url.user == nil, url.password == nil, url.port == nil || url.port == 443 else { return false }
        let prefix = "/" + repository.lowercased() + (download ? "/releases/download/" : "/releases/")
        return url.standardized.path.lowercased().hasPrefix(prefix)
    }

    /// Adresin son bileşeni güvenli bir dosya adıysa onu döndürür: yalnızca ASCII harf, rakam, ".", "_" ve "-"; en çok 128
    /// bayt, nokta ile başlamaz (".", "..", gizli dosya) ve yol ayracı içermez. `URL.lastPathComponent` yüzde kodlamasını
    /// çözer ("..%2F..%2Fx.dmg" → "../../x.dmg"); böyle bir ad klasörün dışına taşınırdı.
    static func safeFileName(of url: URL) -> String? {
        let name = url.lastPathComponent
        guard !name.isEmpty, name.utf8.count <= 128, !name.hasPrefix("."),
              name.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2E || $0 == 0x5F || $0 == 0x2D })
        else { return nil }
        return name
    }

    /// Klasörde henüz olmayan bir ad: "Ad.dmg", "Ad 2.dmg", "Ad 3.dmg"… Var olan bir dosyanın üzerine asla yazılmaz.
    static func freeURL(for name: String, in directory: URL) -> URL {
        let base = (name as NSString).deletingPathExtension, ext = (name as NSString).pathExtension
        var candidate = directory.appendingPathComponent(name)
        var number = 2
        while FileManager.default.fileExists(atPath: candidate.path), number < 10_000 {
            candidate = directory.appendingPathComponent(ext.isEmpty ? "\(base) \(number)" : "\(base) \(number).\(ext)")
            number += 1
        }
        return candidate
    }

    public static func normalizedVersion(_ tag: String) -> String {
        tag.hasPrefix("v") || tag.hasPrefix("V") ? String(tag.dropFirst()) : tag
    }

    /// Kısa bir sürüm numarası mı: "1.2.3", "1.2.3-beta1"; en çok 40 karakter, yalnızca ASCII harf, rakam, nokta, tire, artı.
    static func isVersionText(_ text: String) -> Bool {
        guard (1...40).contains(text.count), text.first?.isASCII == true, text.first?.isNumber == true else { return false }
        return text.unicodeScalars.allSatisfy { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-" || $0 == "+") }
    }

    public static func isNewer(_ candidate: String, than current: String) -> Bool {
        func parts(_ value: String) -> [Int] {
            normalizedVersion(value).split(separator: ".").map { Int($0.prefix { $0.isNumber }) ?? 0 }
        }
        let lhs = parts(candidate), rhs = parts(current)
        for index in 0..<max(lhs.count, rhs.count) {
            let left = index < lhs.count ? lhs[index] : 0
            let right = index < rhs.count ? rhs[index] : 0
            if left != right { return left > right }
        }
        return false
    }

    public static func latest(repository: String, session: URLSession = .shared) async throws -> AppRelease {
        guard let url = latestReleaseURL(repository: repository) else { throw CheckError.invalidData }
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { throw CheckError.noReleases }
        guard (200..<300).contains(status) else { throw CheckError.badResponse(status) }
        return try parse(data, repository: repository)
    }

    /// Sürüm arşivini geçici bir dosyaya indirir; Ed25519 `.relsig` imzasını (zorunlu) ve varsa SHA-256 özetini doğruladıktan sonra hedef klasöre taşır.
    /// İmza dosyanın özetini VE sürüm numarasını kapsar (`UpdateSignature.message`): eski bir sürümün imzalı dosyası yeni sürüm
    /// diye kabul edilmez. Eski tür `.sig` (yalnızca DMG baytları) yeterli sayılmaz.
    public static func downloadAndVerify(
        release: AppRelease,
        destinationDirectory: URL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first ?? FileManager.default.temporaryDirectory,
        publicKeyOverride: String? = nil,
        session: URLSession = .shared
    ) async throws -> VerifiedUpdateResult {
        guard let downloadURL = release.downloadURL else {
            throw VerifiedDownloadError.noDownloadURL
        }
        guard release.releaseSignatureURL != nil || release.checksumsURL != nil else {
            throw VerifiedDownloadError.missingVerificationMetadata
        }
        // SHA256SUMS aynı sürüm kanalından gelir ve tek başına bir şey kanıtlamaz; Ed25519 imzası olmayan sürüm reddedilir.
        guard let signatureURL = release.releaseSignatureURL else {
            throw VerifiedDownloadError.missingSignature
        }
        // Buradan sonrası ağ isteği yapar: açık anahtarı olmayan yapı ve güvenli olmayan dosya adı ya da sürüm metni önce elenir.
        guard let publicKey = publicKeyOverride ?? UpdateSignature.bundledPublicKey, !publicKey.isEmpty else {
            throw VerifiedDownloadError.missingPublicKey
        }
        guard let fileName = safeFileName(of: downloadURL), isVersionText(release.version) else {
            throw VerifiedDownloadError.badFileName
        }

        let fm = FileManager.default
        let stagingDir = fm.temporaryDirectory.appendingPathComponent("VerificatorUpdate-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: stagingDir) }

        let (archiveTempURL, archiveResponse) = try await session.download(from: downloadURL)
        let archiveStatus = (archiveResponse as? HTTPURLResponse)?.statusCode ?? 200
        guard (200..<300).contains(archiveStatus) else {
            try? fm.removeItem(at: archiveTempURL)
            throw VerifiedDownloadError.downloadFailed(archiveStatus)
        }

        let stagedFileURL = stagingDir.appendingPathComponent(fileName)
        if fm.fileExists(atPath: stagedFileURL.path) {
            try fm.removeItem(at: stagedFileURL)
        }
        try fm.moveItem(at: archiveTempURL, to: stagedFileURL)

        let actualSHA = try UpdateChecksums.sha256(of: stagedFileURL)
        var checksumVerified = false
        var signatureVerified = false

        if let checksumsURL = release.checksumsURL {
            let (sumData, sumResponse) = try await session.data(from: checksumsURL)
            let sumStatus = (sumResponse as? HTTPURLResponse)?.statusCode ?? 200
            guard (200..<300).contains(sumStatus) else {
                throw VerifiedDownloadError.downloadFailed(sumStatus)
            }
            let table = UpdateChecksums.parse(String(decoding: sumData, as: UTF8.self))
            guard let expectedSHA = table[fileName] ?? table["./\(fileName)"] else {
                throw VerifiedDownloadError.checksumMismatch(expected: "missing", actual: actualSHA)
            }
            guard expectedSHA.caseInsensitiveCompare(actualSHA) == .orderedSame else {
                throw VerifiedDownloadError.checksumMismatch(expected: expectedSHA, actual: actualSHA)
            }
            checksumVerified = true
        }

        let (sigData, sigResponse) = try await session.data(from: signatureURL)
        let sigStatus = (sigResponse as? HTTPURLResponse)?.statusCode ?? 200
        guard (200..<300).contains(sigStatus) else {
            throw VerifiedDownloadError.downloadFailed(sigStatus)
        }
        let sigText = String(decoding: sigData, as: UTF8.self)
        guard UpdateSignature.isValid(version: release.version, sha256: actualSHA, signatureBase64: sigText, publicKeyBase64: publicKey) else {
            throw VerifiedDownloadError.signatureInvalid
        }
        signatureVerified = true

        try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
        // Aynı adlı bir dosya varsa silinmez: doğrulanan dosya boş bir adla ("Ad 2.dmg") kaydedilir ve sonuç o adı gösterir.
        let finalURL = freeURL(for: fileName, in: destinationDirectory)
        try fm.moveItem(at: stagedFileURL, to: finalURL)

        AppLog.shared.info(.update, "Verified update downloaded to \(finalURL.path)", detail: "SHA-256: \(actualSHA), Ed25519: \(signatureVerified)")
        return VerifiedUpdateResult(
            fileURL: finalURL,
            sha256: actualSHA,
            signatureVerified: signatureVerified,
            checksumVerified: checksumVerified
        )
    }
}

// MARK: - Ed25519 Update Signatures

public enum UpdateSignature {
    public static let publicKeyInfoKey = "VerificatorUpdatePublicEDKey"

    public static var bundledPublicKey: String? {
        Bundle.main.object(forInfoDictionaryKey: publicKeyInfoKey) as? String
    }

    /// Sürüm imzasının kapsadığı ileti: sabit bir önek, sürüm numarası ve dosyanın SHA-256 özeti. `Scripts/update_signing.swift`
    /// (`sign-release`) aynı iletiyi imzalar; biri değişirse öbürü de değişmelidir.
    public static let messagePrefix = "verificator-update-v1"

    public static func message(version: String, sha256: String) -> Data {
        Data("\(messagePrefix)\n\(version)\n\(sha256.lowercased())\n".utf8)
    }

    /// İmza, bu sürüm numarası ve bu özet için geçerli mi (`.dmg.relsig`).
    public static func isValid(version: String, sha256: String, signatureBase64: String, publicKeyBase64: String) -> Bool {
        guard
            let signature = Data(base64Encoded: signatureBase64.trimmingCharacters(in: .whitespacesAndNewlines)),
            let publicKeyData = Data(base64Encoded: publicKeyBase64),
            let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData)
        else {
            return false
        }
        return publicKey.isValidSignature(signature, for: message(version: version, sha256: sha256))
    }

    /// Eski tür imza (`.dmg.sig`): yalnızca dosyanın baytları.
    public static func isValid(fileURL: URL, signatureBase64: String, publicKeyBase64: String) throws -> Bool {
        guard
            let signature = Data(base64Encoded: signatureBase64.trimmingCharacters(in: .whitespacesAndNewlines)),
            let publicKeyData = Data(base64Encoded: publicKeyBase64),
            let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData)
        else {
            return false
        }
        let data = try Data(contentsOf: fileURL, options: .mappedIfSafe)
        return publicKey.isValidSignature(signature, for: data)
    }
}

// MARK: - SHA-256 Checksums

public enum UpdateChecksums {
    public static func parse(_ text: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard parts.count == 2 else { continue }
            let digest = parts[0].lowercased()
            guard digest.count == 64, digest.allSatisfy(\.isHexDigit) else { continue }
            var fileName = parts[1].trimmingCharacters(in: .whitespaces)
            if fileName.hasPrefix("*") {
                fileName.removeFirst()
            }
            result[fileName] = digest
        }
        return result
    }

    public static func sha256(of fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
