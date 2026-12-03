// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Testing

@Suite struct TestDefaultsTests {
    static let preferences = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Preferences", isDirectory: true)

    private var packageRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    @Test func settingsStayInTheTestsTemporaryFolder() async throws {
        var suitePath = ""
        var folderURL = FileManager.default.temporaryDirectory
        var userFile = Self.preferences
        do {
            let (suiteName, defaults) = makeTestDefaults("VerificatorDefaultsCheck")
            suitePath = suiteName
            let suiteURL = URL(fileURLWithPath: suiteName)
            folderURL = suiteURL.deletingLastPathComponent()
            let plistName = suiteURL.lastPathComponent + ".plist"
            userFile = Self.preferences.appendingPathComponent(plistName)
            let localFile = folderURL.appendingPathComponent(plistName)

            #expect(suiteName.hasPrefix(FileManager.default.temporaryDirectory.path))
            defaults.set(true, forKey: "probe")
            CFPreferencesAppSynchronize(suiteName as CFString)
            #expect(FileManager.default.fileExists(atPath: localFile.path))
            #expect(!FileManager.default.fileExists(atPath: userFile.path))
            defaults.removePersistentDomain(forName: suiteName)
        }

        try await Task.sleep(for: .milliseconds(300))
        CFPreferencesAppSynchronize(suitePath as CFString)
        #expect(!FileManager.default.fileExists(atPath: folderURL.path))
        #expect(!FileManager.default.fileExists(atPath: userFile.path))
    }

    @Test func everyTestOpensItsSettingsThroughTestDefaults() throws {
        let forbidden = try NSRegularExpression(pattern: #"(UserDefaults|NSUserDefaults)\s*(\.init)?\s*\(\s*suiteName|CFPreferencesSet(App)?Value|UserDefaults\.standard\.(set|removeObject|setValue)"#)
        let tests = packageRoot.appendingPathComponent("Tests", isDirectory: true)
        let files = try #require(FileManager.default.enumerator(at: tests, includingPropertiesForKeys: nil))
            .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
        #expect(files.count > 5, "the scan reaches the test sources")
        var offenders: [String] = []
        for file in files where file.lastPathComponent != "TestDefaults.swift" && file.lastPathComponent != "TestDefaultsTests.swift" {
            let text = try String(contentsOf: file, encoding: .utf8)
            guard ["suiteName", "CFPreferencesSet", "UserDefaults.standard"].contains(where: { text.contains($0) }) else { continue }
            for (index, line) in text.components(separatedBy: "\n").enumerated() {
                let range = NSRange(line.startIndex..., in: line)
                if forbidden.firstMatch(in: line, range: range) != nil {
                    offenders.append("\(file.lastPathComponent):\(index + 1): \(line.trimmingCharacters(in: .whitespaces))")
                }
            }
        }
        #expect(offenders.isEmpty, "open test settings with TestDefaults:\n\(offenders.joined(separator: "\n"))")
    }
}
