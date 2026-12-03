import Darwin
import Foundation
import ObjectiveC
import os

private let trackedVerificatorDefaults = OSAllocatedUnfairLock(initialState: [(suite: String, folder: URL)]())
private let installVerificatorDefaultsCleanup: Void = {
    atexit {
        for entry in trackedVerificatorDefaults.withLock({ $0 }) {
            guard FileManager.default.fileExists(atPath: entry.folder.path) else { continue }
            CFPreferencesAppSynchronize(entry.suite as CFString)
            try? FileManager.default.removeItem(at: entry.folder)
        }
    }
}()

private final class DefaultsCleanupBox {
    let suite: String
    let folder: URL
    weak var defaults: UserDefaults?

    init(suite: String, folder: URL, defaults: UserDefaults) {
        self.suite = suite
        self.folder = folder
        self.defaults = defaults
    }

    deinit {
        defaults?.removePersistentDomain(forName: suite)
        CFPreferencesAppSynchronize(suite as CFString)
        try? FileManager.default.removeItem(at: folder)
    }
}

nonisolated(unsafe) private var cleanupBoxKey: UInt8 = 0

func makeTestDefaults(_ prefix: String = "VerificatorTests") -> (suiteName: String, defaults: UserDefaults) {
    _ = installVerificatorDefaultsCleanup
    let id = UUID().uuidString
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("VerificatorDefaults-\(id)", isDirectory: true)
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let suiteName = folder.appendingPathComponent("\(prefix)-\(id)").path
    let defaults = UserDefaults(suiteName: suiteName)!
    defaults.removePersistentDomain(forName: suiteName)
    trackedVerificatorDefaults.withLock { $0.append((suiteName, folder)) }
    let box = DefaultsCleanupBox(suite: suiteName, folder: folder, defaults: defaults)
    objc_setAssociatedObject(defaults, &cleanupBoxKey, box, .OBJC_ASSOCIATION_RETAIN)
    return (suiteName, defaults)
}
