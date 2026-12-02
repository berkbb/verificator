import Foundation
import ObjectiveC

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
    let id = UUID().uuidString
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("VerificatorDefaults-\(id)", isDirectory: true)
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let suiteName = folder.appendingPathComponent("\(prefix)-\(id)").path
    let defaults = UserDefaults(suiteName: suiteName)!
    defaults.removePersistentDomain(forName: suiteName)
    let box = DefaultsCleanupBox(suite: suiteName, folder: folder, defaults: defaults)
    objc_setAssociatedObject(defaults, &cleanupBoxKey, box, .OBJC_ASSOCIATION_RETAIN)
    return (suiteName, defaults)
}
