// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// `verificator-cli` bayrak birleşimi kuralları; CLI ile testler aynı kuralı paylaşır.
public enum CLIUsageRules {
    public static let openFilesFlag = "--open-files"
    public static let runningFlag = "--running"

    /// `--open-files` yalnızca `--running` kipinde geçerlidir.
    /// Geçersiz birleşimde kullanıcıya gösterilecek hata iletisini, aksi halde `nil` döner.
    public static func openFilesUsageError(openFilesRequested: Bool, isRunningMode: Bool) -> String? {
        guard openFilesRequested, !isRunningMode else { return nil }
        return "\(openFilesFlag) is only valid together with \(runningFlag)"
    }
}
