// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import VerificatorCore

/// Ana pencerenin üstündeki güncelleme bandı (kardeş uygulamalardaki gibi; Verificator'ın motoru olmadığı için yalnızca
/// uygulamanın kendi satırı): açılıştaki sessiz denetimin ya da menüdeki denetimin bulduğu yeni sürüm yalnızca Ayarlar'da
/// kalmaz. ✕ ("Sonra") o sürümü bu oturumda gizler; doğrulanıp indirilen sürümde bant kapanır
/// (`AppModel.updateBannerRelease`). Satır tek satırdır (tam metin ipucunda): bandın yüksekliği genişliğe bağlı değildir.
struct UpdateBanner: View {
    let model: AppModel
    let settings: AppSettings

    var body: some View {
        if let release = model.updateBannerRelease {
            VStack(spacing: 0) {
                row(release)
                Divider()
            }
            .background(Color.accentColor.opacity(0.12))
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("verificator.update.banner")
        }
    }

    @ViewBuilder
    private func row(_ release: AppRelease) -> some View {
        let title = settings.t(.updateBannerTitle, settings.t(.appName), release.version)
        let action = settings.t(model.updateBannerActionTitle(release))
        HStack(spacing: 8) {
            if model.updateDownloadState == .downloading {
                ProgressView().controlSize(.small)
                line(settings.t(.appUpdateDownloading), help: settings.t(.appUpdateDownloading))
            } else {
                if case .failed(let detail) = model.updateDownloadState {
                    let failure = settings.t(.appUpdateVerifyFailed, detail)
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .accessibilityHidden(true)
                    line(failure, help: failure)
                } else {
                    Image(systemName: "arrow.down.circle.fill")
                        .foregroundStyle(.tint)
                        .accessibilityHidden(true)
                    line(title, help: settings.t(.appUpdateAvailable, release.version, AppInfo.version))
                }
                Button(settings.t(.updateBannerDownload)) { model.performUpdateBannerAction(release) }
                    .buttonStyle(.glassProminent)
                    .help(action)
                    .accessibilityLabel(action + ": " + title)
                    .accessibilityIdentifier("verificator.update.banner.download")
                Button(settings.t(.permissionLater), systemImage: "xmark") { model.dismissUpdateBanner(release) }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.glass)
                    .help(settings.t(.permissionLater))
                    .accessibilityIdentifier("verificator.update.banner.later")
            }
        }
        .controlSize(.small)
        .frame(maxWidth: .infinity, minHeight: 20, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }

    private func line(_ text: String, help: String) -> some View {
        Text(text)
            .font(.callout)
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .leading)
            .help(help)
    }
}
