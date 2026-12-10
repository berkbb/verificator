# Changelog

This file follows the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format and
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.5.0] — 2026-12-10

### Added

- **Expanded system forensics:** Running Processes now carries Quartz event taps and optional per-process open files; persistence audits cover kexts, system extensions, cron/periodic jobs, shell startup files, plug-ins, browser extensions, and macOS Login Items. All additions are informational and do not change integrity verdicts.
- **Bundle load-path and receipt analysis:** Main Mach-O audits report weak-missing and `@rpath` load-path exposures plus Mac App Store receipt presence and PKCS#7 shape in UI, CLI, JSON, Markdown and redacted exports.
- **Update experience parity:** Added the first-launch update-consent question, main-window update banner, renamed the engine-less Settings tab to **Advanced**, and hardened verified downloads so names are strict and existing files are never overwritten.

### Changed

- Persistence JSON/Markdown/CLI output now distinguishes unavailable or skipped sources from empty collections, including Full Disk Access-gated browser profiles and the Background Task Management database.

## [1.4.0] — 2026-12-02

### Changed

- **Apple Silicon (`arm64`) only:** Dropped Intel (`x86_64`) universal builds; `Scripts/build_app.sh`, `Scripts/package.sh`, and `Scripts/verify_bundle.sh` now target and verify `arm64`-only binaries.
- **Repository renamed to `berkbb/verificator`:** Updated `VerificatorRepository` in `Support/Info.plist`, `AppInfo`, `AboutView`, `InternetAccessPolicy.plist`, tests, and documentation from `berkbb/verificator-mac-universal` to `berkbb/verificator`.

## [1.3.3] — 2026-12-01

### Security
- **Update Signature Is Bound to the Release Version (`UpdateSignature.message`, `AppUpdateChecker.downloadAndVerify`):**
  - The in-app update now requires a second asset, `Verificator-<version>.dmg.relsig`: an Ed25519 signature over `verificator-update-v1\n<version>\n<lowercase SHA-256 of the DMG>\n`. A DMG signed for an older version is refused when it is offered under a newer version number (downgrade replay). The version comes from the release tag and must be plain version text (`AppUpdateChecker.isVersionText`).
  - The legacy `Verificator-<version>.dmg.sig` (signature over the DMG bytes only) is still produced and uploaded, because 1.3.3 and earlier require it; from this version on it is not sufficient, and a release without `.dmg.relsig` is refused before anything is downloaded (`VerifiedDownloadError.missingSignature`, existing `appUpdateMissingSignature` text).
  - A build without the embedded public key (`missingPublicKey`) and an archive name that is empty, `.`, `..`, or contains `/` (`badFileName`) are refused before any request.
  - `Scripts/update_signing.swift` gains `sign-release <version> <file>` and `verify-release <version> <file> <sig> <pubkey>`; the existing commands, the keychain service, and the key are unchanged.
- **Packaging and Release Scripts Fail Closed (`Scripts/package.sh`, `Scripts/release.sh`):**
  - `package.sh` exits with status 1 when `VerificatorUpdatePublicEDKey` is missing from `Support/Info.plist`, when it does not match the keychain key, or when either signature cannot be produced or verified; it no longer ships an unsigned DMG with a warning.
  - `release.sh` requires a clean working tree on `main` equal to `origin/main`, refuses when the tag already exists locally or on the remote, takes the notes from the `## [<version>]` section of `CHANGELOG.md` instead of `--generate-notes`, requires the `.dmg`, `.dmg.sig`, `.dmg.relsig`, and `SHA256SUMS.txt`, and never deletes a tag or release. Notes larger than 120,000 bytes are replaced by a link to the changelog section (GitHub rejects a release body over 125,000 characters).

### Fixed
- **In-Place Changes Deep Inside a Bundle Were Not Noticed (`TargetChangeFingerprint`):**
  - The fingerprint behind the report cache and the watched folders now walks the code-bearing directories of the bundle breadth-first (`Contents`, `MacOS`, `Frameworks`, `PlugIns`, `XPCServices`, `Helpers`, `Versions/*`, nested bundles) and stamps their direct entries plus `_CodeSignature/CodeResources` and `Resources/Info.plist`, so a file modified in place inside `X.framework/Versions/A/` or a nested helper app is detected. It still reads no file contents.
  - Limits per target: 12 directory levels, 256 opened directories, 4,096 stamped entries. In-place changes inside directories that carry no code (`Resources/*.lproj`, `Resources/app.asar.unpacked`, the `Resources` folder of nested bundles, `Contents/Developer`) and entries beyond the limits are not detected.
  - The watched-folder poll collects the fingerprints off the main thread (`WatchedFolderService.snapshot(of:)`).

### Security
- **Forged `Authority=` Lines No Longer Produce an Official Signer (`ForensicScanner.parseSignature`, `SignatureInfo.hasOfficialAppleChain`):**
  - `codesign -dvvv` echoes the scanned path and the signing identifier raw, so a line feed in a folder name or in an ad-hoc signing identifier could inject `Authority=Developer ID Application: …` / `Authority=Apple Root CA` lines and turn an ad-hoc bundle into a "clean, officially signed" one with hook scanning disabled. Signer identity (identifier, team, certificate chain, ad-hoc and hardened-runtime flags, `CDHash`) is now read through `Security.framework` (`SecStaticCodeCreateWithPath` + `SecCodeCopySigningInformation`), and a chain counts as official only when `SecStaticCodeCheckValidity` satisfies `anchor apple generic`. `codesign` / `spctl` status messages (`code object is not signed at all`, the ad-hoc unsealed-bundle message, `accepted`) are matched only as `<path>: <message>`, so a file or folder name carrying the message cannot change the outcome, and the entitlements XML is located after the echoed path.
- **Persistence and Running-Process Audits Verify Apple-Looking Binaries (`SystemAudit.inspectProcessExecutable`):**
  - A binary whose embedded certificates name an Apple chain was listed as clean without any verification. Its signature and code pages are now validated in-process against `anchor apple generic` (`ForensicScanner.validateAppleAnchoredExecutable`); a binary patched in place is reported as `tampered` (`findingVerifyFailedTitle`), and a binary that does not itself carry an Apple-anchored signature is handled as non-official (full `codesign --verify` and hook-symbol scan).
- **In-App Update Requires a Valid Ed25519 Signature (`AppUpdateChecker.downloadAndVerify`):**
  - A release without a `.sig` asset is refused (`VerifiedDownloadError.missingSignature`, `appUpdateMissingSignature`) instead of silently downgrading to the `SHA256SUMS.txt` check from the same release channel. The success message names only the checks that passed (`VerifiedUpdateResult.successMessageKey`, new `appUpdateVerifiedSignatureOnly`, 1:1 in `tr`, `en`, `ro`).
- **Copyable Firewall Unblock Command Is Shell-Safe (`ApplicationFirewall.unblockCommand`):**
  - The path is single-quoted with embedded single quotes escaped, so `$(…)`, backticks, and `$VAR` in a file name can no longer execute when the command is pasted into Terminal.
- **Redacted Export No Longer Leaks Paths in Raw Tool Output (`BundleAuditReport.redacted`):**
  - Occurrences of the audited bundle path, its main executable path, and its parent folder inside `rawCodesignOutput`, `rawOtoolOutput`, `rawEntitlementsOutput`, `gatekeeperStatus`, `spctlAssessment`, and finding details are replaced with the same masked path used for `bundlePath`; the redacted firewall command is rebuilt from the masked path.

### Fixed
- **Stale Cached Report After a Bundle Changed (`AppModel.scan`, `AppModel.runDiffComparison`):**
  - Cached reports are stored with a `TargetChangeFingerprint` (inode, size, mtime, and ctime of the target, `Contents`, `Info.plist`, `_CodeSignature/CodeResources`, and the direct entries of `Contents/MacOS` and `Contents/Frameworks`) and are served again only while that fingerprint is unchanged.
- **Watched Folders Missed In-Place Bundle Modification (`WatchedFolderService`):**
  - Change detection uses the same content fingerprint instead of only the top-level `lstat` mtime and inode, and targets whose audit was cancelled before it ran are queued again on the next poll.
- **Cancelled Batch, Running-Process, and Persistence Runs Overwrote Their Replacement (`AppModel`):**
  - Each run carries a generation identifier and its completion block is ignored once a newer run has started.

## [1.3.2] — 2026-11-28

### Fixed
- **Finder Service Did Not Bring the App to the Front (`AppDelegate.auditServiceItem`):**
  - Services start the provider in the background while Finder stays frontmost, and macOS 14+ treats `NSApplication.activate(ignoringOtherApps:)` as a request it may decline. The service handler now re-opens its own bundle through `NSWorkspace.openApplication` with `activates = true`, orders the main window front with `orderFrontRegardless()`, and retries for about 2 seconds when the SwiftUI window does not exist yet (cold launch or closed window in menu bar mode).
- **False `tampered` Verdict for Homebrew-Style Ad-hoc Binaries Inside a Bundle Wrapper (`ForensicScanner.evaluateVerifyResult`, `SystemAudit.inspectProcessExecutable`):**
  - An ad-hoc Mach-O signed without a resource seal inside a `.app` wrapper (for example Homebrew `Python.framework/.../Python.app`) makes `codesign --verify` fail with `code has no resources but signature indicates they must be present`. This was reported as a critical `findingVerifyFailedTitle` and a `tampered` verdict in bundle, standalone executable, and running-process audits. It is now classified as the new `.adhocUnsealedBundle` outcome and reported as a warning (`findingAdhocUnsealedBundleTitle` / `findingAdhocUnsealedBundleDesc`, 1:1 in `tr`, `en`, `ro`). The same message on a non-ad-hoc signature remains a critical failure.
- **Timing-Fragile Dock Progress Test (`DockProgressTests`):**
  - `appModelCoordinatesDockProgressLifecycle` now polls for the cleared Dock state instead of sleeping a fixed 120 ms, which failed under parallel test load.

## [1.3.1] — 2026-11-15

### Added
- **Universal Dock Tile Progress Bar Across All Workspace Modes (`DockProgress` & `AppModel`):**
  - Extended `DockProgress` coordination (`beginDockProgress`, `updateDockProgress`, `finishDockProgress`) beyond Batch Audit to cover all six sidebar workspace modes: single-target forensic scans (`ForensicScanner.auditTarget(..., onProgress:)`), batch directory scans, report/bundle diff comparisons (`AuditDiff.loadOrAudit`), running-process scans (`SystemAudit.auditRunningProcesses`), persistence audits (`SystemAudit.auditPersistence`), and host security posture / receipt audits (`SystemSecurityPostureAuditor.collect(..., onProgress:)`), plus on-demand Gatekeeper (`spctl`) verification.
- **Localized System Security Posture Card Details (`SystemPostureAuditView`):**
  - Added 1:1 trilingual (`tr`, `en`, `ro`) descriptions for SIP (`postureDetailSIP*`), Signed System Volume (`postureDetailSSV*`), Gatekeeper (`postureDetailGatekeeper*`), and Startup Disk S.M.A.R.T. (`postureDetailSmart*`) cards while preserving the raw `csrutil`, `spctl`, and `diskutil` CLI outputs as card hover tooltips (`.help(...)`).
- **Parameterized Localization Key Regression Guard (`SystemSecurityFeaturesTests`):**
  - Added `noParameterizedLKeyCalledWithoutArguments` to statically verify that every `LKey` containing positional printf/NSString format specifiers (`%1$@`, `%1$ld`, `%2$ld`, etc.) is always invoked with its required format arguments across `Sources/VerificatorKit/`.

### Fixed
- **Full Disk Access Detection on macOS 26/27 (`FullDiskAccess.isGranted` & `SystemSecurityPosture`):**
  - Fixed false-negative `"Not Granted"` (`Verilmedi`) readings when Full Disk Access is enabled in System Settings on macOS 26/27 by querying `TCCAccessPreflight("kTCCServiceSystemPolicyAllFiles", nil)` via `TCC.framework` and probing TCC-protected files/directories via `Darwin.open(..., O_RDONLY | O_NONBLOCK | O_CLOEXEC)` and `Darwin.opendir(...)` across user and system containers (`~/Library/Safari`, `~/Library/Mail`, `/Library/Application Support/com.apple.TCC/TCC.db`, `/private/var/db/ConfigurationProfiles/Store`), and synchronized `systemPosture.fullDiskAccessGranted` automatically when the app becomes active (`refreshSystemSecurityStatus()`).
- **Unformatted `%1$ld / %2$ld` String Specifiers (`SystemPostureAuditView`, `MenuBarExtraMenuView`, `AppModel`):**
  - Fixed `.postureOrphanReceiptsSection` calls in `SystemPostureAuditView` that omitted `(posture.orphanedReceipts.count, posture.receiptsAuditedCount)` and rendered literal `(%1$ld / %2$ld denetlendi)`, as well as parameterized calls for `.menuBarWatchedActive`, `.menuBarLastStatus`, `.notificationSigChangeBody`, and `.notificationWatchedIssueBody`.
- **Zero False-Positive Persistence Audit Calibration (`SystemAudit.auditLaunchPlist`):**
  - Ignored retired empty `<dict/>` tombstone LaunchAgent/LaunchDaemon plists (such as Google's retired `com.google.keystone.agent.plist`, `com.google.keystone.daemon.plist`, and `com.google.keystone.xpcservice.plist` left after migration to `GoogleUpdater`) that declare no `Label`, `Program`, `ProgramArguments`, `BundleProgram`, `MachServices`, or `Sockets`.
  - Preserved `IntegrityVerdict.clean` (with an informational `.info` finding and `Active (Quarantined)` pill) when a LaunchAgent, LaunchDaemon, PrivilegedHelperTool, or running process is signed by a valid official Apple / Developer ID certificate chain (`hasOfficialAppleChain == true`) and carries a `com.apple.quarantine` attribute (e.g. `GoogleUpdater` or `EdgeUpdater`).
- **System Posture Layout & Duplicate Sidebar Back Button Polish (`SystemPostureAuditView` & `ContentView`):**
  - Removed the duplicate header inside `SystemPostureAuditView`, fixed duplicate `"macOS Sürüm Sürüm..."` window subtitle prefixing, widened posture card grid columns (`minimum: 245`) with multi-line title/detail wrapping so Turkish/Romanian labels never truncate with `...`, removed the redundant bottom `Ana Ekrana Dön` button from `ContentView.sidebarView`, and switched `DiffView` to reuse `settings.strings`.

## [1.3.0] — 2026-11-13

### Added
- **Report & Bundle Diff Mode (`AuditDiff` & `DiffView`):**
  - Added `AuditDiff` (`AuditDiffEndpoint`, `AuditMetadataChange`, `AuditDiffFinding`, `AuditReportDiff`, `AuditDiff.compare`, `AuditDiff.loadOrAudit`) to compare any two applications, installers, disk images, Mach-O binaries, or previously exported `.json` audit reports.
  - Added `DiffView` (`⇧⌘D`) with verdict/metadata/dylib/hook/entitlement delta cards and Markdown diff export, plus `verificator-cli --diff <old> <new>`.
- **Expanded Forensic Target Support (`AuditTargetKind` & `ForensicScanner.auditTarget`):**
  - Extended forensic auditing beyond `.app` bundles to `.pkg` and `.mpkg` installers (`pkgutil --check-signature`), `.dmg` disk images, `.framework` / `.bundle` / `.appex` / `.xpc` / `.kext` / `.plugin` nested bundles, and standalone `.dylib` / `.so` / Mach-O executables.
  - Added `Identifier=` parsing to `SignatureInfo`, added `pkgutil` to `ForensicScanner.requiredTools`, and preserved full backward compatibility when decoding pre-`1.3.0` `BundleAuditReport` JSON files.
- **Informational Entitlement Risk Badges (`EntitlementAnalyzer`):**
  - Added `EntitlementAnalyzer` (`EntitlementRiskLevel`, `EntitlementRiskItem`) to surface security-sensitive entitlements (such as JIT allowlists, disabled library validation, `DYLD_*` env flags, privacy/TCC grants, and `com.apple.security.app-sandbox = false`) in **Overview & Signature**, Markdown/JSON exports, `verificator-cli`, and `ForensicAI` prompts as read-only informational context without ever mutating `IntegrityVerdict`.
- **Running Processes & System Persistence Audit (`SystemAudit` & `SystemAuditView`):**
  - Added `SystemAudit.auditRunningProcesses` (enumerating live PIDs via Darwin `proc_listallpids`, `proc_pidpath`, `PROC_PIDTBSDINFO` parent process lookup, `PROC_PIDREGIONPATHINFO` mapped Mach-O verification, live dynamic `SecCode` vs static `SecStaticCode` comparison, and `sysctl(KERN_PROCARGS2)` for `DYLD_*` environment variables) and `RunningProcessesAuditView` (`⌥⌘P`) / `verificator-cli --running`.
  - Added `SystemAudit.auditPersistence` (scanning user and system LaunchAgents, LaunchDaemons, and PrivilegedHelperTools for missing executables, active quarantine, and tampered binaries) and `PersistenceAuditView` (`⌥⌘T`) / `verificator-cli --persistence`, with one-click deep inspection and Full Disk Access (`FullDiskAccess`) status hint + Settings shortcut.
- **Sibling Security, Revocation, Signature History & System Parity Upgrades:**
  - **Optional OCSP Revocation Check (`RevocationChecker`, `--revocation`):** Added opt-in macOS `Security.framework` certificate/notarization revocation verification in `ScanOptions.checkCertificateRevocation`, Settings (`settingsCheckRevocation`), `BundleAuditReport.revocationStatus`, Markdown/JSON exports, and `verificator-cli --revocation`.
  - **Signature & `CDHash` History Tracker (`SignatureTracker`, `SignatureTrackerStore`):** Persists per-bundle signing identity and `CDHash` baselines (`~/Library/Application Support/Verificator/signature-history.json`, `0o600`, LRU `2,000`) to flag signer changes, signature regressions, or updated builds with one-click **Accept New Baseline**.
  - **Global System Gatekeeper Status (`GatekeeperStatus`):** Reads `/usr/sbin/spctl --status` read-only and surfaces Gatekeeper status in Settings (`settingsPermissionsSection`) plus an alert banner when Gatekeeper is globally disabled.
  - **Orphan Subprocess Protection (`ChildProcessGuard`):** Tracks spawned forensic tool PIDs (`codesign`, `otool`, `nm`, `spctl`, `pkgutil`, `lipo`) in a signal-safe table and reaps orphaned helpers cleanly across termination signals or restarts.
  - **Trilingual `ServicesMenu.strings` & `AppShortcuts.strings` + Launch Services Auto-Registration (`LaunchServicesRegistration`):** Localized Finder Services and Siri/Spotlight `AppIntents` phrases 1:1 across `tr`/`en`/`ro` and auto-registers the app bundle per version/build via `LSRegisterURL`.
  - **`Delete` (`⌫`) key support on Recent Bundles:** Added `.onDeleteCommand` to the sidebar recent bundles list to remove the selected history entry cleanly.
  - **Automated UI & Bundle Guard Tests:** Added `SystemSecurityFeaturesTests`, `HardcodedTextGuardTests`, `AccessibilityLintTests`, and `BundleVerificationTests` in `Tests/VerificatorTests/`, and extended `Scripts/verify_bundle.sh` to lint all 4 `.strings` tables per language.
- **macOS System Integration (`NSServices`, `verificator://`, `AppIntents`, CLI Helper):**
  - Registered Finder **Services** (`auditServiceItem`) and expanded `CFBundleDocumentTypes` + `verificator://` URL scheme routing (`CFBundleURLTypes`, `AppModel.handleIncomingURL`).
  - Added Shortcuts & Spotlight integration via `VerificatorIntents` (`AuditApplicationIntent`, `VerificatorShortcutsProvider`).
  - Added one-click CLI symlink command copy in Settings (`settingsCLISection`) and the app menu.
- **Sibling Security, Integrity & Privacy Suite (`OpenSafety`, `ApplicationFirewall`, `ExpectedChecksum`, `InternetAccessPolicy`, `DiagnosticMasker`, `VolumeEncryptionInfo`, `DockProgress`, `FuzzTests`):**
  - **Deceptive Unicode / RTLO Filename Detection (`OpenSafety`):** Detects bidirectional overrides (`U+202E`), blank Unicode fillers (`U+2800`, `U+3164`, `U+115F`, `U+1160`, `U+FFA0`), ASCII controls, and invisible default-ignorables (preserving Finder `"Icon\r"`, emoji variation selectors `U+FE0E`/`U+FE0F`, and `U+200D` ZWJ sequences) across target bundles, nested components, running processes, and persistence items, rendering escaped `⟦U+XXXX⟧` markers (`visibleName`) and raising `IntegrityVerdict.warning`.
  - **Read-Only Application Firewall Inspection (`ApplicationFirewall`):** Inspects `/usr/libexec/ApplicationFirewall/socketfilterfw` (`--getglobalstate`, `--getblockall`, `--getstealthmode`, `--getappblocked`) in Settings, Overview, and CLI (opt-out via `--no-firewall`), providing a copyable `sudo .../socketfilterfw --unblockapp "<path>"` command when blocked without mutating firewall state.
  - **Expected SHA-256 / SHA-512 Verification (`ExpectedChecksum`, `ChecksumInput`):** Computes single-pass streaming SHA-256 & SHA-512 digests (`executableSHA256`, `executableSHA512`) and validates raw hex, `sha256:`/`sha-512=`, GNU `sha256sum`/`shasum`, BSD `SHA256 (...) = ...`, and multi-line `SHA256SUMS` manifests in GUI and CLI (`--expected-checksum`), explicitly rejecting weak MD5/SHA-1 inputs.
  - **Internet Access Policy (`InternetAccessPolicy`):** Parses Little Snitch-compatible `Contents/Resources/InternetAccessPolicy.plist`, localized `InternetAccessPolicy.strings`, and nested sub-bundle policies (`Frameworks`, `SharedFrameworks`, `PlugIns`, `XPCServices`, depth < 4) into reports, Markdown/JSON exports, and CLI output; bundles Verificator's own trilingual `Resources/InternetAccessPolicy.plist` and `Resources/{tr,en,ro}.lproj/InternetAccessPolicy.strings`.
  - **Export PII Redaction (`DiagnosticMasker`):** Redacts home paths (`~`), `/Users/<name>`, OS usernames, and personal path components using a per-export 256-bit random salted SHA-256 token (`‹user-xxxxxx›`, `‹item-xxxxxx›.ext`) across Markdown/JSON exports, clipboard copies, Console logs, Settings (`redactSharedDiagnostics`), and CLI (`--redact`).
  - **Volume Encryption & Dock Progress Polish:** Added read-only `VolumeEncryptionInfo` checks highlighting unencrypted removable/external volumes in scan banners and boot FileVault status in Settings, plus `DockProgress` / `DockTileView` bottom-edge progress bar rendering during batch scans.
  - **Deterministic `SplitMix64` Fuzz & Guard Tests:** Added `FuzzTests`, `SiblingSecurityAdditionsTests`, and `DockProgressTests`, and extended `BundleVerificationTests` and `Scripts/verify_bundle.sh` to validate `InternetAccessPolicy.plist` and per-language `InternetAccessPolicy.strings`.
- **Kernel Sockets, POSIX Directory Safety, MDM Locks & Bundle Forensics:**
  - **Live Kernel Socket Correlation (`KernelSocketList`):** Correlates TCP/UDP sockets and listening state with `RunningProcessItem` in `verificator-cli --running` and `RunningProcessesAuditView` (adding a **Sockets** filter), using `pcblist_n` when permitted with automatic Darwin `libproc` (`PROC_PIDLISTFDS` / `PROC_PIDFDSOCKETINFO`) fallback on macOS 26+.
  - **POSIX Directory Enumeration & Bundle Symlink Safety (`BundleDirectorySafety`):** Added `DirectoryEntries` (`opendir`/`readdir` + `lstat`), `AppleDoubleDetector` (ignoring genuine `0x00051607` Finder sidecars while catching disguised `._*` Mach-O or `#!` executables), and `BundleSymlinkAudit` (`(st_dev, st_ino)` loop and `realpath` bundle-escape checks).
  - **Development Certificate Tagging & MDM Preference Locks (`ManagedConfiguration`):** Added informational Apple Development certificate indicators (`isDevelopmentSigned`, `isDevelopmentCertificateSummary`) and enterprise MDM preference lock enforcement via `UserDefaults.objectIsForced(forKey:)`.
- **Background Monitoring, Host Security Posture & Portable Diagnostics:**
  - **System Security Posture (`SystemSecurityPostureAuditor`, `SystemPostureAuditView`, `⌥⌘G`, `--posture`, `verificator://posture`):** Audits SIP, Signed System Volume (SSV), Gatekeeper, Boot FileVault, Application Firewall + Stealth Mode, Startup Disk S.M.A.R.T., Full Disk Access, and read-only orphaned third-party `/private/var/db/receipts` with copyable `sudo pkgutil --forget` commands.
  - **Opt-In Watched Folders, Menu Bar Extra & Launch at Login (`SystemIntegrationServices`):** Added opt-in folder monitoring (`WatchedFolderService`, default off), optional `MenuBarExtra` (`showMenuBarExtra`, default off), `SMAppService.mainApp` Login Item toggle (`LoginItemService`), safe `UNUserNotificationCenter` wrapper (`NotificationService`), and proactive `SignatureChangeAlertSheet` confirmations (`Trust New Baseline`, `Open Report`, `Dismiss`).
  - **Portable Settings Transfer & Anonymized Diagnostics (`SettingsTransfer`, `DiagnosticReportBuilder`, `DiagnosticSheet`):** Added JSON settings and signature-baseline Export/Import (`~/` home path compression/expansion, MDM-lock respect, `SignatureTracker.merge`) and one-click anonymized Markdown diagnostic reporting (`Preview` / `Copy` / `Save .md`), backed by `Group1And2Tests`.

### Changed
- **Expanded Batch Directory & Multi-Selection Scanning:** Extended `ForensicScanner.auditDirectory` (via `batchTargets(in:)` and shared `auditTargets(_:)`) from `.app`-only scans to also include `.dmg` disk images and `.pkg` / `.mpkg` installers in the selected folder, updated `verificator-cli --batch` and trilingual batch UI copy (`tr`/`en`/`ro`), and routed 2 Finder-selected items in Services / Open directly to **Compare / Diff** (and 3+ items or multiple folders to multi-target Batch Audit) via `AppModel.handleIncomingURLs`.
- **Universal Forensic Home Screen Copy (`tr`/`en`/`ro`):** Updated main window header subtitle, idle drop zone prompts, action buttons, and menu/settings strings from `.app`-only wording to clearly highlight support for applications, `.dmg` disk images, `.pkg`/`.mpkg` installers, frameworks, `.dylib`/Mach-O binaries, and folders, and increased visibility of the supported-formats badge in `ContentView`.

### Fixed
- **Finder Right-Click Service (`NSServices` & Cold-Launch Handling):** Replaced legacy `NSSendTypes`-only configuration in `Support/Info.plist` with `NSSendFileTypes` (`public.folder`, `public.item`) and `NSRequiredContext`, registered `servicesProvider` earlier in `applicationWillFinishLaunching`, improved `AppDelegate.extractServiceTargetURLs(from:)` (`NSURL.filePathURL`, `NSFilenamesPboardType`, `.fileURL`, `.string` path fallback), ensured main window front ordering (`bringMainWindowToFront`), and routed directory installers/unsupported items cleanly in `AppModel.handleIncomingURL`.
- **Centered Batch Audit Empty States:** Applied `.frame(maxWidth: .infinity, maxHeight: .infinity)` to both empty states (`batchNoBundlesFound` and `batchEmptyHint`) inside `ContentView.batchAuditView` so they remain centered cleanly across all window sizes.
- **Zero False-Positive System Framework & JIT Calibration:** Fixed `ForensicScanner` handling for dyld-shared-cache system frameworks under `/System/Library/` (such as `/System/Library/Frameworks/AppKit.framework`) where `codesign` reports bundle ambiguity with no standalone disk binary, and restricted `mach_vm_protect` / `_sys_icache_invalidate` memory-patch heuristics to dylibs so legitimate W^X JIT standalone executables evaluate as `CLEAN` while parallelizing `LiveProcessInspector` workers.
- **APFS Signed System Volume Boot FileVault Detection (`VolumeEncryptionInfo` & `SystemSecurityPostureAuditor`):** Fixed false-`Unencrypted` / `fileVaultBootEncrypted: false` readings on macOS 26/27 APFS Signed System Volumes where `URLResourceKey.volumeIsEncryptedKey` and `diskutil`'s `Encrypted: No` field reflect the read-only OS snapshot rather than the active Data volume (`FileVault: Yes` / `fdesetup status` = `FileVault is On.`), while preserving direct `volumeIsEncrypted` checks for removable `/Volumes/*` media.
- **Segmented Filter Bar Overlap Fix (`ContentView.segmentedFilterBar`):** Replaced width-clamped `.frame(maxWidth: 340)` / `.frame(maxWidth: 320)` modifiers on equal-segment macOS `Picker` controls in **Batch Audit** and **Mach-O & Dylib Analysis** with a shared responsive `ViewThatFits(in: .horizontal)` layout (`.labelsHidden().fixedSize()` + non-wrapping `.fixedSize()` match counter badge) so localized filter pills no longer overhang or collide with the `"N / M items"` badge across `tr`, `en`, and `ro`.

## [1.2.0] — 2026-11-13

### Added

- **Command-Line Auditor (`verificator-cli`):** Added a standalone CLI executable target bundled in `Contents/MacOS/verificator-cli` supporting single-bundle and parallel `--batch` directory audits, `--lang tr|en|ro` localization selection, `--json` output, `--spctl` Gatekeeper assessment, `--no-deep`, `--no-strings`, and CI exit codes (`0` clean, `1` tampered, `2` warning/error).
- **Parallel Batch Folder Audit Mode (`⌥⌘B`) & Search/Context Actions:** Added concurrent folder batch scanning (`ForensicScanner.auditDirectory(..., maxConcurrentScans: 4)`, `BatchAuditSummary` with `wasCancelled` state, and the **Batch Audit** detail view) with live progress, Stop button, search field (`batchSearchPlaceholder`), Clean/Issues/Quarantined filtering, row context menu (open detail report, Show in Finder, Remove Quarantine), and Markdown/JSON export.
- **Main Executable SHA-256, `LC_RPATH` & Helper/PlugIn Mach-O Inspection:** Computed streaming SHA-256 digests (`executableSHA256`), exposed `lcRpaths` and `rawEntitlementsOutput` on `BundleAuditReport`, extended nested inspection to `.appex`, `.xpc`, and standalone Mach-O helpers (`BundledItemKind`), and added `LC_RPATH`, `Entitlements XML`, and `Gatekeeper (spctl)` views in **Raw Forensic Output** (`⌘4`).
- **Cryptographically Verified In-App Update Downloads:** Connected `AppUpdateChecker.downloadAndVerify(release:)` to download releases into `~/Downloads`, enforce `SHA256SUMS.txt` digest matching and embedded `VerificatorUpdatePublicEDKey` Ed25519 `.sig` verification, and expose **Open Downloaded Archive** and **Show in Finder** actions in Settings.
- **Packaging Environment Support:** Added `SWIFTPM_DISABLE_SANDBOX` and `SWIFTPM_SCRATCH_PATH` passthrough in `Scripts/build_app.sh` and `Scripts/package.sh`.
- **`VerificatorKit` Library & Application-Layer Tests:** Extracted UI/state logic into `VerificatorKit` so `VerificatorTests` tests `AppSettings` shortcut conflict resolution (including built-in shortcuts), trilingual `AppModel.markdownReport(for:)`, `BundleAuditReport`/`BatchAuditSummary` JSON round-trips, CLI localization fallback discovery, SHA-256/`LC_RPATH`/entitlements reporting, cancellation tokens, and Ed25519/SHA-256 update verification.

### Changed

- **Multi-Process Subprocess Timeout, Memory Cap & True Cancellation (`ScanCancellationToken`):** Bounded tool reads with configurable timeouts and stream limits (`8 MB` / `4 MB`) and tracks all active concurrent child processes (`[ObjectIdentifier: Process]`) to terminate scans cleanly when cancelled or superseded.
- **Unified Version Sync (`Scripts/set-version.sh` & `AppInfo`):** Updated `AppInfo` to resolve version/build cleanly from `Info.plist` or sibling/ancestor `Support/Info.plist`, and updated `Scripts/set-version.sh` to keep `AppInfo.fallbackVersion` / `fallbackBuild` in sync with `Support/Info.plist`.
- **Quarantine Removal Feedback:** Distinguished user Touch ID / password cancellation (`-128`) from `xattr` execution errors in `AppModel.removeQuarantineForCurrentBundle()` and row-level `AppModel.removeQuarantine(for:)`.
- **Dylib Size & Date Formatting:** Displayed binary Mach-O sizes for `.framework` bundles (`resolveBinarySize`), locale-independent POSIX timestamps (`en_US_POSIX`), and native `ByteCountFormatter` file sizes in the UI.

### Fixed

- **Standalone CLI Localization Fallback:** Fixed `StringTable` printing raw `LKey` names when `verificator-cli` ran outside `.app/Contents/MacOS/` by discovering sibling `../Resources` and ancestor `Resources/` directories via `StringTable.discoverFallbackResourcesDirectory(executablePath:)`.
- **Quarantine False-Positive Calibration:** Ignored macOS user-approved (`0x0040`, `QTN_FLAG_USER_APPROVED`) and cleared (`0x4000`/`0x8000`) quarantine flags using uncached `URLResourceKey.quarantinePropertiesKey` and `getxattr` checks, eliminating false **Remove Quarantine** prompts across `/Applications`.
- **Wrapped iOS Bundle Support (`WrappedBundle` / `Wrapper/*.app`):** Added iOS-on-Mac layout resolution (`Tapo.app`, `Xiaomi Home.app`), missing-bundle guard, `%1$@` format argument in `AboutView`, restored the 4th Settings tab (`ScanSettingsView`), and fixed fixed-shortcut collision checks (`⌘1`–`⌘4`, `⌘K`, `⌥⌘L`, `⌥⌘B`, `⌥⌘S`).

## [1.1.0] — 2026-11-10

### Added

- **Master–Detail Interface (`NavigationSplitView`):** Sidebar navigation with **Forensic Audit** sections (**Home**, **Overview & Signature** `⌘1`, **Mach-O & Dylib Analysis** `⌘2`, **Memory & Hook Symbols** `⌘3`, **Raw Forensic Output** `⌘4`) and **Recent Bundles** displaying native application icons, active bundle indicator, and context menus (**Refresh**, **Show in Finder**, **Remove from List**, **Clear Recent Bundles**).
- **Refresh (`⌘R`) and Clear (`⇧⌘W`) Controls:** Prominent **Refresh** and **Clear** buttons in the header bar, verdict banner, and the **File** / **Audit** menus (`⌘R` and `⇧⌘W`).
- **4-Tab Settings Window (`⌘,`):**
  - **General:** Language picker (`Turkish`, `English`, `Romanian`, `System`) with mandatory macOS menu bar & system dialog restart notice, and Appearance picker (`System`, `Light`, `Dark`).
  - **Scan:** Toggles for deep framework signature verification (`Contents/Frameworks`), target string extraction, automatic scan on drag-and-drop, and revealing exported Markdown reports in Finder.
  - **Shortcuts:** Interactive keyboard shortcut recorder with modifier validation, conflict detection, per-action reset, and reset-all support.
  - **Forensic Engine & Updates:** Live availability check for `/usr/bin/codesign`, `/usr/sbin/spctl`, `/usr/bin/otool`, `/usr/bin/nm`, and `/usr/bin/strings`, plus GitHub Releases update checking.
- **About Window & Read-Only License Viewer:** Displays app version/build, forensic engine credits, Website/Repository links, and an in-app read-only sheet (`LicenseViewerSheet`) for `GPL-3.0-only` and `THIRD_PARTY_NOTICES.md`.
- **Console-Style Log Window (`⌥⌘L`):** Lists forensic scans, signature checks, and update checks with **All Messages** / **Errors & Warnings** filtering, search, detail pane, Copy, Clear, Show in Finder, and Open in Console (`~/Library/Logs/Verificator/Verificator.log`).
- **Ed25519 Release Signing & Packaging (`dist/`):** `Scripts/update_signing.swift`, `Scripts/package.sh`, `Scripts/release.sh`, `Paketle.command`, and `Yayimla.command` build Apple Silicon (`arm64`) bundles under `build/` and `.dmg`, `.dmg.sig`, and `SHA256SUMS.txt` under `dist/`.
- **On-Device AI Forensic Assistant (`ForensicAI`):** Local model analysis via **Apple Intelligence** (default on macOS 26+), **Ollama** (`127.0.0.1:11434`), **LM Studio** (`127.0.0.1:1234`), or **Automatic (in order)** fallback. Evaluates Mach-O anomalies without modifying deterministic verdicts; enforces a strict no-silent-switch policy with amber diagnostic warnings when a chosen model or server is not ready.
- **Quarantine Inspection & Touch ID Stripping (`sudo xattr`):** Detects `com.apple.quarantine` extended attributes on scanned bundles and Mach-O executables; displays a dynamic **Remove Quarantine** action in the verdict banner and menu bar (`⌘K`) with native Touch ID or administrator password prompt, followed by automatic rescan.
- **Agent Governance (`.agents/`) & Graphify Knowledge Graph:** Full English `.agents/` hierarchy (`AGENTS.md`, `context/`, `rules/`, `skills/`) and offline AST graph (`graphify-out/`).
