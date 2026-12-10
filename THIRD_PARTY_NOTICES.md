# Third-Party Notices

**Verificator** is a native macOS Apple Silicon (`arm64`) forensic bundle inspection application developed by **Babadogan Tech and Edu** under the `GPL-3.0-only` license.

## System Command-Line Utilities Invoked Out-of-Process

Verificator does not bundle or link against any third-party proprietary or copyleft binary libraries. It invokes official Apple macOS / Xcode Command Line Tools out-of-process (`Foundation.Process`) in read-only mode:

1. **`/usr/bin/codesign`** — Apple Code Signing Inspection & Verification Tool (macOS System Utility).
2. **`/usr/sbin/spctl`** — Apple SecAssessment / Gatekeeper Policy Control Utility (macOS System Utility).
3. **`/usr/bin/otool`** — Apple Mach-O Object File Displaying Tool (`LC_LOAD_DYLIB`, `LC_RPATH` inspection).
4. **`/usr/bin/lipo`** — Apple Universal Binary Architecture Inspection Utility (`-archs`).
5. **`/usr/bin/nm`** — Apple Symbol Table Inspection Utility (`nm -u` undefined symbol audit).
6. **`/usr/bin/strings`** — Printable String Extraction Utility.
7. **`/usr/bin/xattr` & `/usr/bin/osascript`** — Extended Attribute Inspection and User-Authorized Quarantine Removal Utilities.

## Apple System Frameworks

- **SwiftUI**, **AppKit**, **Foundation**, **FoundationModels**, **CryptoKit**, **Security**, **UniformTypeIdentifiers**, **Synchronization**, **os.log** — © Apple Inc. Used under the macOS SDK and Xcode license terms.

## Objective-See Research References

Verificator's system-audit additions were independently implemented in Swift and informed by the public behavior and formats documented by Objective-See projects: **KnockKnock** (persistence locations), **DumpBTM** (Background Task Management), **ReiKey** (event taps), **DylibHijackScanner** (load-path exposure), **KextViewr** (kernel/system extensions), and **TaskExplorer** (open process files). No Objective-See source code or compiled component is bundled in Verificator. Refer to the upstream repositories at <https://github.com/objective-see> for their own licenses and notices.
