#!/bin/bash
# Verificator'ı başkalarının indirip kurabileceği şekilde paketler.
#
# Çıktılar (dist/ altında):
#   Verificator-<sürüm>.dmg        Applications kısayollu kurulum disk kalıbı
#   Verificator-<sürüm>.dmg.sig    Ed25519 (EdDSA) DMG imzası (yalnızca DMG baytları; 1.3.3 ve öncesi bunu ister)
#   Verificator-<sürüm>.dmg.relsig Sürüm numarasını da kapsayan Ed25519 imzası (sonraki sürümler bunu ister)
#   SHA256SUMS.txt                 İndirilen dosyaları doğrulamak için özetler
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SKIP_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --skip-tests) SKIP_TESTS=1 ;;
    *) echo "Kullanım: $0 [--skip-tests]" >&2; exit 2 ;;
  esac
done

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$ROOT/Support/Info.plist")"
BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$ROOT/Support/Info.plist")"
NAME="Verificator-$VERSION"
DIST="$ROOT/dist"
APP="$ROOT/build/Verificator.app"

echo "▸ Sürüm: $VERSION (yapı $BUILD)"

if [ "$SKIP_TESTS" = 0 ]; then
  echo "▸ Testler çalıştırılıyor…"
  PREFS_BEFORE="$(mktemp -t verificator-prefs)"
  "$ROOT/Scripts/dev/test-preferences.sh" snapshot "$PREFS_BEFORE"
  TEST_ARGS=()
  if [ "${SWIFTPM_DISABLE_SANDBOX:-0}" = 1 ]; then
    TEST_ARGS+=(--disable-sandbox)
  fi
  if [ -n "${SWIFTPM_SCRATCH_PATH:-}" ]; then
    TEST_ARGS+=(--scratch-path "$SWIFTPM_SCRATCH_PATH")
  fi
  (cd "$ROOT" && swift test ${TEST_ARGS[@]+"${TEST_ARGS[@]}"})
  "$ROOT/Scripts/dev/test-preferences.sh" check "$PREFS_BEFORE"
  rm -f "$PREFS_BEFORE"
fi

"$ROOT/Scripts/build_app.sh" release

"$ROOT/Scripts/verify_bundle.sh" "$APP"

echo "▸ Dağıtım dosyaları hazırlanıyor: $DIST"
rm -rf "$DIST"
mkdir -p "$DIST"

echo "▸ DMG disk kalıbı oluşturuluyor: $NAME.dmg"
DMG_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/verificator-dmg.XXXXXX")"
trap 'rm -rf "$DMG_STAGE"' EXIT
ditto "$APP" "$DMG_STAGE/Verificator.app"
ln -s /Applications "$DMG_STAGE/Applications"
cp "$ROOT/LICENSE" "$DMG_STAGE/LICENSE.txt"
cp "$ROOT/THIRD_PARTY_NOTICES.md" "$DMG_STAGE/THIRD_PARTY_NOTICES.txt"

hdiutil create \
  -quiet \
  -volname "Verificator $VERSION" \
  -srcfolder "$DMG_STAGE" \
  -fs HFS+ \
  -ov -format UDZO \
  "$DIST/$NAME.dmg"

hdiutil verify -quiet "$DIST/$NAME.dmg"

DMG_PATH="$DIST/$NAME.dmg"
SIGNING_TOOL=(xcrun swift "$ROOT/Scripts/update_signing.swift")
APP_PUBLIC_KEY="$(/usr/libexec/PlistBuddy -c 'Print :VerificatorUpdatePublicEDKey' "$ROOT/Support/Info.plist" 2>/dev/null || true)"

# İmzasız paket dağıtılmaz: uygulama imzası olmayan güncellemeyi reddeder.
if [ -z "$APP_PUBLIC_KEY" ]; then
  echo "HATA: Support/Info.plist içinde VerificatorUpdatePublicEDKey yok; DMG imzalanamaz." >&2
  exit 1
fi
KEYCHAIN_PUBLIC_KEY="$("${SIGNING_TOOL[@]}" public-key 2>/dev/null || true)"
if [ "$APP_PUBLIC_KEY" != "$KEYCHAIN_PUBLIC_KEY" ]; then
  echo "HATA: Keychain anahtarı ile Info.plist'teki VerificatorUpdatePublicEDKey uyuşmuyor; DMG imzalanamaz." >&2
  exit 1
fi
echo "▸ DMG imzalanıyor (Ed25519)…"
"${SIGNING_TOOL[@]}" sign "$DMG_PATH" > "$DMG_PATH.sig" || { echo "HATA: .sig üretilemedi." >&2; exit 1; }
"${SIGNING_TOOL[@]}" verify "$DMG_PATH" "$(cat "$DMG_PATH.sig")" "$APP_PUBLIC_KEY" || { echo "HATA: .sig doğrulanamadı." >&2; exit 1; }
echo "✓ İmza doğrulandı ($DMG_PATH.sig)"
# Sürüm numarasına bağlı imza: eski bir sürümün imzalı DMG'si yeni sürüm diye sunulamaz.
"${SIGNING_TOOL[@]}" sign-release "$VERSION" "$DMG_PATH" > "$DMG_PATH.relsig" || { echo "HATA: .relsig üretilemedi." >&2; exit 1; }
"${SIGNING_TOOL[@]}" verify-release "$VERSION" "$DMG_PATH" "$(cat "$DMG_PATH.relsig")" "$APP_PUBLIC_KEY" || { echo "HATA: .relsig doğrulanamadı." >&2; exit 1; }
echo "✓ Sürüm imzası doğrulandı ($DMG_PATH.relsig)"

echo "▸ SHA-256 özetleri oluşturuluyor…"
(
  cd "$DIST"
  shasum -a 256 "$NAME.dmg" > SHA256SUMS.txt
)

echo
echo "✓ Paketleme tamamlandı:"
READY_FILES=("$DIST/$NAME.dmg" "$DMG_PATH.sig" "$DMG_PATH.relsig" "$DIST/SHA256SUMS.txt")
for file in "${READY_FILES[@]}"; do
  printf '   %s\t%s\n' "$(du -h "$file" | cut -f1)" "$file"
done
cat "$DIST/SHA256SUMS.txt"
