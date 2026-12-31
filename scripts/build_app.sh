#!/bin/bash
set -euo pipefail

fail() { echo "Error: $*" >&2; exit 1; }
require_unused() {
    [[ ! -e "$1" && ! -L "$1" ]] || fail "Refusing to overwrite $1"
}

install=false
run_tests=false
build_dmg=false
output_dir="${DIST_DIR:-dist}"
while (( $# )); do
    case "$1" in
        --install) install=true ;;
        --test) run_tests=true ;;
        --dmg) build_dmg=true ;;
        --output-dir)
            [[ -n "${2:-}" && "$2" != -* ]] || fail "--output-dir requires a directory"
            output_dir="$2"
            shift ;;
        -h|--help)
            echo "Usage: scripts/build_app.sh [--test] [--output-dir DIR] [--dmg] [--install]"
            echo "  Requires the verified full source-available MITNC-1.0 LICENSE"
            echo "  --test            Run offline tests before building"
            echo "  --output-dir DIR  Output directory (default: dist under the project)"
            echo "  --dmg             Create a read-only drag-and-drop disk image next to the app"
            echo "  --install         Also install to /Applications if absent"
            exit 0 ;;
        *) fail "Unknown argument: $1" ;;
    esac
    shift
done

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
APP_NAME="shadowStable"
EXECUTABLE_NAME="shadowStable"
BUNDLE_ID="com.shadowstable.app"
VERSION_SHORT="1.3.19"
VERSION_BUILD="27"
APPLICATIONS_BUNDLE="/Applications/$APP_NAME.app"
if $install; then require_unused "$APPLICATIONS_BUNDLE"; fi

cd "$PROJECT_DIR"
# Fail before creating output or building when only a license reference is available.
swift scripts/publish_bundle.swift --check-license "$PROJECT_DIR/LICENSE"
mkdir -p -- "$output_dir"
DIST_DIR="$(cd -- "$output_dir" && pwd -P)"
APP_BUNDLE="$DIST_DIR/$APP_NAME.app"
require_unused "$APP_BUNDLE"
if $build_dmg; then require_unused "$DIST_DIR/$APP_NAME-$VERSION_SHORT-macos-arm64.dmg"; fi
if $run_tests; then
    # Reuse the project's SwiftPM cache instead of leaving a new build tree per run.
    scripts/test.sh
fi

# A unique sibling keeps failed builds separate and permits an atomic, exclusive rename.
STAGED="$DIST_DIR/.$APP_NAME.$(uuidgen).app"
CONTENTS_DIR="$STAGED/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"
mkdir "$STAGED"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"
for lang in en ru zh-Hans zh-Hant; do
    source_dir="Sources/ShadowStable/Resources/$lang.lproj"
    [[ -f "$source_dir/Localizable.strings" && ! -L "$source_dir/Localizable.strings" && -s "$source_dir/Localizable.strings" ]] || fail "Missing $lang strings"
    plutil -lint "$source_dir/Localizable.strings"
    mkdir "$RESOURCES_DIR/$lang.lproj"
    cp -X "$source_dir/Localizable.strings" "$RESOURCES_DIR/$lang.lproj/Localizable.strings"
done
swift scripts/generate_icon.swift "$RESOURCES_DIR/AppIcon.icns"

# Standalone compilation uses Bundle.main and avoids SwiftPM's absolute resource paths.
sources=()
while IFS= read -r -d '' source; do
    sources+=("$source")
done < <(find Sources/ShadowStable -type f -name '*.swift' -print0)
swiftc -swift-version 6 -target arm64-apple-macosx14.0 -O -whole-module-optimization \
    -parse-as-library -module-name ShadowStable \
    -file-prefix-map "$PROJECT_DIR=." -debug-prefix-map "$PROJECT_DIR=." \
    -file-prefix-map "${TMPDIR:-/tmp}=." -debug-prefix-map "${TMPDIR:-/tmp}=." \
    "${sources[@]}" -o "$MACOS_DIR/$EXECUTABLE_NAME"

cat > "$CONTENTS_DIR/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>en</string>
        <string>ru</string>
        <string>zh-Hans</string>
        <string>zh-Hant</string>
    </array>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleExecutable</key>
    <string>${EXECUTABLE_NAME}</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon.icns</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION_SHORT}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION_BUILD}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticTermination</key>
    <false/>
    <key>NSSupportsSuddenTermination</key>
    <false/>
</dict>
</plist>
EOF

plutil -lint "$CONTENTS_DIR/Info.plist"

verify_and_publish() {
    codesign --verify --deep --strict "$1"
    swift scripts/publish_bundle.swift "$1" "$2" "$PROJECT_DIR"
    echo "Verified and published $2"
}

cp -X "$PROJECT_DIR/LICENSE" "$RESOURCES_DIR/LICENSE"
swift scripts/publish_bundle.swift --check-license "$RESOURCES_DIR/LICENSE"
codesign --force --sign - "$STAGED"
verify_and_publish "$STAGED" "$APP_BUNDLE"
if $build_dmg; then
    swift scripts/build_dmg.swift "$APP_BUNDLE"
fi

if $install; then
    install_stage="/Applications/.$APP_NAME.$(uuidgen).app"
    mkdir "$install_stage"
    ditto "$APP_BUNDLE" "$install_stage"
    verify_and_publish "$install_stage" "$APPLICATIONS_BUNDLE"
fi
