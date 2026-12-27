#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."
# Keep at least one argument even on macOS Bash 3.2 with nounset.
args=(--enable-swift-testing --disable-automatic-resolution)
# Swift Testing reports each disabled test. Ignore opt-ins inherited from the shell.
export MSV_LIVE_PROBE_TEST=0 SHADOWSTABLE_TEST_SYSTEM=0
export SHADOWSTABLE_TEST_LOGIN_PLIST=0 SHADOWSTABLE_TEST_REAL_TERMINATION=0
for arg in "$@"; do
    case "$arg" in
        --live) export MSV_LIVE_PROBE_TEST=1 ;;
        --device) export SHADOWSTABLE_TEST_SYSTEM=1 ;;
        --login-plist) export SHADOWSTABLE_TEST_LOGIN_PLIST=1 ;;
        --real-termination) export SHADOWSTABLE_TEST_REAL_TERMINATION=1 ;;
        -h|--help)
            echo "Usage: scripts/test.sh [opt-ins] [swift test args...]"
            echo "  --live              Allow real external network probes"
            echo "  --device            Allow loopback socket and AppKit tests"
            echo "  --login-plist       Allow the temporary LaunchAgent plist test"
            echo "  --real-termination  Allow process enumeration and killing a test child"
            exit 0 ;;
        *) args+=("$arg") ;;
    esac
done

# CLT can ship TestingMacros outside the default plugin search path.
plugins="$(xcode-select -p)/usr/lib/swift/host/plugins/testing"
if [[ -f "$plugins/libTestingMacros.dylib" ]]; then
    args+=(-Xswiftc -plugin-path -Xswiftc "$plugins")
fi
exec swift test "${args[@]}"
