#!/bin/sh
# Builds and runs every standalone test suite. No hardware, no root, no network.
#
#   tools/run_tests.sh [--build]     # --build also does a release build of every product first
#
# Each suite is compiled with swiftc together with only the source files it covers (see the header of each
# file in tools/tests/). Exits non-zero if anything fails.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
FAILED=0
S=Sources/RTL8821AU

if [ "${1:-}" = "--build" ]; then
    echo "== swift build -c release"
    swift build -c release || exit 1
fi

# run NAME OUTPUT-BINARY SWIFTC-ARGS...   (the test file is copied to main.swift unless it uses -parse-as-library)
run() {
    name=$1; shift
    echo "== $name"
    if ! "$@"; then FAILED=1; echo "   $name: FAILED"; fi
}

suite() {   # suite NAME TESTFILE SOURCES...
    name=$1; test=$2; shift 2
    mkdir -p "$TMP/$name"
    cp "tools/tests/$test" "$TMP/$name/main.swift"
    if swiftc -O -swift-version 5 -o "$TMP/$name/t" "$@" "$TMP/$name/main.swift" 2>"$TMP/$name/err"; then
        run "$name" "$TMP/$name/t"
    else
        echo "== $name"; cat "$TMP/$name/err"; FAILED=1
    fi
}

suite wpa2        wpa2_tests.swift        $S/WPA2.swift $S/CCMP.swift
suite tkip        tkip_tests.swift        $S/TKIP.swift
suite hostnet     hostnet_tests.swift     $S/HostNet.swift
suite ratecontrol ratecontrol_tests.swift $S/RateControl.swift
suite frames      frames_tests.swift      $S/Frames.swift $S/Dot11.swift $S/DataFrames.swift

if swiftc -O -swift-version 5 -parse-as-library -o "$TMP/service" Sources/rtlctl/ServiceModel.swift \
        Sources/rtlctl/Routes.swift Sources/rtlctl/CommandRunner.swift tools/tests/service_tests.swift 2>"$TMP/service.err"; then
    run service "$TMP/service"
else
    cat "$TMP/service.err"; FAILED=1
fi

echo
if [ "$FAILED" -eq 0 ]; then echo "ALL SUITES PASSED"; else echo "SOME SUITES FAILED"; fi
exit "$FAILED"
