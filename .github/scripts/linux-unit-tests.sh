#!/bin/sh
# Runs the Swift Testing suites on Linux. The sources under test are compiled into one SwiftPM test module, as the
# Xcode test target does.
# usage: linux-unit-tests.sh   (from the repository root)
set -eu
ROOT=$(pwd)/code/cli/munki
WORK=$(mktemp -d)
mkdir -p "$WORK/Tests/t"
for f in shared/utils/inflate.swift munkiCLItesting/inflateTests.swift; do
  ln -s "$ROOT/$f" "$WORK/Tests/t/$(basename "$f")"
done
cat > "$WORK/Package.swift" <<'PKG'
// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "unit-tests", platforms: [.macOS(.v13)],
  targets: [.testTarget(name: "t", path: "Tests/t")])
PKG
cd "$WORK" && swift test
