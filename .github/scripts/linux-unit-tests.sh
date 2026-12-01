#!/bin/sh
# Runs the Swift Testing suites for the flat package reader on Linux. The Xcode project compiles the sources under test
# straight into the test bundle, so this does the same: one SwiftPM test module made of the same files.
# usage: linux-unit-tests.sh   (from the repository root)
set -eu
ROOT=$(pwd)/code/cli/munki
WORK=$(mktemp -d)
mkdir -p "$WORK/Tests/t"
for f in shared/utils/plistutils.swift shared/utils/cliutils.swift shared/utils/fileutils.swift shared/utils/stderrout.swift \
         shared/utils/stringutils.swift shared/utils/dictutils.swift shared/munkihash.swift shared/version.swift \
         shared/constants.swift shared/errors.swift shared/admin/admincommon.swift shared/admin/pkginfolib.swift \
         shared/admin/pkginfoOptions.swift shared/utils/versionutils.swift shared/utils/pkgutils.swift \
         shared/utils/inflate.swift shared/utils/xararchive.swift shared/utils/bzip2.swift shared/utils/xz.swift shared/utils/dmgutils.swift \
         shared/utils/tempfileutils.swift shared/utils/osutils.swift munkiCLItesting/inflateTests.swift munkiCLItesting/flatpackageTests.swift munkiCLItesting/decoderTests.swift; do
  ln -s "$ROOT/$f" "$WORK/Tests/t/$(basename "$f")"
done
cat > "$WORK/Package.swift" <<'EOF'
// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "flatpackage-tests", platforms: [.macOS(.v13)],
  dependencies: [.package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
                 .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0")],
  targets: [.testTarget(name: "t", dependencies: [.product(name: "ArgumentParser", package: "swift-argument-parser"),
                 .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))], path: "Tests/t")])
EOF
cd "$WORK" && swift test
