//
//  flatpackageTests.swift
//  munkiCLItesting
//
//  Licensed under the Apache License, Version 2.0 (the "License");
//  you may not use this file except in compliance with the License.
//  You may obtain a copy of the License at
//
//       https://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

import Foundation
import Testing
#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif


// Tests for the native flat package reader (XarArchive) and the Distribution receipt order. The archives are built in
// memory, so no binary fixtures are needed. Their table of contents and members are stored in uncompressed zlib blocks
// (zlibStored, from inflateTests.swift).

// MARK: helpers

private func bigEndian(_ value: UInt64, bytes: Int) -> [UInt8] {
    return (0 ..< bytes).map { UInt8((value >> UInt64(8 * (bytes - 1 - $0))) & 0xFF) }
}


struct Member {
    var id: Int
    var name: String
    var content: [UInt8]? // nil: a directory
    var children: [Member] = []
    var zlib = false // store as a zlib stream ("application/x-gzip") instead of raw
    var archived: (style: String, bytes: [UInt8])? // store these bytes under this encoding style instead
    var archivedChecksum: String? // override the computed value, e.g. to tamper with it
}

/// Builds a xar archive in memory. Member data goes into the heap in the order given. With `reverseTOC` the
/// table of contents lists the `<file>` elements in reverse, as productbuild does for a product archive.
func makeXar(_ members: [Member], reverseTOC: Bool = false) -> Data {
    var heap = [UInt8]()
    func sha1hex(_ bytes: [UInt8]) -> String {
        return Insecure.SHA1.hash(data: Data(bytes)).map { String(format: "%02x", $0) }.joined()
    }
    func xml(_ member: Member) -> String {
        var s = "<file id=\"\(member.id)\"><name>\(member.name)</name>"
        if let content = member.content {
            let stored = member.archived?.bytes ?? (member.zlib ? zlibStored(content) : content)
            let style = member.archived?.style ?? (member.zlib ? "application/x-gzip" : "application/octet-stream")
            let offset = heap.count
            heap += stored
            s += "<type>file</type><data><offset>\(offset)</offset><length>\(stored.count)</length>"
            s += "<size>\(content.count)</size>"
            s += "<encoding style=\"\(style)\"/>"
            s += "<archived-checksum style=\"sha1\">\(member.archivedChecksum ?? sha1hex(stored))</archived-checksum>"
            s += "<extracted-checksum style=\"sha1\">\(sha1hex(content))</extracted-checksum></data>"
        } else {
            s += "<type>directory</type>"
            s += member.children.map(xml).joined()
        }
        return s + "</file>"
    }
    let bodies = members.map(xml) // fills the heap in member order
    let toc = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><xar><toc>"
        + (reverseTOC ? bodies.reversed() : bodies).joined() + "</toc></xar>"
    let tocBytes = utf8(toc)
    let tocCompressed = zlibStored(tocBytes)
    var out = utf8("xar!")
    out += bigEndian(28, bytes: 2) + bigEndian(1, bytes: 2)
    out += bigEndian(UInt64(tocCompressed.count), bytes: 8) + bigEndian(UInt64(tocBytes.count), bytes: 8)
    out += bigEndian(1, bytes: 4)
    out += tocCompressed + heap
    return Data(out)
}

func writeTemp(_ data: Data) throws -> String {
    let path = NSTemporaryDirectory() + "munki-xar-test-\(UUID().uuidString).pkg"
    try data.write(to: URL(fileURLWithPath: path))
    return path
}

// MARK: XarArchive

struct XarArchiveTests {
    let packageInfo = utf8("<pkg-info identifier=\"com.example.a\" version=\"1.2.3\"><payload installKBytes=\"42\"/></pkg-info>")

    @Test func readsRawAndZlibMembers() throws {
        let path = try writeTemp(makeXar([
            Member(id: 1, name: "Distribution", content: utf8("<installer-script/>")),
            Member(id: 2, name: "PackageInfo", content: packageInfo, zlib: true),
        ]))
        defer { try? FileManager.default.removeItem(atPath: path) }
        let archive = try XarArchive(path: path)
        #expect(try archive.listing() == ["Distribution", "PackageInfo"])
        #expect(try archive.read("Distribution") == Data(utf8("<installer-script/>")))
        #expect(try archive.read("PackageInfo") == Data(packageInfo))
    }

    /// productbuild stores a product archive's <file> elements in reverse; `xar -tf` lists them by id.
    @Test func entriesAreListedInFileIdOrderEvenWhenStoredReversed() throws {
        let members = (1 ... 5).map { Member(id: $0, name: "m\($0)", content: utf8("x\($0)")) }
        let path = try writeTemp(makeXar(members, reverseTOC: true))
        defer { try? FileManager.default.removeItem(atPath: path) }
        #expect(try XarArchive(path: path).listing() == ["m1", "m2", "m3", "m4", "m5"])
    }

    @Test func tamperedMemberFailsItsChecksum() throws {
        let path = try writeTemp(makeXar([
            Member(id: 1, name: "PackageInfo", content: packageInfo, archivedChecksum: String(repeating: "0", count: 40)),
        ]))
        defer { try? FileManager.default.removeItem(atPath: path) }
        let archive = try XarArchive(path: path)
        #expect(throws: (any Error).self) { try archive.read("PackageInfo") }
    }

}

// MARK: receipts order

struct ReceiptOrderTests {
    /// Eight components. Dictionary iteration order is randomised per process, so before receipts were collected
    /// in file order this passed only by luck (1 in 40,320 per run).
    @Test func receiptsFromDistComeBackInFileOrder() {
        let ids = ["core", "admin", "app", "app_usage", "launchd", "pythonlibs", "libs", "extra"].map { "com.example.\($0)" }
        let refs = ids.map { "<pkg-ref id=\"\($0)\" version=\"1.0\" installKBytes=\"1\">#\($0).pkg</pkg-ref>" }
        let dist = "<installer-script>" + refs.joined() + "</installer-script>"
        let receipts = receiptsFromDist(data: Data(dist.utf8))
        #expect(receipts.compactMap { $0["packageid"] as? String } == ids)
    }

    #if !os(macOS)
        /// A whole product archive through getFlatPackageInfo with the native reader: components stored in
        /// reverse order in the table of contents come out in id order, with product and minimum OS version.
        @Test func productArchiveReceiptsFollowFileIdOrder() throws {
            func component(_ id: Int, _ pkgid: String, _ version: String) -> Member {
                let info = "<pkg-info identifier=\"\(pkgid)\" version=\"\(version)\"><payload installKBytes=\"10\"/></pkg-info>"
                return Member(id: id + 1, name: "PackageInfo", content: utf8(info), zlib: true)
            }
            let dist = "<installer-script><volume-check><allowed-os-versions><os-version min=\"11.0\"/></allowed-os-versions></volume-check>"
                + "<product id=\"com.example\" version=\"3.0\"/></installer-script>"
            let members = [
                Member(id: 1, name: "Distribution", content: utf8(dist)),
                Member(id: 2, name: "a.pkg", content: nil, children: [component(2, "com.example.a", "1.0")]),
                Member(id: 4, name: "b.pkg", content: nil, children: [component(4, "com.example.b", "2.0")]),
                Member(id: 6, name: "c.pkg", content: nil, children: [component(6, "com.example.c", "3.0")]),
            ]
            let path = try writeTemp(makeXar(members, reverseTOC: true))
            defer { try? FileManager.default.removeItem(atPath: path) }
            let info = getFlatPackageInfo(path)
            let receipts = try #require(info["receipts"] as? [PlistDict])
            #expect(receipts.compactMap { $0["packageid"] as? String } == ["com.example.a", "com.example.b", "com.example.c"])
            #expect(info["product_version"] as? String == "3.0")
            #expect(info["minimum_os_version"] as? String == "11.0")
        }
    #endif
}
