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

// Tests for the native flat package reader (XarArchive, inflate.swift) and the Distribution receipt order.
// The archives are built in memory, so no binary fixtures are needed. Their table of contents and members are
// stored in "stored" (uncompressed) deflate blocks. The Huffman-coded paths of the decoder are covered by the
// zlib vectors in InflateTests, which were produced by zlib itself.

// MARK: helpers

private func referenceAdler32(_ bytes: [UInt8]) -> UInt32 {
    var a: UInt32 = 1, b: UInt32 = 0
    for byte in bytes {
        a = (a + UInt32(byte)) % 65521
        b = (b + a) % 65521
    }
    return b << 16 | a
}

/// A valid zlib stream that holds `bytes` in stored (uncompressed) deflate blocks.
private func zlibStored(_ bytes: [UInt8]) -> [UInt8] {
    var out: [UInt8] = [0x78, 0x01]
    var rest = bytes[...]
    repeat {
        let chunk = rest.prefix(65535)
        rest = rest.dropFirst(chunk.count)
        let len = UInt16(chunk.count)
        out += [rest.isEmpty ? 1 : 0, UInt8(len & 0xFF), UInt8(len >> 8), UInt8(~len & 0xFF), UInt8(~len >> 8)]
        out += chunk
    } while !rest.isEmpty
    let sum = referenceAdler32(bytes)
    out += [UInt8(sum >> 24), UInt8((sum >> 16) & 0xFF), UInt8((sum >> 8) & 0xFF), UInt8(sum & 0xFF)]
    return out
}

private func bigEndian(_ value: UInt64, bytes: Int) -> [UInt8] {
    return (0 ..< bytes).map { UInt8((value >> UInt64(8 * (bytes - 1 - $0))) & 0xFF) }
}

private func utf8(_ text: String) -> [UInt8] { [UInt8](text.utf8) }

private struct Member {
    var id: Int
    var name: String
    var content: [UInt8]? // nil: a directory
    var children: [Member] = []
    var zlib = false // store as a zlib stream ("application/x-gzip") instead of raw
    var archivedChecksum: String? // override the computed value, e.g. to tamper with it
}

/// Builds a xar archive in memory. Member data goes into the heap in the order given. With `reverseTOC` the
/// table of contents lists the `<file>` elements in reverse, as productbuild does for a product archive.
private func makeXar(_ members: [Member], reverseTOC: Bool = false) -> Data {
    var heap = [UInt8]()
    func sha1hex(_ bytes: [UInt8]) -> String {
        return Insecure.SHA1.hash(data: Data(bytes)).map { String(format: "%02x", $0) }.joined()
    }
    func xml(_ member: Member) -> String {
        var s = "<file id=\"\(member.id)\"><name>\(member.name)</name>"
        if let content = member.content {
            let stored = member.zlib ? zlibStored(content) : content
            let offset = heap.count
            heap += stored
            s += "<type>file</type><data><offset>\(offset)</offset><length>\(stored.count)</length>"
            s += "<size>\(content.count)</size>"
            s += "<encoding style=\"\(member.zlib ? "application/x-gzip" : "application/octet-stream")\"/>"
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

private func writeTemp(_ data: Data) throws -> String {
    let path = NSTemporaryDirectory() + "munki-xar-test-\(UUID().uuidString).pkg"
    try data.write(to: URL(fileURLWithPath: path))
    return path
}

// MARK: inflate

struct InflateTests {
    /// 2,781 bytes of text compressed by zlib at level 9: one dynamic-Huffman block.
    static let dynamicHuffman: [UInt8] = [
        0x78, 0xda, 0x85, 0xd6, 0xbd, 0x4e, 0xc3, 0x40, 0x10, 0x45, 0xe1, 0x9e, 0xa7, 0x88, 0xdc, 0x63,
        0xf6, 0xce, 0xcc, 0xfe, 0x49, 0x09, 0x05, 0x2d, 0x4f, 0x11, 0x81, 0x41, 0x11, 0x21, 0x89, 0x92,
        0x08, 0xc1, 0xdb, 0x13, 0xd1, 0x59, 0xb2, 0x38, 0xa5, 0xb7, 0xb8, 0xcd, 0x77, 0xbc, 0xda, 0xf5,
        0xe9, 0xe3, 0xfd, 0xfe, 0x3c, 0xbd, 0xad, 0x76, 0xaf, 0x9b, 0xe1, 0xe5, 0xf8, 0x39, 0x4e, 0xdf,
        0xdb, 0xcf, 0xd3, 0x7e, 0x1a, 0x6f, 0xe7, 0x69, 0x58, 0x7d, 0x4d, 0xe7, 0xcb, 0xee, 0x78, 0xd8,
        0x0c, 0x1a, 0xd3, 0x78, 0xfb, 0xde, 0x1d, 0x2e, 0xd7, 0xed, 0x7e, 0xff, 0xfc, 0xf4, 0x73, 0x9d,
        0x2e, 0x9b, 0x21, 0x0d, 0x0f, 0x8f, 0x77, 0xeb, 0x7f, 0x26, 0x34, 0x9b, 0xd0, 0xc2, 0x84, 0x9c,
        0x36, 0x6c, 0xb6, 0x61, 0x0b, 0x1b, 0x56, 0x68, 0xc3, 0x67, 0x1b, 0xbe, 0xb0, 0xe1, 0x9d, 0x36,
        0x62, 0xb6, 0x11, 0x0b, 0x1b, 0xd9, 0x68, 0x23, 0xcf, 0x36, 0xf2, 0xc2, 0x46, 0xc9, 0xb4, 0x51,
        0x66, 0x1b, 0x65, 0x61, 0xa3, 0x36, 0xda, 0xa8, 0x48, 0xdb, 0x45, 0x1b, 0x8d, 0x6d, 0x53, 0xd0,
        0x48, 0x47, 0x5c, 0xa9, 0x62, 0x65, 0x09, 0x79, 0xe5, 0xdc, 0xaa, 0x10, 0x58, 0x81, 0xb5, 0xca,
        0x90, 0x58, 0x19, 0x7b, 0x95, 0x23, 0xb2, 0x0a, 0x16, 0xab, 0x40, 0x66, 0x35, 0x6c, 0x56, 0x99,
        0xa1, 0x3b, 0x56, 0xab, 0xc2, 0xbf, 0x71, 0xc2, 0x6e, 0x55, 0x51, 0xda, 0x0c, 0xcb, 0x55, 0x43,
        0x69, 0x73, 0x4c, 0x57, 0x1d, 0xa5, 0x2d, 0xb0, 0x5d, 0x4b, 0x28, 0x6d, 0x05, 0xdb, 0x35, 0xa1,
        0xb4, 0x55, 0xbe, 0x69, 0x0d, 0xa5, 0xad, 0x61, 0xbb, 0xe6, 0x2c, 0xdd, 0xb1, 0x5d, 0x0b, 0xbe,
        0xb2, 0x85, 0xed, 0x5a, 0x46, 0x69, 0x37, 0x6c, 0xd7, 0x0a, 0x4a, 0xbb, 0x63, 0xbb, 0x56, 0x51,
        0xda, 0x33, 0xb6, 0x6b, 0x0d, 0xa5, 0xbd, 0x60, 0xbb, 0xd6, 0x51, 0xda, 0x2b, 0xb6, 0xeb, 0x09,
        0xa5, 0xbd, 0x63, 0xbb, 0x2e, 0x94, 0x8e, 0x84, 0xed, 0xba, 0xa1, 0x74, 0x88, 0xdf, 0x09, 0x8e,
        0xd2, 0x61, 0xd8, 0xae, 0x07, 0x4a, 0x47, 0x60, 0xbb, 0x9e, 0x51, 0x3a, 0x32, 0xb6, 0xeb, 0x05,
        0xa5, 0xa3, 0x60, 0xbb, 0x5e, 0x51, 0x3a, 0x1a, 0xb6, 0xeb, 0x8d, 0xa5, 0x3b, 0xb6, 0xeb, 0x9d,
        0x1f, 0x62, 0xe9, 0xaf, 0xdd, 0x5f, 0xc4, 0xb2, 0x70, 0x57,
    ]

    /// What `dynamicHuffman` decompresses to: 40 lines of the form below.
    static var dynamicExpected: [UInt8] {
        let lines = (0 ..< 40).map { i in
            "<pkg-ref id=\"com.example.pkg\(i)\" version=\"1.\(i % 7).0\" installKBytes=\"\(i * 13)\"/>\n"
        }
        return utf8(lines.joined())
    }

    @Test func dynamicHuffmanBlock() throws {
        #expect(try zlibDecompress(Self.dynamicHuffman) == Self.dynamicExpected)
    }

    /// zlib.compress(b"hello hello hello", 9): a fixed-Huffman block with a back-reference
    @Test func fixedHuffmanBlock() throws {
        let data: [UInt8] = [0x78, 0xDA, 0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x57, 0xC8, 0x40, 0x90, 0x00, 0x3A, 0x2E, 0x06, 0x7D]
        #expect(try zlibDecompress(data) == utf8("hello hello hello"))
    }

    @Test func storedBlocksIncludingMoreThanOne() throws {
        let big = (0 ..< 70000).map { UInt8(truncatingIfNeeded: $0 &* 31) } // needs two stored blocks
        #expect(try zlibDecompress(zlibStored(big)) == big)
        #expect(try zlibDecompress(zlibStored([])) == [])
    }

    @Test func badChecksumIsRejected() {
        var data = Self.dynamicHuffman
        data[data.count - 1] ^= 0xFF // the Adler-32
        #expect(throws: (any Error).self) { try zlibDecompress(data) }
    }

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
