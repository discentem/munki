//
//  xararchive.swift
//  munki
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

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif
import Foundation
#if canImport(FoundationXML)
    import FoundationXML
#endif

/// Reads the members of a flat installer package (a xar archive) without /usr/bin/xar.
///
/// Only reading is supported, and only into memory: makepkginfo needs a package's small metadata members
/// (PackageInfo, Distribution), never its payload. Members are looked up by name and never written to disk, so
/// there is no path to traverse. The archive is treated as untrusted: every size and offset is range-checked,
/// decompressed sizes are capped, and a member's checksums are verified when it is read.
///
/// Archive layout: a 28-byte big-endian header, a zlib-compressed XML table of contents, then the "heap" that
/// holds the (usually zlib-compressed) member data at offsets given by the table of contents.
final class XarArchive: FlatPackage {
    struct Entry {
        let id: Int
        let path: String
        let isDirectory: Bool
        let offset: Int
        let length: Int
        let size: Int
        let encoding: String
        let archivedChecksum: (style: String, value: String)?
        let extractedChecksum: (style: String, value: String)?
    }

    /// Largest member `read` will return unless the caller asks for more.
    static let defaultMemberLimit = 64 * 1024 * 1024
    private static let tocLimit = 64 * 1024 * 1024
    private static let headerSize = 28

    private let handle: FileHandle
    private let fileSize: Int
    private let heapStart: Int
    private(set) var entries: [Entry] = []
    private var byPath: [String: Entry] = [:]

    init(path: String) throws {
        guard let handle = FileHandle(forReadingAtPath: path) else {
            throw MunkiError("Cannot open \(path)")
        }
        self.handle = handle
        let end = try handle.seekToEnd()
        guard end < UInt64(Int.max) else { throw MunkiError("\(path) is too large") }
        fileSize = Int(end)
        try handle.seek(toOffset: 0)
        guard let header = try handle.read(upToCount: Self.headerSize), header.count == Self.headerSize else {
            throw MunkiError("\(path) is too short to be a xar archive")
        }
        func be16(_ at: Int) -> Int { Int(header[header.startIndex + at]) << 8 | Int(header[header.startIndex + at + 1]) }
        func be64(_ at: Int) -> UInt64 {
            (0 ..< 8).reduce(0) { $0 << 8 | UInt64(header[header.startIndex + at + $1]) }
        }
        guard header.prefix(4) == Data("xar!".utf8) else { throw MunkiError("\(path) is not a xar archive") }
        let declaredHeaderSize = be16(4)
        let tocCompressed = be64(8)
        let tocUncompressed = be64(16)
        guard declaredHeaderSize >= Self.headerSize, declaredHeaderSize <= 4096,
              tocCompressed > 0, tocCompressed <= UInt64(fileSize - declaredHeaderSize),
              tocUncompressed > 0, tocUncompressed <= UInt64(Self.tocLimit)
        else { throw MunkiError("\(path) has an invalid xar header") }
        heapStart = declaredHeaderSize + Int(tocCompressed)

        try handle.seek(toOffset: UInt64(declaredHeaderSize))
        guard let compressedTOC = try handle.read(upToCount: Int(tocCompressed)), compressedTOC.count == Int(tocCompressed) else {
            throw MunkiError("\(path) has a truncated table of contents")
        }
        let toc: [UInt8]
        do {
            toc = try zlibDecompress([UInt8](compressedTOC), limit: Int(tocUncompressed))
        } catch {
            throw MunkiError("\(path) has a damaged table of contents: \(error)")
        }
        guard toc.count == Int(tocUncompressed) else { throw MunkiError("\(path) table of contents has the wrong size") }
        try parse(tocXML: Data(toc), path: path)
    }

    deinit {
        try? handle.close()
    }

    // MARK: table of contents

    private func parse(tocXML: Data, path: String) throws {
        let document: XMLDocument
        do {
            document = try XMLDocument(data: tocXML, options: [])
        } catch {
            throw MunkiError("\(path) has an unreadable table of contents: \(error)")
        }
        guard let toc = document.rootElement()?.elements(forName: "toc").first else {
            throw MunkiError("\(path) has no <toc> element")
        }
        try collect(children: toc, prefix: "", depth: 0)
        for entry in entries {
            byPath[entry.path] = byPath[entry.path] ?? entry
        }
    }

    private func collect(children parent: XMLElement, prefix: String, depth: Int) throws {
        guard depth < 64 else { throw MunkiError("xar table of contents is nested too deeply") }
        // List entries in file-id order, as xar -tf does. productbuild stores the <file> elements of a product
        // archive in reverse, so document order would list its components backwards.
        let files = parent.elements(forName: "file").enumerated().sorted { a, b in
            let ida = Int(a.element.attribute(forName: "id")?.stringValue ?? "") ?? Int.max
            let idb = Int(b.element.attribute(forName: "id")?.stringValue ?? "") ?? Int.max
            return ida != idb ? ida < idb : a.offset < b.offset
        }.map(\.element)
        for file in files {
            let name = file.elements(forName: "name").first?.stringValue ?? ""
            guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
                throw MunkiError("xar archive has an illegal entry name '\(name)'")
            }
            let path = prefix + name
            let type = file.elements(forName: "type").first?.stringValue ?? "file"
            var offset = 0, length = 0, size = 0
            var encoding = "application/octet-stream"
            var archived: (String, String)?
            var extracted: (String, String)?
            if let data = file.elements(forName: "data").first {
                func number(_ tag: String) throws -> Int {
                    guard let text = data.elements(forName: tag).first?.stringValue else { return 0 }
                    guard let value = Int(text.trimmingCharacters(in: .whitespacesAndNewlines)), value >= 0 else {
                        throw MunkiError("xar entry '\(path)' has an invalid \(tag)")
                    }
                    return value
                }
                offset = try number("offset")
                length = try number("length")
                size = try number("size")
                encoding = data.elements(forName: "encoding").first?.attribute(forName: "style")?.stringValue ?? encoding
                func checksum(_ tag: String) -> (String, String)? {
                    guard let el = data.elements(forName: tag).first, let value = el.stringValue else { return nil }
                    return ((el.attribute(forName: "style")?.stringValue ?? "").lowercased(),
                            value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
                }
                archived = checksum("archived-checksum")
                extracted = checksum("extracted-checksum")
            }
            entries.append(Entry(
                id: Int(file.attribute(forName: "id")?.stringValue ?? "") ?? 0,
                path: path, isDirectory: type == "directory", offset: offset, length: length, size: size,
                encoding: encoding, archivedChecksum: archived, extractedChecksum: extracted
            ))
            if type == "directory" {
                try collect(children: file, prefix: path + "/", depth: depth + 1)
            }
        }
    }

    // MARK: FlatPackage

    func listing() throws -> [String] {
        return entries.map(\.path)
    }

    func read(_ path: String) throws -> Data {
        return try read(path, limit: Self.defaultMemberLimit)
    }

    func read(_ path: String, limit: Int) throws -> Data {
        guard let entry = byPath[path] else { throw MunkiError("\(path) is not in the package") }
        guard !entry.isDirectory else { throw MunkiError("\(path) is a directory") }
        guard entry.length <= limit, entry.size <= limit else {
            throw MunkiError("\(path) is larger than the \(limit) byte limit")
        }
        let (start, overflow) = heapStart.addingReportingOverflow(entry.offset)
        guard !overflow, start >= heapStart, start <= fileSize, entry.length <= fileSize - start else {
            throw MunkiError("\(path) lies outside the archive")
        }
        try handle.seek(toOffset: UInt64(start))
        guard let archived = try handle.read(upToCount: entry.length), archived.count == entry.length else {
            throw MunkiError("\(path) is truncated")
        }
        if let sum = entry.archivedChecksum, let actual = Self.digest(of: archived, style: sum.style), actual != sum.value {
            throw MunkiError("\(path) failed its archived checksum")
        }
        let content: Data
        switch entry.encoding {
        case "application/octet-stream":
            content = archived
        case "application/x-gzip":
            // despite the name, xar stores zlib streams here
            do {
                content = Data(try zlibDecompress([UInt8](archived), limit: limit))
            } catch {
                throw MunkiError("\(path) is damaged: \(error)")
            }
        case "application/x-bzip2":
            do {
                content = Data(try bunzip2([UInt8](archived), limit: limit))
            } catch {
                throw MunkiError("\(path) is damaged: \(error)")
            }
        case "application/x-lzma", "application/x-xz":
            // xar's "lzma" members are xz streams (liblzma's easy encoder)
            do {
                content = Data(try unxz([UInt8](archived), limit: limit))
            } catch {
                throw MunkiError("\(path) is damaged: \(error)")
            }
        default:
            throw MunkiError("\(path) uses the unsupported encoding \(entry.encoding)")
        }
        if entry.size != 0, content.count != entry.size {
            throw MunkiError("\(path) has the wrong size (\(content.count), expected \(entry.size))")
        }
        if let sum = entry.extractedChecksum, let actual = Self.digest(of: content, style: sum.style), actual != sum.value {
            throw MunkiError("\(path) failed its checksum")
        }
        return content
    }

    /// Hex digest of `data` for the checksum styles xar uses, or nil for a style we cannot compute.
    private static func digest(of data: Data, style: String) -> String? {
        switch style {
        case "sha1": return Insecure.SHA1.hash(data: data).map { String(format: "%02x", $0) }.joined()
        case "sha256": return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        default: return nil
        }
    }
}
