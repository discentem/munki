//
//  hfsplus.swift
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

import Foundation

/// A read-only HFS+/HFSX reader that extracts (part of) a volume into a directory.
///
/// Used where hdiutil is not available. Supported: the catalog and extents-overflow B-trees, hard links, symlinks,
/// permissions and modification times. Not supported, and reported or skipped rather than guessed at: HFS+
/// transparent compression (decmpfs), resource forks, extended attributes, and journal replay. The volume is
/// untrusted: every offset and size is range-checked.
final class HFSPlusVolume {
    private static let rootFolderID: UInt32 = 2
    private static let epochDelta: Int64 = 2_082_844_800
    private static let maxTreeNodes = 50_000_000

    private struct Extent { let start: Int; let count: Int }

    /// A fork: a file's data, as a list of runs of allocation blocks.
    private final class Fork {
        unowned let volume: HFSPlusVolume
        let logical: Int
        let extents: [Extent]
        private var starts = [Int]() // first block of each extent within the fork

        init(volume: HFSPlusVolume, logical: Int, extents: [Extent]) {
            self.volume = volume
            self.logical = logical
            self.extents = extents
            var total = 0
            for e in extents {
                starts.append(total)
                total += e.count
            }
        }

        func read(_ offset: Int, _ count: Int) throws -> [UInt8] {
            let blockSize = volume.blockSize
            var position = offset
            var remaining = max(0, min(count, logical - offset))
            var out = [UInt8]()
            out.reserveCapacity(remaining)
            while remaining > 0 {
                let block = position / blockSize
                var low = 0
                var high = starts.count
                while low < high {
                    let mid = (low + high) / 2
                    if starts[mid] <= block { low = mid + 1 } else { high = mid }
                }
                let i = low - 1
                guard i >= 0 else { throw DiskImageError("fork read beyond its extents") }
                let extent = extents[i]
                let within = position - starts[i] * blockSize
                let available = extent.count * blockSize - within
                guard available > 0 else { throw DiskImageError("fork read beyond its extents") }
                let take = min(available, remaining)
                let (base, overflow) = (extent.start * blockSize).addingReportingOverflow(within)
                guard !overflow else { throw DiskImageError("bad extent") }
                out.append(contentsOf: try volume.partition.read(base, take))
                position += take
                remaining -= take
            }
            return out
        }
    }

    /// A B-tree stored in a fork.
    private struct BTree {
        let fork: Fork
        let nodeSize: Int
        let firstLeaf: Int

        init(_ fork: Fork) throws {
            self.fork = fork
            let header = try fork.read(0, 512)
            guard header.count >= 40 else { throw DiskImageError("bad B-tree header") }
            nodeSize = Int(be16(header, 32))
            firstLeaf = Int(be32(header, 24))
            guard nodeSize >= 512, nodeSize <= 65536, nodeSize & (nodeSize - 1) == 0 else {
                throw DiskImageError("bad B-tree node size")
            }
        }

        /// Calls `body(key, record)` for every leaf record in order. `key` excludes the 2-byte key length.
        func forEachLeafRecord(_ body: (_ key: ArraySlice<UInt8>, _ record: ArraySlice<UInt8>) throws -> Void) throws {
            var node = firstLeaf
            var visited = 0
            let maxNodes = fork.logical / nodeSize + 1
            while node != 0 {
                visited += 1
                guard visited <= maxNodes, visited <= HFSPlusVolume.maxTreeNodes else { throw DiskImageError("B-tree leaf chain loops") }
                let data = try fork.read(node * nodeSize, nodeSize)
                guard data.count == nodeSize else { throw DiskImageError("short B-tree node") }
                let next = Int(be32(data, 0))
                guard data[8] == 0xFF else { throw DiskImageError("B-tree leaf chain is corrupt") } // kind -1
                let count = Int(be16(data, 10))
                guard count * 2 + 14 <= nodeSize else { throw DiskImageError("bad B-tree record count") }
                let offsets = (0 ..< count).map { Int(be16(data, nodeSize - 2 * ($0 + 1))) }
                let freeSpace = Int(be16(data, nodeSize - 2 * (count + 1)))
                for offset in offsets {
                    guard offset >= 14, offset + 2 <= nodeSize else { throw DiskImageError("bad B-tree record offset") }
                    let keyLength = Int(be16(data, offset))
                    var recordStart = offset + 2 + keyLength
                    guard recordStart <= nodeSize else { throw DiskImageError("bad B-tree key length") }
                    recordStart += recordStart % 2 // keys are padded to an even length
                    let end = offsets.filter { $0 > offset }.min() ?? freeSpace
                    guard recordStart <= end, end <= nodeSize else { throw DiskImageError("bad B-tree record") }
                    try body(data[(offset + 2) ..< (offset + 2 + keyLength)], data[recordStart ..< end])
                }
                node = next
            }
        }
    }

    fileprivate let partition: UdifPartition
    private let blockSize: Int
    private var extentsFork: (logical: Int, extents: [Extent], totalBlocks: Int)
    private var catalog: BTree!
    private var overflow: [UInt64: [(start: Int, extent: Extent)]]?
    private var children: [UInt32: [(name: String, record: [UInt8])]]?
    private var inodes: [Int: [UInt8]] = [:]
    private var written = Set<String>()

    init(partition: UdifPartition) throws {
        self.partition = partition
        let header = try partition.read(1024, 512)
        guard header.count == 512, header[0] == 0x48, header[1] == 0x2B || header[1] == 0x58 else { // "H+" or "HX"
            throw DiskImageError("not an HFS+ volume")
        }
        blockSize = Int(be32(header, 40))
        guard blockSize >= 512, blockSize <= 1 << 26, blockSize & (blockSize - 1) == 0 else { throw DiskImageError("bad HFS+ block size") }
        extentsFork = HFSPlusVolume.parseFork(header, 192)
        let cat = HFSPlusVolume.parseFork(header, 272)
        var catExtents = cat.extents
        if catExtents.reduce(0, { $0 + $1.count }) < cat.totalBlocks {
            catExtents = try fullExtents(fileID: 4, resource: false, first: catExtents, totalBlocks: cat.totalBlocks)
        }
        catalog = try BTree(Fork(volume: self, logical: cat.logical, extents: catExtents))
    }

    private static func parseFork(_ b: [UInt8], _ at: Int) -> (logical: Int, extents: [Extent], totalBlocks: Int) {
        let logical = Int(clamping: be64(b, at))
        let total = Int(be32(b, at + 12))
        var extents = [Extent]()
        for i in 0 ..< 8 {
            let start = Int(be32(b, at + 16 + 8 * i))
            let count = Int(be32(b, at + 20 + 8 * i))
            if count != 0 { extents.append(Extent(start: start, count: count)) }
        }
        return (logical, extents, total)
    }

    // MARK: extents overflow

    private func loadOverflow() throws {
        guard overflow == nil else { return }
        var table: [UInt64: [(start: Int, extent: Extent)]] = [:]
        if !extentsFork.extents.isEmpty {
            let tree = try BTree(Fork(volume: self, logical: extentsFork.logical, extents: extentsFork.extents))
            try tree.forEachLeafRecord { key, record in
                guard key.count >= 10, record.count >= 64 else { return }
                let k = Array(key)
                let forkType = k[0]
                let fileID = be32(k, 2)
                var start = Int(be32(k, 6))
                let r = Array(record)
                // the key's start block belongs to the FIRST extent of the record; each later one follows on
                for i in 0 ..< 8 {
                    let first = Int(be32(r, 8 * i))
                    let count = Int(be32(r, 8 * i + 4))
                    if count == 0 { break }
                    table[UInt64(fileID) << 8 | UInt64(forkType), default: []].append((start, Extent(start: first, count: count)))
                    start += count
                }
            }
        }
        overflow = table
    }

    private func fullExtents(fileID: UInt32, resource: Bool, first: [Extent], totalBlocks: Int) throws -> [Extent] {
        try loadOverflow()
        var extents = first
        var have = first.reduce(0) { $0 + $1.count }
        let key = UInt64(fileID) << 8 | (resource ? 0xFF : 0)
        for (start, extent) in (overflow?[key] ?? []).sorted(by: { $0.start < $1.start }) where start == have {
            extents.append(extent)
            have += extent.count
        }
        guard have >= totalBlocks else { throw DiskImageError("fork extents incomplete (overflow record missing)") }
        return extents
    }

    private func dataFork(fileID: UInt32, _ record: ArraySlice<UInt8>) throws -> Fork {
        let parsed = HFSPlusVolume.parseFork(Array(record), 0)
        var extents = parsed.extents
        if extents.reduce(0, { $0 + $1.count }) < parsed.totalBlocks {
            extents = try fullExtents(fileID: fileID, resource: false, first: extents, totalBlocks: parsed.totalBlocks)
        }
        return Fork(volume: self, logical: parsed.logical, extents: extents)
    }

    // MARK: catalog

    private func prepare() throws {
        guard children == nil else { return }
        var kids: [UInt32: [(name: String, record: [UInt8])]] = [:]
        try catalog.forEachLeafRecord { key, record in
            let k = Array(key)
            guard k.count >= 6, record.count >= 2 else { return }
            let parent = be32(k, 0)
            let nameLength = Int(be16(k, 4))
            guard 6 + nameLength * 2 <= k.count else { return }
            let units = (0 ..< nameLength).map { be16(k, 6 + 2 * $0) }
            let name = String(decoding: units, as: UTF16.self)
            let r = Array(record)
            let type = Int16(bitPattern: be16(r, 0))
            if type == 1 || type == 2 {
                kids[parent, default: []].append((name, r))
            }
        }
        children = kids
        var privateID: UInt32?
        for (name, record) in kids[HFSPlusVolume.rootFolderID] ?? [] where name.hasPrefix("\0\0\0\0HFS+ Private") && record.count >= 12 {
            privateID = be32(record, 8)
        }
        if let privateID {
            for (name, record) in kids[privateID] ?? [] where name.hasPrefix("iNode") && Int16(bitPattern: be16(record, 0)) == 2 {
                if let n = Int(name.dropFirst(5)) { inodes[n] = record }
            }
        }
    }

    // MARK: pattern matching

    /// Path patterns: components separated by "/", matched case-insensitively against each path component with
    /// `*` and `?` wildcards. A pattern containing "**" or ".." means "everything".
    static func compile(_ only: [String]?) -> [[String]]? {
        guard let only else { return nil }
        var patterns = [[String]]()
        for p in only {
            let comps = p.replacingOccurrences(of: "\\", with: "/").split(separator: "/", omittingEmptySubsequences: true)
                .map { String($0).lowercased() }.filter { $0 != "." }
            if comps.isEmpty || comps.contains("**") || comps.contains("..") { return nil }
            patterns.append(comps)
        }
        return patterns.isEmpty ? nil : patterns
    }

    private static func glob(_ pattern: [Character], _ text: [Character]) -> Bool {
        var p = 0, t = 0
        var star = -1, mark = 0
        while t < text.count {
            if p < pattern.count, pattern[p] == "*" {
                star = p
                mark = t
                p += 1
            } else if p < pattern.count, pattern[p] == "?" || pattern[p] == text[t] {
                p += 1
                t += 1
            } else if star >= 0 {
                p = star + 1
                mark += 1
                t = mark
            } else {
                return false
            }
        }
        while p < pattern.count, pattern[p] == "*" { p += 1 }
        return p == pattern.count
    }

    private enum Match { case skip, ancestor, include }

    private static func status(_ patterns: [[String]], _ comps: [String]) -> Match {
        var best = Match.skip
        for p in patterns {
            let k = min(comps.count, p.count)
            if (0 ..< k).allSatisfy({ glob(Array(p[$0]), Array(comps[$0])) }) {
                if comps.count >= p.count { return .include }
                best = .ancestor
            }
        }
        return best
    }

    // MARK: extraction

    /// Extracts the volume, or only the paths matching `only`, into `dest`. Safe to call again with more patterns:
    /// files already written are not rewritten. Returns the number of items written by this call.
    @discardableResult
    func extract(to dest: String, only: [String]? = nil) throws -> Int {
        let fm = FileManager.default
        try fm.createDirectory(atPath: dest, withIntermediateDirectories: true)
        try prepare()
        let patterns = HFSPlusVolume.compile(only)
        var count = 0
        var directories = [(path: String, mode: Int)]()
        let kids = children ?? [:]

        func isSymlink(_ path: String) -> Bool {
            var st = stat()
            return lstat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK
        }
        func exists(_ path: String) -> Bool {
            var st = stat()
            return lstat(path, &st) == 0
        }

        func walk(_ folder: UInt32, _ path: String, _ comps: [String], _ includeAll: Bool) throws {
            for (name, record) in kids[folder] ?? [] {
                if folder == HFSPlusVolume.rootFolderID, name.hasPrefix("\0\0\0\0HFS+ Private") || name == ".journal"
                    || name == ".journal_info_block" || name == ".HFS+ Private Directory Data\r"
                { continue }
                let safe = name.replacingOccurrences(of: "/", with: ":")
                guard !safe.isEmpty, safe != ".", safe != "..", !safe.contains("\0") else {
                    throw DiskImageError("illegal file name \(name.debugDescription)")
                }
                let child = comps + [safe.lowercased()]
                let match = (includeAll || patterns == nil) ? Match.include : HFSPlusVolume.status(patterns!, child)
                if match == .skip { continue }
                let out = (path as NSString).appendingPathComponent(safe)
                guard record.count >= 168 || Int16(bitPattern: be16(record, 0)) == 1, record.count >= 48 else {
                    throw DiskImageError("short catalog record")
                }
                let type = Int16(bitPattern: be16(record, 0))
                let mode = Int(be16(record, 42))
                let ownerFlags = record[41]
                if type == 1 {
                    if exists(out) && isSymlink(out) { throw DiskImageError("refusing to write through a symlink") }
                    try fm.createDirectory(atPath: out, withIntermediateDirectories: true)
                    directories.append((out, mode & 0o777))
                    count += 1
                    try walk(be32(record, 8), out, child, match == .include)
                    continue
                }
                if match != .include || written.contains(out) { continue }
                var source = record
                var fileID = be32(record, 8)
                var sourceMode = mode
                var flags = ownerFlags
                if record[48 ..< 52].elementsEqual(Array("hlnk".utf8)), record[52 ..< 56].elementsEqual(Array("hfs+".utf8)) {
                    let inode = Int(be32(record, 44))
                    guard let target = inodes[inode] else { throw DiskImageError("hard link target iNode\(inode) is missing") }
                    source = target
                    fileID = be32(target, 8)
                    sourceMode = Int(be16(target, 42))
                    flags = target[41]
                }
                guard source.count >= 168 else { throw DiskImageError("short catalog record") }
                if flags & 0x20 != 0 { // UF_COMPRESSED
                    throw DiskImageError("\(name.debugDescription) uses HFS+ transparent compression (decmpfs), which is not supported")
                }
                let fork = try dataFork(fileID: fileID, source[88 ..< 168])
                if exists(out) { try fm.removeItem(atPath: out) }
                if isSymlink((out as NSString).deletingLastPathComponent) { throw DiskImageError("refusing to write through a symlink") }
                switch sourceMode & 0o170000 {
                case 0o120000:
                    let target = String(decoding: try fork.read(0, fork.logical), as: UTF8.self)
                    try fm.createSymbolicLink(atPath: out, withDestinationPath: target)
                case 0o100000, 0:
                    guard fm.createFile(atPath: out, contents: nil) else { throw DiskImageError("cannot create \(safe)") }
                    let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: out))
                    var offset = 0
                    while offset < fork.logical {
                        let chunk = try fork.read(offset, 4 << 20)
                        guard !chunk.isEmpty else { throw DiskImageError("short read in \(safe)") }
                        try handle.write(contentsOf: Data(chunk))
                        offset += chunk.count
                    }
                    try handle.close()
                    var attributes: [FileAttributeKey: Any] = [.posixPermissions: (sourceMode & 0o777) != 0 ? sourceMode & 0o777 : 0o644]
                    let modified = Int64(be32(source, 16)) - HFSPlusVolume.epochDelta
                    if modified > 0 { attributes[.modificationDate] = Date(timeIntervalSince1970: TimeInterval(modified)) }
                    try fm.setAttributes(attributes, ofItemAtPath: out)
                default:
                    continue // devices, FIFOs and sockets are not extracted
                }
                written.insert(out)
                count += 1
            }
        }

        try walk(HFSPlusVolume.rootFolderID, dest, [], false)
        for (path, mode) in directories.reversed() {
            try fm.setAttributes([.posixPermissions: mode | 0o700], ofItemAtPath: path)
        }
        return count
    }
}

// MARK: big-endian helpers

private func be16(_ b: [UInt8], _ at: Int) -> UInt16 { UInt16(b[at]) << 8 | UInt16(b[at + 1]) }
private func be32(_ b: [UInt8], _ at: Int) -> UInt32 { (0 ..< 4).reduce(0) { $0 << 8 | UInt32(b[at + $1]) } }
private func be64(_ b: [UInt8], _ at: Int) -> UInt64 { (0 ..< 8).reduce(0) { $0 << 8 | UInt64(b[at + $1]) } }
