//
//  udif.swift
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

/// A random-access reader for Apple UDIF disk images (.dmg), without hdiutil.
///
/// A UDIF image ends with a 512-byte "koly" trailer that locates an XML property list. The list holds one "blkx"
/// table per partition, and each table maps runs of 512-byte sectors to chunks of the file stored raw, as zeros, or
/// compressed. zlib, bzip2 and LZMA (xz) chunks are supported; ADC and LZFSE chunks are reported as unsupported
/// rather than skipped. The file is untrusted: all offsets, counts and sizes are range-checked.
struct DiskImageError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

let udifSectorSize = 512

private enum ChunkType: UInt32 {
    case zero = 0
    case raw = 1
    case ignore = 2
    case adc = 0x8000_0004
    case zlib = 0x8000_0005
    case bzip2 = 0x8000_0006
    case lzfse = 0x8000_0007
    case lzma = 0x8000_0008
    case comment = 0x7FFF_FFFE
    case terminator = 0xFFFF_FFFF
}

private struct Chunk {
    let type: ChunkType
    let sector: Int // first sector, relative to the partition
    let sectorCount: Int
    let offset: Int // in the file's data fork
    let length: Int
}

/// One partition of a disk image, readable at byte granularity.
final class UdifPartition {
    let name: String
    let size: Int
    private unowned let image: UdifImage
    private let dataOffset: Int
    private let chunks: [Chunk]
    private var cache: [Int: [UInt8]] = [:]
    private var cacheOrder: [Int] = []
    private static let cacheLimit = 24
    fileprivate static let maxChunk = 256 << 20

    fileprivate init(image: UdifImage, name: String, sectorCount: Int, dataOffset: Int, chunks: [Chunk]) {
        self.image = image
        self.name = name
        size = sectorCount * udifSectorSize
        self.dataOffset = dataOffset
        self.chunks = chunks
    }

    private func decompressed(_ index: Int) throws -> [UInt8] {
        if let hit = cache[index] {
            return hit
        }
        let chunk = chunks[index]
        let want = chunk.sectorCount * udifSectorSize
        var data: [UInt8]
        switch chunk.type {
        case .zero, .ignore:
            throw DiskImageError("internal error: zero chunks are not decompressed")
        default:
            let (start, overflow) = dataOffset.addingReportingOverflow(chunk.offset)
            guard !overflow else { throw DiskImageError("bad chunk offset") }
            let raw = try image.readFile(at: start, count: chunk.length)
            switch chunk.type {
            case .raw:
                data = raw
            case .zlib:
                do { data = try zlibDecompress(raw, limit: want) } catch { throw DiskImageError("corrupt zlib chunk: \(error)") }
            case .bzip2:
                do { data = try bunzip2(raw, limit: want) } catch { throw DiskImageError("corrupt bzip2 chunk: \(error)") }
            case .lzma:
                do { data = try unxz(raw, limit: want) } catch { throw DiskImageError("corrupt LZMA chunk: \(error)") }
            case .lzfse:
                throw DiskImageError("this disk image uses LZFSE compression, which is not supported")
            case .adc:
                throw DiskImageError("this disk image uses ADC compression (UDCO), which is not supported")
            default:
                throw DiskImageError("unexpected chunk type")
            }
        }
        guard data.count == want else { throw DiskImageError("a decompressed chunk has the wrong size") }
        cache[index] = data
        cacheOrder.append(index)
        if cacheOrder.count > Self.cacheLimit {
            cache[cacheOrder.removeFirst()] = nil
        }
        return data
    }

    /// Reads up to `count` bytes at `offset` (clipped at the end of the partition). Gaps between chunks read as zeros.
    func read(_ offset: Int, _ count: Int) throws -> [UInt8] {
        guard offset >= 0, count >= 0 else { throw DiskImageError("bad read") }
        let end = min(offset + count, size)
        var out = [UInt8]()
        out.reserveCapacity(max(0, end - offset))
        var position = offset
        while position < end {
            let sector = position / udifSectorSize
            // binary search for the last chunk starting at or before this sector
            var low = 0
            var high = chunks.count
            while low < high {
                let mid = (low + high) / 2
                if chunks[mid].sector <= sector { low = mid + 1 } else { high = mid }
            }
            let index = low - 1
            guard index >= 0 else { throw DiskImageError("read before the first chunk") }
            let chunk = chunks[index]
            if sector >= chunk.sector + chunk.sectorCount {
                let next = index + 1 < chunks.count ? chunks[index + 1].sector * udifSectorSize : end
                let take = min(next, end) - position
                out.append(contentsOf: [UInt8](repeating: 0, count: take))
                position += take
                continue
            }
            if chunk.type == .zero || chunk.type == .ignore {
                // never materialise a zero-filled run: it can be gigabytes long
                let chunkEnd = (chunk.sector + chunk.sectorCount) * udifSectorSize
                let take = min(chunkEnd, end) - position
                out.append(contentsOf: [UInt8](repeating: 0, count: take))
                position += take
                continue
            }
            let data = try decompressed(index)
            let relative = position - chunk.sector * udifSectorSize
            let take = min(data.count - relative, end - position)
            out.append(contentsOf: data[relative ..< relative + take])
            position += take
        }
        return out
    }
}

final class UdifImage {
    private let handle: FileHandle
    private let fileSize: Int
    private(set) var partitions: [UdifPartition] = []

    init(path: String) throws {
        guard let handle = FileHandle(forReadingAtPath: path) else { throw DiskImageError("Cannot open \(path)") }
        self.handle = handle
        let end = try handle.seekToEnd()
        guard end >= 512, end < UInt64(Int.max) else { throw DiskImageError("file too small for a disk image") }
        fileSize = Int(end)
        let trailer = try readFile(at: fileSize - 512, count: 512)
        guard trailer[0 ..< 4].elementsEqual([0x6B, 0x6F, 0x6C, 0x79]) else { // "koly"
            throw DiskImageError("no UDIF trailer ('koly'): not a compressed disk image")
        }
        func be64(_ b: [UInt8], _ at: Int) -> UInt64 { (0 ..< 8).reduce(0) { $0 << 8 | UInt64(b[at + $1]) } }
        func be32(_ b: [UInt8], _ at: Int) -> UInt32 { (0 ..< 4).reduce(0) { $0 << 8 | UInt32(b[at + $1]) } }
        let xmlOffset = be64(trailer, 216)
        let xmlLength = be64(trailer, 224)
        guard xmlLength > 0, xmlLength <= 64 << 20, xmlOffset <= UInt64(fileSize), xmlLength <= UInt64(fileSize) - xmlOffset else {
            throw DiskImageError("bad property list location in the UDIF trailer")
        }
        let plistData = try readFile(at: Int(xmlOffset), count: Int(xmlLength))
        guard let plist = try? PropertyListSerialization.propertyList(from: Data(plistData), options: [], format: nil) as? [String: Any],
              let resourceFork = plist["resource-fork"] as? [String: Any],
              let blkx = resourceFork["blkx"] as? [[String: Any]]
        else { throw DiskImageError("bad UDIF property list") }

        let dataForkEnd = fileSize
        for entry in blkx {
            guard let table = entry["Data"] as? Data, table.count >= 204, table.prefix(4).elementsEqual([0x6D, 0x69, 0x73, 0x68]) else { // "mish"
                throw DiskImageError("bad blkx table")
            }
            let t = [UInt8](table)
            let sectorCount = be64(t, 16)
            let dataOffset = be64(t, 24)
            let chunkCount = Int(be32(t, 200))
            guard sectorCount < UInt64(1) << 40, dataOffset <= UInt64(dataForkEnd), chunkCount <= (t.count - 204) / 40 else {
                throw DiskImageError("bad blkx table")
            }
            var chunks = [Chunk]()
            chunks.reserveCapacity(chunkCount)
            var previousEnd = 0
            for i in 0 ..< chunkCount {
                let at = 204 + 40 * i
                let rawType = be32(t, at)
                guard let type = ChunkType(rawValue: rawType) else { throw DiskImageError("unknown disk image chunk type \(String(rawType, radix: 16))") }
                if type == .terminator { break }
                if type == .comment { continue }
                let sector = be64(t, at + 8)
                let count = be64(t, at + 16)
                let offset = be64(t, at + 24)
                let length = be64(t, at + 32)
                guard sector <= sectorCount, count <= sectorCount - sector, Int(sector) >= previousEnd else {
                    throw DiskImageError("disk image chunks are out of order or outside the partition")
                }
                if type != .zero, type != .ignore {
                    // data is stored and will be decompressed into memory: bound what one chunk may claim
                    guard count * UInt64(udifSectorSize) <= UInt64(UdifPartition.maxChunk), offset <= UInt64(dataForkEnd),
                          length <= UInt64(dataForkEnd) - offset, dataOffset + offset + length <= UInt64(dataForkEnd)
                    else { throw DiskImageError("a disk image chunk lies outside the file or is too large") }
                }
                chunks.append(Chunk(type: type, sector: Int(sector), sectorCount: Int(count), offset: Int(offset), length: Int(length)))
                previousEnd = Int(sector + count)
            }
            partitions.append(UdifPartition(image: self, name: entry["Name"] as? String ?? "", sectorCount: Int(sectorCount),
                                            dataOffset: Int(dataOffset), chunks: chunks))
        }
    }

    deinit {
        try? handle.close()
    }

    fileprivate func readFile(at offset: Int, count: Int) throws -> [UInt8] {
        guard offset >= 0, count >= 0, count <= fileSize - offset else { throw DiskImageError("truncated disk image") }
        try handle.seek(toOffset: UInt64(offset))
        guard let data = try handle.read(upToCount: count), data.count == count else { throw DiskImageError("truncated disk image") }
        return [UInt8](data)
    }
}
