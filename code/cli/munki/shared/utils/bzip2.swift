//
//  bzip2.swift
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

// A dependency-free bzip2 decoder, for bzip2-compressed xar members and the bzip2-compressed chunks of disk images (UDBZ).
//
// swift-corelibs-foundation has no bzip2 binding. This follows the published bzip2 format: a stream is "BZh" and a
// block-size digit, then blocks that are each a Burrows-Wheeler transform, move-to-front and Huffman coded, followed by
// an end-of-stream marker with a combined checksum. Every block's CRC and the stream CRC are verified, the output
// size is capped, and every table is bounds-checked, because the data is untrusted.

struct Bzip2Error: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private let blockMagic: UInt64 = 0x3141_5926_5359
private let endMagic: UInt64 = 0x1772_4538_5090
private let maxGroups = 6
private let maxAlphaSize = 258
private let maxCodeLength = 20
private let groupSize = 50

/// CRC-32 as bzip2 uses it: polynomial 0x04C11DB7, most significant bit first.
private let crcTable: [UInt32] = (0 ..< 256).map { i -> UInt32 in
    var c = UInt32(i) << 24
    for _ in 0 ..< 8 {
        c = (c & 0x8000_0000) != 0 ? (c << 1) ^ 0x04C1_1DB7 : c << 1
    }
    return c
}

private struct BitReader {
    let data: [UInt8]
    var position: Int
    var buffer: UInt64 = 0
    var count = 0

    init(_ data: [UInt8], start: Int) {
        self.data = data
        position = start
    }

    mutating func bits(_ n: Int) throws -> Int {
        // n <= 32
        while count < n {
            guard position < data.count else { throw Bzip2Error("unexpected end of bzip2 data") }
            buffer = (buffer << 8) | UInt64(data[position])
            position += 1
            count += 8
        }
        let value = Int((buffer >> UInt64(count - n)) & ((1 << UInt64(n)) - 1))
        count -= n
        return value
    }

    mutating func bit() throws -> Int { try bits(1) }

    mutating func bits48() throws -> UInt64 {
        let high = UInt64(try bits(24))
        let low = UInt64(try bits(24))
        return high << 24 | low
    }
}

/// Decompresses one bzip2 stream. `limit` caps the size of the result.
func bunzip2(_ input: [UInt8], limit: Int = 1 << 30) throws -> [UInt8] {
    guard input.count >= 4, input[0] == 0x42, input[1] == 0x5A, input[2] == 0x68,
          input[3] >= 0x31, input[3] <= 0x39
    else { throw Bzip2Error("not a bzip2 stream") }
    let blockLimit = Int(input[3] - 0x30) * 100_000
    var reader = BitReader(input, start: 4)
    var output = [UInt8]()
    var combinedCRC: UInt32 = 0
    var tt = [UInt32](repeating: 0, count: blockLimit)

    while true {
        let magic = try reader.bits48()
        if magic == endMagic {
            let stored = UInt32(try reader.bits(32))
            guard stored == combinedCRC else { throw Bzip2Error("bzip2 stream checksum mismatch") }
            return output
        }
        guard magic == blockMagic else { throw Bzip2Error("bad bzip2 block header") }
        let blockCRCStored = UInt32(try reader.bits(32))
        guard try reader.bit() == 0 else { throw Bzip2Error("randomised bzip2 blocks are not supported") }
        let origPtr = try reader.bits(24)

        // symbols in use: a 16-bit map of which 16-symbol ranges are used, then a 16-bit map for each used range
        let used16 = try reader.bits(16)
        var seqToUnseq = [UInt8]()
        for i in 0 ..< 16 where used16 & (0x8000 >> i) != 0 {
            let bitsUsed = try reader.bits(16)
            for j in 0 ..< 16 where bitsUsed & (0x8000 >> j) != 0 {
                seqToUnseq.append(UInt8(i * 16 + j))
            }
        }
        guard !seqToUnseq.isEmpty else { throw Bzip2Error("bzip2 block uses no symbols") }
        let alphaSize = seqToUnseq.count + 2
        let endOfBlock = alphaSize - 1

        let nGroups = try reader.bits(3)
        guard nGroups >= 2, nGroups <= maxGroups else { throw Bzip2Error("bad bzip2 table count") }
        let nSelectors = try reader.bits(15)
        guard nSelectors >= 1 else { throw Bzip2Error("bzip2 block has no selectors") }
        var selectorMTF = [UInt8](repeating: 0, count: nSelectors)
        for i in 0 ..< nSelectors {
            var j = 0
            while try reader.bit() == 1 {
                j += 1
                guard j < nGroups else { throw Bzip2Error("bad bzip2 selector") }
            }
            selectorMTF[i] = UInt8(j)
        }
        var order = [UInt8](0 ..< UInt8(nGroups))
        var selectors = [UInt8](repeating: 0, count: nSelectors)
        for i in 0 ..< nSelectors {
            let j = Int(selectorMTF[i])
            let value = order[j]
            if j > 0 { order.replaceSubrange(1 ... j, with: order[0 ..< j]) }
            order[0] = value
            selectors[i] = value
        }

        // Huffman tables: code lengths are delta coded
        var huffLimit = [[Int]](repeating: [Int](repeating: 0, count: maxCodeLength + 2), count: nGroups)
        var huffBase = [[Int]](repeating: [Int](repeating: 0, count: maxCodeLength + 2), count: nGroups)
        var huffPerm = [[Int]](repeating: [Int](repeating: 0, count: maxAlphaSize), count: nGroups)
        var minLen = [Int](repeating: 0, count: nGroups)
        var maxLen = [Int](repeating: 0, count: nGroups)
        for t in 0 ..< nGroups {
            var lengths = [Int](repeating: 0, count: alphaSize)
            var current = try reader.bits(5)
            for i in 0 ..< alphaSize {
                while true {
                    guard current >= 1, current <= maxCodeLength else { throw Bzip2Error("bad bzip2 code length") }
                    if try reader.bit() == 0 { break }
                    current += try reader.bit() == 0 ? 1 : -1
                }
                lengths[i] = current
            }
            let minL = lengths.min() ?? 1
            let maxL = lengths.max() ?? 1
            minLen[t] = minL
            maxLen[t] = maxL
            var pp = 0
            for len in minL ... maxL {
                for i in 0 ..< alphaSize where lengths[i] == len {
                    huffPerm[t][pp] = i
                    pp += 1
                }
            }
            var count = [Int](repeating: 0, count: maxCodeLength + 2)
            for len in lengths { count[len] += 1 }
            var code = 0
            var index = 0
            for len in minL ... maxL {
                huffBase[t][len] = code - index   // perm index = code - base
                code += count[len]
                index += count[len]
                huffLimit[t][len] = code - 1
                code <<= 1
            }
        }

        // decode the MTF/RLE2 symbols into tt (as bytes for now)
        var mtf = [UInt8](0 ... 255)
        var unzftab = [Int](repeating: 0, count: 256)
        var nblock = 0
        var runLength = 0
        var runBit = 1
        var groupIndex = 0
        var groupPos = 0
        var table = 0
        while true {
            if groupPos == 0 {
                guard groupIndex < nSelectors else { throw Bzip2Error("bzip2 block ran out of selectors") }
                table = Int(selectors[groupIndex])
                groupIndex += 1
                groupPos = groupSize
            }
            groupPos -= 1
            var len = minLen[table]
            var code = try reader.bits(len)
            while code > huffLimit[table][len] {
                len += 1
                guard len <= maxLen[table] else { throw Bzip2Error("bad bzip2 Huffman code") }
                code = code << 1 | (try reader.bit())
            }
            let permIndex = code - huffBase[table][len]
            guard permIndex >= 0, permIndex < alphaSize else { throw Bzip2Error("bad bzip2 Huffman code") }
            let symbol = huffPerm[table][permIndex]

            if symbol <= 1 { // RUNA / RUNB: a run of the front MTF symbol, length in bijective base 2
                runLength += runBit << symbol
                runBit <<= 1
                guard runLength <= blockLimit else { throw Bzip2Error("bzip2 run is too long") }
                continue
            }
            if runLength > 0 {
                let byte = seqToUnseq[Int(mtf[0])]
                guard nblock + runLength <= blockLimit else { throw Bzip2Error("bzip2 block overflows") }
                unzftab[Int(byte)] += runLength
                for _ in 0 ..< runLength {
                    tt[nblock] = UInt32(byte)
                    nblock += 1
                }
                runLength = 0
                runBit = 1
            }
            if symbol == endOfBlock { break }
            let position = symbol - 1
            guard position < seqToUnseq.count else { throw Bzip2Error("bad bzip2 MTF index") }
            let value = mtf[position]
            if position > 0 { mtf.replaceSubrange(1 ... position, with: mtf[0 ..< position]) }
            mtf[0] = value
            let byte = seqToUnseq[Int(value)]
            guard nblock < blockLimit else { throw Bzip2Error("bzip2 block overflows") }
            unzftab[Int(byte)] += 1
            tt[nblock] = UInt32(byte)
            nblock += 1
        }
        guard origPtr < nblock else { throw Bzip2Error("bad bzip2 origin pointer") }

        // inverse Burrows-Wheeler transform
        var cftab = [Int](repeating: 0, count: 257)
        for i in 0 ..< 256 { cftab[i + 1] = cftab[i] + unzftab[i] }
        for i in 0 ..< nblock {
            let byte = Int(tt[i] & 0xFF)
            tt[cftab[byte]] |= UInt32(i) << 8
            cftab[byte] += 1
        }

        // walk the chain, undoing the initial run-length encoding (4 equal bytes are followed by a repeat count)
        var tPos = Int(tt[origPtr] >> 8)
        var blockCRC: UInt32 = 0xFFFF_FFFF
        var previous = -1
        var repeatCount = 0
        var produced = 0
        func emit(_ byte: UInt8) throws {
            guard output.count < limit else { throw Bzip2Error("decompressed data exceeds the size limit") }
            output.append(byte)
            blockCRC = (blockCRC << 8) ^ crcTable[Int((blockCRC >> 24) ^ UInt32(byte))]
        }
        while produced < nblock {
            let entry = tt[tPos]
            let byte = UInt8(entry & 0xFF)
            tPos = Int(entry >> 8)
            produced += 1
            if repeatCount == 4 {
                for _ in 0 ..< Int(byte) { try emit(UInt8(previous)) }
                repeatCount = 0
                previous = -1
                continue
            }
            if Int(byte) == previous {
                repeatCount += 1
            } else {
                repeatCount = 1
                previous = Int(byte)
            }
            try emit(byte)
        }
        blockCRC = ~blockCRC
        guard blockCRC == blockCRCStored else { throw Bzip2Error("bzip2 block checksum mismatch") }
        combinedCRC = (combinedCRC << 1 | combinedCRC >> 31) ^ blockCRC
        // each block starts on a bit boundary, not a byte boundary; the reader carries on from here
    }
}
