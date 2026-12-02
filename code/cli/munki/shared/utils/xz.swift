//
//  xz.swift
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

// A dependency-free decoder for xz streams whose blocks use the LZMA2 filter, which is what xar's lzma-encoded
// members and the LZMA-compressed chunks of disk images (ULMO) contain.
//
// swift-corelibs-foundation has no LZMA binding. This follows the xz file format specification and the LZMA algorithm
// as described in the LZMA SDK. The input is untrusted: every distance, length and size is checked, the output is
// capped, and the block checks (CRC32, CRC64) and the stream index are verified.

struct XZError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

// MARK: checksums

private let crc32Table: [UInt32] = (0 ..< 256).map { i -> UInt32 in
    var c = UInt32(i)
    for _ in 0 ..< 8 { c = (c & 1) != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
    return c
}

private let crc64Table: [UInt64] = (0 ..< 256).map { i -> UInt64 in
    var c = UInt64(i)
    for _ in 0 ..< 8 { c = (c & 1) != 0 ? 0xC96C_5795_D787_0F42 ^ (c >> 1) : c >> 1 }
    return c
}

private func crc32(_ data: ArraySlice<UInt8>) -> UInt32 {
    var c: UInt32 = 0xFFFF_FFFF
    for b in data { c = crc32Table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
    return ~c
}

private func crc64(_ data: ArraySlice<UInt8>) -> UInt64 {
    var c: UInt64 = 0xFFFF_FFFF_FFFF_FFFF
    for b in data { c = crc64Table[Int((c ^ UInt64(b)) & 0xFF)] ^ (c >> 8) }
    return ~c
}

// MARK: LZMA

private struct RangeDecoder {
    let input: [UInt8]
    var position: Int
    let end: Int
    var range: UInt32 = 0xFFFF_FFFF
    var code: UInt32 = 0

    init(_ input: [UInt8], start: Int, end: Int) throws {
        self.input = input
        position = start
        self.end = end
        guard end - start >= 5, input[start] == 0 else { throw XZError("bad LZMA range coder start") }
        for i in 1 ... 4 { code = code << 8 | UInt32(input[start + i]) }
        position = start + 5
        guard code != range else { throw XZError("bad LZMA range coder start") }
    }

    @inline(__always)
    mutating func normalize() throws {
        if range < (1 << 24) {
            guard position < end else { throw XZError("LZMA data ended early") }
            range <<= 8
            code = code << 8 | UInt32(input[position])
            position += 1
        }
    }

    @inline(__always)
    mutating func bit(_ probs: inout [UInt16], _ index: Int) throws -> Int {
        let p = UInt32(probs[index])
        let bound = (range >> 11) &* p
        let result: Int
        if code < bound {
            range = bound
            probs[index] = UInt16(p + ((2048 - p) >> 5))
            result = 0
        } else {
            range &-= bound
            code &-= bound
            probs[index] = UInt16(p - (p >> 5))
            result = 1
        }
        try normalize()
        return result
    }

    mutating func direct(_ count: Int) throws -> UInt32 {
        var result: UInt32 = 0
        for _ in 0 ..< count {
            range >>= 1
            code &-= range
            let t = 0 &- (code >> 31)
            code &+= range & t
            guard code != range else { throw XZError("corrupt LZMA data") }
            try normalize()
            result = (result << 1) &+ (t &+ 1)
        }
        return result
    }

    mutating func tree(_ probs: inout [UInt16], _ base: Int, _ bits: Int) throws -> Int {
        var m = 1
        for _ in 0 ..< bits { m = (m << 1) + (try bit(&probs, base + m)) }
        return m - (1 << bits)
    }

    mutating func reverseTree(_ probs: inout [UInt16], _ base: Int, _ bits: Int) throws -> Int {
        var m = 1
        var symbol = 0
        for i in 0 ..< bits {
            let b = try bit(&probs, base + m)
            m = (m << 1) + b
            symbol |= b << i
        }
        return symbol
    }
}

/// The state of an LZMA decoder that persists across LZMA2 chunks.
private struct LZMA {
    // layout of the probability array
    static let isMatchOffset = 0 // 12 << 4
    static let isRepOffset = isMatchOffset + (12 << 4)
    static let isRepG0Offset = isRepOffset + 12
    static let isRepG1Offset = isRepG0Offset + 12
    static let isRepG2Offset = isRepG1Offset + 12
    static let isRep0LongOffset = isRepG2Offset + 12 // 12 << 4
    static let posSlotOffset = isRep0LongOffset + (12 << 4) // 4 << 6
    static let posSpecialOffset = posSlotOffset + (4 << 6) // 115
    static let alignOffset = posSpecialOffset + 115 // 16
    static let lenOffset = alignOffset + 16 // 514 each
    static let repLenOffset = lenOffset + 514
    static let literalOffset = repLenOffset + 514

    var lc = 0, lp = 0, pb = 0
    var probs = [UInt16]()
    var state = 0
    var rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0

    mutating func setProperties(_ byte: UInt8) throws {
        guard byte < 9 * 5 * 5 else { throw XZError("bad LZMA properties") }
        let d = Int(byte)
        lc = d % 9
        lp = (d / 9) % 5
        pb = d / 45
        guard lc + lp <= 4 else { throw XZError("unsupported LZMA2 properties") }
    }

    mutating func resetState() {
        probs = [UInt16](repeating: 1024, count: LZMA.literalOffset + (0x300 << (lc + lp)))
        state = 0
        rep0 = 0; rep1 = 0; rep2 = 0; rep3 = 0
    }

    /// Decodes a match length: 2 + the value read from `base`'s length coder.
    private func lenBase(_ base: Int) -> (choice: Int, choice2: Int, low: Int, mid: Int, high: Int) {
        return (base, base + 1, base + 2, base + 2 + 128, base + 2 + 256)
    }

    mutating func decodeLength(_ rc: inout RangeDecoder, base: Int, posState: Int) throws -> Int {
        let l = lenBase(base)
        if try rc.bit(&probs, l.choice) == 0 {
            return try rc.tree(&probs, l.low + (posState << 3), 3)
        }
        if try rc.bit(&probs, l.choice2) == 0 {
            return 8 + (try rc.tree(&probs, l.mid + (posState << 3), 3))
        }
        return 16 + (try rc.tree(&probs, l.high, 8))
    }

    /// Decodes one chunk's worth of symbols, appending `unpacked` bytes to `out`. `dictStart` is where the current
    /// dictionary began; distances may not reach before it.
    mutating func decodeChunk(_ rc: inout RangeDecoder, unpacked: Int, out: inout [UInt8], dictStart: Int) throws {
        let target = out.count + unpacked
        let pbMask = (1 << pb) - 1
        let lpMask = (1 << lp) - 1
        while out.count < target {
            let position = out.count - dictStart
            let posState = position & pbMask
            if try rc.bit(&probs, LZMA.isMatchOffset + (state << 4) + posState) == 0 {
                // literal
                let prev = position > 0 ? Int(out[out.count - 1]) : 0
                let litBase = LZMA.literalOffset + 0x300 * (((position & lpMask) << lc) + (prev >> (8 - lc)))
                var symbol = 1
                if state >= 7 {
                    guard rep0 < position else { throw XZError("corrupt LZMA data") }
                    var matchByte = Int(out[out.count - rep0 - 1])
                    while symbol < 0x100 {
                        let matchBit = (matchByte >> 7) & 1
                        matchByte <<= 1
                        let b = try rc.bit(&probs, litBase + ((1 + matchBit) << 8) + symbol)
                        symbol = (symbol << 1) | b
                        if matchBit != b { break }
                    }
                }
                while symbol < 0x100 {
                    symbol = (symbol << 1) | (try rc.bit(&probs, litBase + symbol))
                }
                out.append(UInt8(symbol & 0xFF))
                state = state < 4 ? 0 : (state < 10 ? state - 3 : state - 6)
                continue
            }
            var length: Int
            if try rc.bit(&probs, LZMA.isRepOffset + state) != 0 {
                guard position > 0 else { throw XZError("corrupt LZMA data") }
                if try rc.bit(&probs, LZMA.isRepG0Offset + state) == 0 {
                    if try rc.bit(&probs, LZMA.isRep0LongOffset + (state << 4) + posState) == 0 {
                        // short rep: one byte from rep0
                        guard rep0 < position else { throw XZError("corrupt LZMA data") }
                        out.append(out[out.count - rep0 - 1])
                        state = state < 7 ? 9 : 11
                        continue
                    }
                } else {
                    var dist: Int
                    if try rc.bit(&probs, LZMA.isRepG1Offset + state) == 0 {
                        dist = rep1
                    } else {
                        if try rc.bit(&probs, LZMA.isRepG2Offset + state) == 0 {
                            dist = rep2
                        } else {
                            dist = rep3
                            rep3 = rep2
                        }
                        rep2 = rep1
                    }
                    rep1 = rep0
                    rep0 = dist
                }
                length = try decodeLength(&rc, base: LZMA.repLenOffset, posState: posState)
                state = state < 7 ? 8 : 11
            } else {
                rep3 = rep2
                rep2 = rep1
                rep1 = rep0
                length = try decodeLength(&rc, base: LZMA.lenOffset, posState: posState)
                state = state < 7 ? 7 : 10
                let lenState = min(length, 3)
                let posSlot = try rc.tree(&probs, LZMA.posSlotOffset + (lenState << 6), 6)
                if posSlot < 4 {
                    rep0 = posSlot
                } else {
                    let directBits = (posSlot >> 1) - 1
                    var dist = (2 | (posSlot & 1)) << directBits
                    if posSlot < 14 {
                        dist += try rc.reverseTree(&probs, LZMA.posSpecialOffset + dist - posSlot, directBits)
                    } else {
                        dist += Int(try rc.direct(directBits - 4)) << 4
                        dist += try rc.reverseTree(&probs, LZMA.alignOffset, 4)
                    }
                    rep0 = dist
                    // 0xFFFFFFFF is the end-of-stream marker of raw LZMA; LZMA2 chunks never contain it
                    guard dist != 0xFFFF_FFFF else { throw XZError("unexpected LZMA end marker") }
                }
            }
            length += 2
            guard rep0 < position else { throw XZError("LZMA distance reaches before the start of the data") }
            guard out.count + length <= target else { throw XZError("LZMA match crosses a chunk boundary") }
            var from = out.count - rep0 - 1
            for _ in 0 ..< length {
                out.append(out[from])
                from += 1
            }
        }
    }
}

// MARK: LZMA2 and the xz container

private func readVLI(_ data: [UInt8], _ position: inout Int, end: Int) throws -> UInt64 {
    var result: UInt64 = 0
    for i in 0 ..< 9 {
        guard position < end else { throw XZError("truncated xz variable-length integer") }
        let byte = data[position]
        position += 1
        result |= UInt64(byte & 0x7F) << UInt64(7 * i)
        if byte & 0x80 == 0 {
            guard byte != 0 || i == 0 else { throw XZError("non-canonical xz integer") }
            return result
        }
    }
    throw XZError("xz variable-length integer too long")
}

/// Decodes the LZMA2 data of one block starting at `start`; returns where it ended (just after the end marker).
private func decodeLZMA2(_ input: [UInt8], start: Int, end: Int, out: inout [UInt8], limit: Int) throws -> Int {
    var position = start
    var lzma = LZMA()
    var haveProperties = false
    var dictStart = out.count
    var needDictReset = true
    var needState = true
    while true {
        guard position < end else { throw XZError("truncated LZMA2 data") }
        let control = input[position]
        position += 1
        if control == 0 { return position }
        if control < 0x80 {
            guard control == 1 || control == 2 else { throw XZError("bad LZMA2 control byte") }
            guard position + 2 <= end else { throw XZError("truncated LZMA2 chunk") }
            let size = (Int(input[position]) << 8 | Int(input[position + 1])) + 1
            position += 2
            if control == 1 {
                dictStart = out.count
                needDictReset = false
            } else if needDictReset {
                throw XZError("LZMA2 chunk without a dictionary reset")
            }
            guard position + size <= end else { throw XZError("truncated LZMA2 chunk") }
            guard out.count + size <= limit else { throw XZError("decompressed data exceeds the size limit") }
            out.append(contentsOf: input[position ..< position + size])
            position += size
            continue
        }
        guard position + 4 <= end else { throw XZError("truncated LZMA2 chunk") }
        let unpacked = ((Int(control & 0x1F) << 16) | (Int(input[position]) << 8) | Int(input[position + 1])) + 1
        let packed = (Int(input[position + 2]) << 8 | Int(input[position + 3])) + 1
        position += 4
        let reset = (control >> 5) & 3
        if reset == 3 {
            dictStart = out.count
            needDictReset = false
        } else if needDictReset {
            throw XZError("LZMA2 chunk without a dictionary reset")
        }
        if reset >= 2 {
            guard position < end else { throw XZError("truncated LZMA2 chunk") }
            try lzma.setProperties(input[position])
            position += 1
            haveProperties = true
        }
        guard haveProperties else { throw XZError("LZMA2 chunk without properties") }
        if reset >= 1 {
            lzma.resetState()
            needState = false
        } else if needState {
            throw XZError("LZMA2 chunk without a state reset")
        }
        guard position + packed <= end else { throw XZError("truncated LZMA2 chunk") }
        guard out.count + unpacked <= limit else { throw XZError("decompressed data exceeds the size limit") }
        var rc = try RangeDecoder(input, start: position, end: position + packed)
        try lzma.decodeChunk(&rc, unpacked: unpacked, out: &out, dictStart: dictStart)
        position += packed
    }
}

/// Decompresses a complete xz stream (LZMA2 filter only). `limit` caps the size of the result.
func unxz(_ input: [UInt8], limit: Int = 1 << 30) throws -> [UInt8] {
    guard input.count >= 24, input[0 ..< 6].elementsEqual([0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) else {
        throw XZError("not an xz stream")
    }
    guard input[6] == 0, input[7] & 0xF0 == 0 else { throw XZError("unsupported xz stream flags") }
    let flags = input[6 ... 7]
    let storedHeaderCRC = UInt32(input[8]) | UInt32(input[9]) << 8 | UInt32(input[10]) << 16 | UInt32(input[11]) << 24
    guard crc32(flags) == storedHeaderCRC else { throw XZError("xz stream header checksum mismatch") }
    let checkType = Int(input[7] & 0x0F)
    let checkSize: Int
    switch checkType {
    case 0: checkSize = 0
    case 1: checkSize = 4
    case 4: checkSize = 8
    case 10: checkSize = 32
    default: throw XZError("unsupported xz check type \(checkType)")
    }

    var out = [UInt8]()
    var position = 12
    var records = [(unpadded: UInt64, uncompressed: UInt64)]()
    let footerStart = input.count - 12
    while true {
        guard position < footerStart else { throw XZError("xz stream is missing its index") }
        if input[position] == 0 { break } // the index
        // block header
        let headerSize = (Int(input[position]) + 1) * 4
        guard position + headerSize <= footerStart, headerSize >= 8 else { throw XZError("truncated xz block header") }
        let header = input[position ..< position + headerSize]
        let storedCRC = UInt32(input[position + headerSize - 4]) | UInt32(input[position + headerSize - 3]) << 8
            | UInt32(input[position + headerSize - 2]) << 16 | UInt32(input[position + headerSize - 1]) << 24
        guard crc32(header.prefix(headerSize - 4)) == storedCRC else { throw XZError("xz block header checksum mismatch") }
        let blockFlags = input[position + 1]
        guard blockFlags & 0x3C == 0, blockFlags & 0x03 == 0 else { throw XZError("unsupported xz filter chain") }
        var p = position + 2
        let headerEnd = position + headerSize - 4
        var declaredCompressed: UInt64?
        var declaredUncompressed: UInt64?
        if blockFlags & 0x40 != 0 { declaredCompressed = try readVLI(input, &p, end: headerEnd) }
        if blockFlags & 0x80 != 0 { declaredUncompressed = try readVLI(input, &p, end: headerEnd) }
        let filterID = try readVLI(input, &p, end: headerEnd)
        let propsSize = try readVLI(input, &p, end: headerEnd)
        guard filterID == 0x21, propsSize == 1, p < headerEnd else { throw XZError("unsupported xz filter (only LZMA2)") }
        guard input[p] <= 40 else { throw XZError("bad LZMA2 dictionary size") }
        p += 1
        guard input[p ..< headerEnd].allSatisfy({ $0 == 0 }) else { throw XZError("nonzero xz block header padding") }

        let dataStart = position + headerSize
        let before = out.count
        let dataEnd = try decodeLZMA2(input, start: dataStart, end: footerStart, out: &out, limit: limit)
        let compressedSize = dataEnd - dataStart
        if let d = declaredCompressed, d != UInt64(compressedSize) { throw XZError("xz block size mismatch") }
        if let d = declaredUncompressed, d != UInt64(out.count - before) { throw XZError("xz block size mismatch") }
        var next = dataEnd
        while (next - position) % 4 != 0 {
            guard next < footerStart, input[next] == 0 else { throw XZError("nonzero xz block padding") }
            next += 1
        }
        guard next + checkSize <= footerStart else { throw XZError("truncated xz block check") }
        let produced = out[before...]
        switch checkType {
        case 1:
            let stored = UInt32(input[next]) | UInt32(input[next + 1]) << 8 | UInt32(input[next + 2]) << 16 | UInt32(input[next + 3]) << 24
            guard crc32(produced) == stored else { throw XZError("xz block CRC32 mismatch") }
        case 4:
            var stored: UInt64 = 0
            for i in 0 ..< 8 { stored |= UInt64(input[next + i]) << UInt64(8 * i) }
            guard crc64(produced) == stored else { throw XZError("xz block CRC64 mismatch") }
        default:
            break // none, or SHA-256 (not verified here)
        }
        next += checkSize
        records.append((UInt64(headerSize + compressedSize + checkSize), UInt64(out.count - before)))
        position = next
    }

    // index: indicator, record count, records, padding, CRC32
    let indexStart = position
    var p = position + 1
    let recordCount = try readVLI(input, &p, end: footerStart)
    guard recordCount == UInt64(records.count) else { throw XZError("xz index does not match the blocks") }
    for record in records {
        let unpadded = try readVLI(input, &p, end: footerStart)
        let uncompressed = try readVLI(input, &p, end: footerStart)
        guard unpadded == record.unpadded, uncompressed == record.uncompressed else {
            throw XZError("xz index does not match the blocks")
        }
    }
    while (p - indexStart) % 4 != 0 {
        guard p < footerStart, input[p] == 0 else { throw XZError("nonzero xz index padding") }
        p += 1
    }
    guard p + 4 == footerStart else { throw XZError("unexpected data after the xz index") }
    let storedIndexCRC = UInt32(input[p]) | UInt32(input[p + 1]) << 8 | UInt32(input[p + 2]) << 16 | UInt32(input[p + 3]) << 24
    guard crc32(input[indexStart ..< p]) == storedIndexCRC else { throw XZError("xz index checksum mismatch") }

    // footer: CRC32, backward size, flags, "YZ"
    guard input[footerStart + 10] == 0x59, input[footerStart + 11] == 0x5A else { throw XZError("bad xz footer") }
    guard input[footerStart + 8] == input[6], input[footerStart + 9] == input[7] else { throw XZError("xz footer flags differ from the header") }
    let storedFooterCRC = UInt32(input[footerStart]) | UInt32(input[footerStart + 1]) << 8
        | UInt32(input[footerStart + 2]) << 16 | UInt32(input[footerStart + 3]) << 24
    guard crc32(input[footerStart + 4 ..< footerStart + 10]) == storedFooterCRC else { throw XZError("xz footer checksum mismatch") }
    let storedBackward = UInt32(input[footerStart + 4]) | UInt32(input[footerStart + 5]) << 8
        | UInt32(input[footerStart + 6]) << 16 | UInt32(input[footerStart + 7]) << 24
    let backward = (Int(storedBackward) + 1) * 4
    guard backward == footerStart - indexStart else { throw XZError("xz backward size mismatch") }
    return out
}
