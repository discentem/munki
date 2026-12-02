//
//  inflate.swift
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

// A small, dependency-free decoder for DEFLATE (RFC 1951) data and zlib streams (RFC 1950).
//
// swift-corelibs-foundation has no zlib binding, and a flat installer package (a xar archive) stores its table of
// contents and most of its members zlib-compressed. This follows the structure of zlib's reference decoder
// "puff.c": slow compared to zlib proper, but small and easy to check, which is the right trade for the few
// kilobytes of XML metadata that makepkginfo reads.

struct InflateError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private let maxBits = 15
private let maxLCodes = 286
private let maxDCodes = 30
private let fixedLCodes = 288

private let lengthBase: [Int] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
private let lengthExtra: [Int] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
private let distBase: [Int] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                               257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                               8193, 12289, 16385, 24577]
private let distExtra: [Int] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
private let codeLengthOrder: [Int] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

/// A canonical Huffman code, described by how many codes there are of each length and the symbols in code order.
private struct Huffman {
    var count = [Int](repeating: 0, count: maxBits + 1)
    var symbol: [Int]

    /// Builds the code from a list of code lengths. Returns nil when the lengths are over-subscribed.
    /// An incomplete code is accepted here and rejected at decode time only if it is actually used.
    init?(lengths: ArraySlice<Int>) {
        symbol = [Int](repeating: 0, count: lengths.count)
        for len in lengths {
            count[len] += 1
        }
        var left = 1
        for len in 1 ... maxBits {
            left <<= 1
            left -= count[len]
            if left < 0 { return nil }
        }
        var offsets = [Int](repeating: 0, count: maxBits + 1)
        for len in 1 ..< maxBits {
            offsets[len + 1] = offsets[len] + count[len]
        }
        for (index, len) in lengths.enumerated() where len != 0 {
            symbol[offsets[len]] = index
            offsets[len] += 1
        }
    }
}

private struct Inflater {
    let input: [UInt8]
    var position = 0
    var bitBuffer = 0
    var bitCount = 0
    var output: [UInt8] = []
    let limit: Int

    init(_ input: [UInt8], start: Int, limit: Int) {
        self.input = input
        position = start
        self.limit = limit
    }

    mutating func bits(_ need: Int) throws -> Int {
        var value = bitBuffer
        while bitCount < need {
            guard position < input.count else { throw InflateError("unexpected end of compressed data") }
            value |= Int(input[position]) << bitCount
            position += 1
            bitCount += 8
        }
        bitBuffer = value >> need
        bitCount -= need
        return value & ((1 << need) - 1)
    }

    mutating func decode(_ h: Huffman) throws -> Int {
        var code = 0
        var first = 0
        var index = 0
        for len in 1 ... maxBits {
            code |= try bits(1)
            let count = h.count[len]
            if code - count < first {
                return h.symbol[index + (code - first)]
            }
            index += count
            first += count
            first <<= 1
            code <<= 1
        }
        throw InflateError("invalid Huffman code")
    }

    mutating func stored() throws {
        bitBuffer = 0
        bitCount = 0
        guard position + 4 <= input.count else { throw InflateError("truncated stored block") }
        let len = Int(input[position]) | Int(input[position + 1]) << 8
        let nlen = Int(input[position + 2]) | Int(input[position + 3]) << 8
        guard len == (~nlen & 0xFFFF) else { throw InflateError("stored block length check failed") }
        position += 4
        guard position + len <= input.count else { throw InflateError("truncated stored block") }
        guard output.count + len <= limit else { throw InflateError("decompressed data exceeds the size limit") }
        output.append(contentsOf: input[position ..< position + len])
        position += len
    }

    mutating func codes(_ lencode: Huffman, _ distcode: Huffman) throws {
        while true {
            var symbol = try decode(lencode)
            if symbol < 256 {
                guard output.count < limit else { throw InflateError("decompressed data exceeds the size limit") }
                output.append(UInt8(symbol))
            } else if symbol == 256 {
                return
            } else {
                symbol -= 257
                guard symbol < 29 else { throw InflateError("invalid length code") }
                let len = lengthBase[symbol] + (try bits(lengthExtra[symbol]))
                let dsym = try decode(distcode)
                guard dsym < 30 else { throw InflateError("invalid distance code") }
                let dist = distBase[dsym] + (try bits(distExtra[dsym]))
                guard dist <= output.count else { throw InflateError("distance reaches before the start of the output") }
                guard output.count + len <= limit else { throw InflateError("decompressed data exceeds the size limit") }
                var from = output.count - dist
                for _ in 0 ..< len {
                    output.append(output[from])
                    from += 1
                }
            }
        }
    }

    mutating func fixed() throws {
        var lengths = [Int](repeating: 0, count: fixedLCodes)
        for i in 0 ..< 144 { lengths[i] = 8 }
        for i in 144 ..< 256 { lengths[i] = 9 }
        for i in 256 ..< 280 { lengths[i] = 7 }
        for i in 280 ..< 288 { lengths[i] = 8 }
        guard let lencode = Huffman(lengths: lengths[...]),
              let distcode = Huffman(lengths: [Int](repeating: 5, count: maxDCodes)[...])
        else { throw InflateError("internal error building fixed codes") }
        try codes(lencode, distcode)
    }

    mutating func dynamic() throws {
        let nlen = try bits(5) + 257
        let ndist = try bits(5) + 1
        let ncode = try bits(4) + 4
        guard nlen <= maxLCodes, ndist <= maxDCodes else { throw InflateError("too many length or distance codes") }
        var lengths = [Int](repeating: 0, count: 19)
        for i in 0 ..< ncode {
            lengths[codeLengthOrder[i]] = try bits(3)
        }
        guard let lencodeCodes = Huffman(lengths: lengths[...]) else {
            throw InflateError("over-subscribed code length code")
        }
        var all = [Int](repeating: 0, count: nlen + ndist)
        var index = 0
        while index < nlen + ndist {
            let symbol = try decode(lencodeCodes)
            if symbol < 16 {
                all[index] = symbol
                index += 1
            } else {
                var previous = 0
                var repeatCount = 0
                switch symbol {
                case 16:
                    guard index > 0 else { throw InflateError("repeat with no previous length") }
                    previous = all[index - 1]
                    repeatCount = 3 + (try bits(2))
                case 17:
                    repeatCount = 3 + (try bits(3))
                default:
                    repeatCount = 11 + (try bits(7))
                }
                guard index + repeatCount <= nlen + ndist else { throw InflateError("too many code lengths") }
                for _ in 0 ..< repeatCount {
                    all[index] = previous
                    index += 1
                }
            }
        }
        guard all[256] != 0 else { throw InflateError("no end-of-block code") }
        guard let lencode = Huffman(lengths: all[0 ..< nlen]),
              let distcode = Huffman(lengths: all[nlen ..< nlen + ndist])
        else { throw InflateError("over-subscribed literal/length or distance code") }
        try codes(lencode, distcode)
    }

    mutating func run() throws {
        var last = false
        repeat {
            last = try bits(1) == 1
            switch try bits(2) {
            case 0: try stored()
            case 1: try fixed()
            case 2: try dynamic()
            default: throw InflateError("invalid block type")
            }
        } while !last
    }
}

/// Decompresses raw DEFLATE data. `limit` caps the size of the result so a hostile archive cannot exhaust memory.
func inflate(_ data: [UInt8], limit: Int = 1 << 30) throws -> [UInt8] {
    var inflater = Inflater(data, start: 0, limit: limit)
    try inflater.run()
    return inflater.output
}

/// Adler-32 checksum, the trailer of a zlib stream.
func adler32(_ data: [UInt8]) -> UInt32 {
    var a: UInt32 = 1
    var b: UInt32 = 0
    for byte in data {
        a = (a + UInt32(byte)) % 65521
        b = (b + a) % 65521
    }
    return (b << 16) | a
}

/// Decompresses a zlib stream (RFC 1950), verifying its header and Adler-32 trailer.
func zlibDecompress(_ data: [UInt8], limit: Int = 1 << 30) throws -> [UInt8] {
    guard data.count >= 6 else { throw InflateError("zlib stream too short") }
    let cmf = Int(data[0])
    let flg = Int(data[1])
    guard cmf & 0x0F == 8, (cmf << 8 | flg) % 31 == 0 else { throw InflateError("not a zlib stream") }
    guard flg & 0x20 == 0 else { throw InflateError("zlib preset dictionaries are not supported") }
    var inflater = Inflater(data, start: 2, limit: limit)
    try inflater.run()
    let end = inflater.position
    guard end + 4 <= data.count else { throw InflateError("missing zlib checksum") }
    let expected = UInt32(data[end]) << 24 | UInt32(data[end + 1]) << 16 | UInt32(data[end + 2]) << 8 | UInt32(data[end + 3])
    guard adler32(inflater.output) == expected else { throw InflateError("zlib checksum mismatch") }
    return inflater.output
}
