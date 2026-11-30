//
//  nativediskimages.swift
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

/// Disk images without hdiutil: the files of an image's HFS+ volume are extracted into a scratch directory, which
/// stands in for the mountpoint, and "unmounting" deletes it.
///
/// Callers that only need a few files can pass `only` (paths relative to the volume root, with `*` and `?`
/// wildcards) so the rest of a large image is never decompressed, and ask for more later with `extend`.
///
/// Not supported, and reported as such: APFS volumes, LZFSE/ADC-compressed images, HFS+ transparent compression.
/// Extraction is read-only, so images are never writable, and `useShadow` has no effect.
final class NativeDiskImages: DiskImageHandler {
    private final class Entry {
        let dmgPath: String
        let directory: String
        let volume: HFSPlusVolume
        let image: UdifImage // keeps the file open for the volume's lifetime
        var references = 1
        init(dmgPath: String, directory: String, volume: HFSPlusVolume, image: UdifImage) {
            self.dmgPath = dmgPath
            self.directory = directory
            self.volume = volume
            self.image = image
        }
    }

    private var entries: [String: Entry] = [:] // by directory

    private func entry(forImage dmgPath: String) -> Entry? {
        let canonical = (dmgPath as NSString).resolvingSymlinksInPath
        return entries.values.first { $0.dmgPath == canonical }
    }

    private static func findVolume(in image: UdifImage) throws -> HFSPlusVolume {
        var sawAPFS = false
        for partition in image.partitions where partition.size >= 4096 {
            let head = try partition.read(0, 4096)
            if head[32 ..< 36].elementsEqual(Array("NXSB".utf8)) {
                sawAPFS = true
                continue
            }
            if head[1024 ..< 1026].elementsEqual(Array("H+".utf8)) || head[1024 ..< 1026].elementsEqual(Array("HX".utf8)) {
                return try HFSPlusVolume(partition: partition)
            }
        }
        if sawAPFS { throw DiskImageError("this disk image contains an APFS volume, which is not supported") }
        throw DiskImageError("no HFS+ volume found in the disk image")
    }

    func mount(_ dmgPath: String, useShadow: Bool, useExistingMounts: Bool, randomMountpoint: Bool,
               skipVerification: Bool, only: [String]?) throws -> String
    {
        do {
            if let existing = entry(forImage: dmgPath) {
                try existing.volume.extract(to: existing.directory, only: only)
                existing.references += 1
                return existing.directory
            }
            let image = try UdifImage(path: dmgPath)
            let volume = try NativeDiskImages.findVolume(in: image)
            guard let directory = TempDir.shared.makeTempDir() else { throw DiskImageError("could not create a scratch directory") }
            do {
                try volume.extract(to: directory, only: only)
            } catch {
                try? FileManager.default.removeItem(atPath: directory)
                throw error
            }
            let entry = Entry(dmgPath: (dmgPath as NSString).resolvingSymlinksInPath, directory: directory, volume: volume, image: image)
            entries[directory] = entry
            return directory
        } catch let error as DiskImageError {
            throw MunkiError(error.description)
        }
    }

    func extend(_ mountpoint: String, with path: String) throws {
        guard let entry = entries[mountpoint] else { return }
        do {
            try entry.volume.extract(to: entry.directory, only: [path])
        } catch let error as DiskImageError {
            throw MunkiError(error.description)
        }
    }

    func unmount(_ mountpoint: String) throws {
        guard let entry = entries[mountpoint] else { return }
        entry.references -= 1
        if entry.references <= 0 {
            entries[mountpoint] = nil
            try? FileManager.default.removeItem(atPath: entry.directory)
        }
    }

    func isMounted(_ dmgPath: String) -> Bool { entry(forImage: dmgPath) != nil }
    func isMountPoint(_ path: String) -> Bool { entries[path] != nil }
    func diskImage(forMountPoint path: String) -> String? { entries[path]?.dmgPath }
    func isWritable(_ dmgPath: String) -> Bool { false }
}
