//
//  dmgutils.swift
//  munki
//
//  Created by Greg Neagle on 6/30/24.
//  Copyright 2024-2026 The Munki Project. All rights reserved.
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

// MARK: platform interface

/// What Munki needs from disk images, independent of how a platform provides it.
///
/// macOS mounts images with hdiutil (HdiutilDiskImages). A platform without hdiutil needs an implementation that can
/// present an image's files as a directory; until one exists, UnsupportedDiskImages reports clearly that disk images
/// cannot be used. The free functions below keep their long-standing names and signatures and call the handler
/// for the current platform, so callers do not change.
protocol DiskImageHandler {
    /// Makes the files of the image available in a directory and returns that directory.
    func mount(_ dmgPath: String, useShadow: Bool, useExistingMounts: Bool, randomMountpoint: Bool,
               skipVerification: Bool) throws -> String
    /// Releases a directory returned by `mount`.
    func unmount(_ mountpoint: String) throws
    func isMounted(_ dmgPath: String) -> Bool
    func isMountPoint(_ path: String) -> Bool
    func diskImage(forMountPoint path: String) -> String?
    func isWritable(_ dmgPath: String) -> Bool
}

/// Disk images through /usr/bin/hdiutil (macOS).
struct HdiutilDiskImages: DiskImageHandler {
    func mount(_ dmgPath: String, useShadow: Bool, useExistingMounts: Bool, randomMountpoint: Bool,
               skipVerification: Bool) throws -> String
    {
        return try hdiutilMountdmg(dmgPath, useShadow: useShadow, useExistingMounts: useExistingMounts,
                                   randomMountpoint: randomMountpoint, skipVerification: skipVerification)
    }

    func unmount(_ mountpoint: String) throws { try hdiutilUnmountdmg(mountpoint) }
    func isMounted(_ dmgPath: String) -> Bool { hdiutilDiskImageIsMounted(dmgPath) }
    func isMountPoint(_ path: String) -> Bool { hdiutilPathIsVolumeMountPoint(path) }
    func diskImage(forMountPoint path: String) -> String? { hdiutilDiskImageForMountPoint(path) }
    func isWritable(_ dmgPath: String) -> Bool { hdiutilDmgIsWritable(dmgPath) }
}

/// Used where no disk image support exists: nothing is mounted, and trying to mount says why it cannot work.
struct UnsupportedDiskImages: DiskImageHandler {
    func mount(_ dmgPath: String, useShadow: Bool, useExistingMounts: Bool, randomMountpoint: Bool,
               skipVerification: Bool) throws -> String
    {
        let name = (dmgPath as NSString).lastPathComponent
        throw MunkiError("Disk images are not supported on this platform, so \(name) cannot be opened")
    }

    func unmount(_ mountpoint: String) throws {}
    func isMounted(_ dmgPath: String) -> Bool { false }
    func isMountPoint(_ path: String) -> Bool { false }
    func diskImage(forMountPoint path: String) -> String? { nil }
    func isWritable(_ dmgPath: String) -> Bool { false }
}

#if os(macOS)
    let diskImageHandler: DiskImageHandler = HdiutilDiskImages()
#else
    let diskImageHandler: DiskImageHandler = UnsupportedDiskImages()
#endif

/// Returns true if the given disk image is currently mounted
func diskImageIsMounted(_ dmgPath: String) -> Bool {
    return diskImageHandler.isMounted(dmgPath)
}

/// Returns a boolean to indicate if path is a mountpoint for a disk image
func pathIsVolumeMountPoint(_ path: String) -> Bool {
    return diskImageHandler.isMountPoint(path)
}

/// Attempts to find the path to a dmg for a given mount point
func diskImageForMountPoint(_ path: String) -> String? {
    return diskImageHandler.diskImage(forMountPoint: path)
}

/// Attempts to determine if the given disk image is writable
func dmgIsWritable(_ dmgPath: String) -> Bool {
    return diskImageHandler.isWritable(dmgPath)
}

/// Attempts to mount the dmg at dmgpath
/// and returns the first item in the list of mountpoints
/// If use_shadow is true, mount image with shadow file
/// If random_mountpoint, mount at random dir under /tmp
func mountdmg(_ dmgPath: String,
              useShadow: Bool = false,
              useExistingMounts: Bool = false,
              randomMountpoint: Bool = true,
              skipVerification: Bool = false) throws -> String
{
    return try diskImageHandler.mount(dmgPath, useShadow: useShadow, useExistingMounts: useExistingMounts,
                                      randomMountpoint: randomMountpoint, skipVerification: skipVerification)
}

/// Unmounts the dmg at mountpoint
func unmountdmg(_ mountpoint: String) throws {
    try diskImageHandler.unmount(mountpoint)
}

// MARK: hdiutil implementation

/// Runs an hdiutil <command> on a dmg and attempts to return a plist data structure
func hdiutilData(arguments: [String], stdIn: String = "") throws -> PlistDict {
    var hdiUtilArgs = arguments
    if !hdiUtilArgs.contains("-plist") {
        hdiUtilArgs.append("-plist")
    }
    let results = runCLI("/usr/bin/hdiutil", arguments: hdiUtilArgs, stdIn: stdIn)
    if results.exitcode != 0 {
        throw MunkiError("hdiutil error \(results.error) with arguments \(arguments)")
    }
    let (plistStr, _) = parseFirstPlist(fromString: results.output)
    if !plistStr.isEmpty {
        do {
            if let plist = try readPlist(fromString: plistStr) as? PlistDict {
                return plist
            }
        } catch {
            return PlistDict()
        }
    }
    return PlistDict()
}

/// Runs hdiutil imageinfo on a dmg and returns a plist data structure
func dmgImageInfo(_ dmgPath: String) throws -> PlistDict {
    return try hdiutilData(arguments: ["imageinfo", dmgPath])
}

/// Attempts to determine if the given disk image is writable
func hdiutilDmgIsWritable(_ dmgPath: String) -> Bool {
    guard let imageInfo = try? dmgImageInfo(dmgPath) else { return false }
    if let format = imageInfo["Format"] as? String {
        if ["UDSB", "UDSP", "UDRW", "RdWr"].contains(format) {
            return true
        }
    }
    return false
}

/// Returns true if dmg has a Software License Agreement.
/// These dmgs normally cannot be attached without user intervention
func dmgHasSLA(_ dmgPath: String) -> Bool {
    guard let imageInfo = try? dmgImageInfo(dmgPath) else { return false }
    if let properties = imageInfo["Properties"] as? PlistDict {
        if let hasSLA = properties["Software License Agreement"] as? Bool {
            return hasSLA
        }
    }
    return false
}

/// Runs hdiutil info on a dmg and returns a plist data structure
func hdiutilInfo() throws -> PlistDict {
    return try hdiutilData(arguments: ["info"])
}

/// Returns a boolean to indicate if path is a mountpoint for a disk image
func hdiutilPathIsVolumeMountPoint(_ path: String) -> Bool {
    guard let info = try? hdiutilInfo() else { return false }
    if let images = info["images"] as? [PlistDict] {
        // "images" is an array of dicts
        for image in images {
            if let systemEntities = image["system-entities"] as? [PlistDict] {
                // "system-entities" is an array of dicts
                for entity in systemEntities {
                    if let mountpoint = entity["mount-point"] as? String {
                        // there's a mount-point for this!
                        if path == mountpoint {
                            // our path is this mountpoint
                            return true
                        }
                    }
                }
            }
        }
    }
    return false
}

/// Attempts to find the path to a dmg for a given mount point
func hdiutilDiskImageForMountPoint(_ path: String) -> String? {
    guard let info = try? hdiutilInfo() else { return nil }
    if let images = info["images"] as? [PlistDict] {
        // "images" is an array of dicts
        for image in images {
            if let imagePath = image["image-path"] as? String {
                if let systemEntities = image["system-entities"] as? [PlistDict] {
                    // "system-entities" is an array of dicts
                    for entity in systemEntities {
                        if let mountpoint = entity["mount-point"] as? String {
                            // there's a mount-point for this!
                            if path == mountpoint {
                                // our path is this mountpoint
                                return imagePath
                            }
                        }
                    }
                }
            }
        }
    }
    return nil
}

/// Returns the mountpoint for the given disk image/
func mountPointForDiskImage(_ dmgPath: String) -> String? {
    guard let info = try? hdiutilInfo() else { return nil }
    if let images = info["images"] as? [PlistDict] {
        // "images" is an array of dicts
        for image in images {
            if let imagePath = image["image-path"] as? String {
                // "image-path" is path to dmg file
                if imagePath == dmgPath {
                    // this is our disk image
                    if let systemEntities = image["system-entities"] as? [PlistDict] {
                        // "system-entities" is an array of dicts
                        for entity in systemEntities {
                            if let mountpoint = entity["mount-point"] as? String {
                                // there's a mount-point for this!
                                return mountpoint
                            }
                        }
                    }
                }
            }
        }
    }
    return nil
}

/// Returns true if the given disk image is currently mounted
func hdiutilDiskImageIsMounted(_ dmgPath: String) -> Bool {
    if mountPointForDiskImage(dmgPath) != nil {
        return true
    }
    return false
}

/// Attempts to mount the dmg at dmgpath
/// and returns the first item in the list of mountpoints
/// If use_shadow is true, mount image with shadow file
/// If random_mountpoint, mount at random dir under /tmp
func hdiutilMountdmg(_ dmgPath: String,
              useShadow: Bool = false,
              useExistingMounts: Bool = false,
              randomMountpoint: Bool = true,
              skipVerification: Bool = false) throws -> String
{
    let dmgName = (dmgPath as NSString).lastPathComponent

    if useExistingMounts, let currentMountPoint = mountPointForDiskImage(dmgPath) {
        return currentMountPoint
    }

    // attempt to mount the dmg
    var stdIn = ""
    if dmgHasSLA(dmgPath) {
        stdIn = "Y\n"
    }
    var arguments = ["attach", dmgPath, "-nobrowse"]
    if randomMountpoint {
        arguments += ["-mountRandom", "/tmp"]
    }
    if useShadow {
        arguments.append("-shadow")
    }
    if skipVerification {
        arguments.append("-noverify")
    }
    let plistData = try hdiutilData(arguments: arguments, stdIn: stdIn)
    if let systemEntities = plistData["system-entities"] as? [PlistDict] {
        for entity in systemEntities {
            if let mountPoint = entity["mount-point"] as? String {
                return mountPoint
            }
        }
    }
    throw MunkiError("Could not get mountpoint info from results of hdiutil attach \(dmgName)")
}

/// Unmounts the dmg at mountpoint
func hdiutilUnmountdmg(_ mountpoint: String) throws {
    var arguments = ["detach", mountpoint]
    let results = runCLI("/usr/bin/hdiutil", arguments: arguments)
    if results.exitcode != 0 {
        // regular unmount failed; try to force unmount
        arguments.append("-force")
        let results = runCLI("/usr/bin/hdiutil", arguments: arguments)
        if results.exitcode != 0 {
            throw MunkiError("Failed to unmount \(mountpoint): \(results.error)")
        }
    }
}
