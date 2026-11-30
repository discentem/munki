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
/// macOS mounts images with hdiutil (HdiutilDiskImages). A platform without hdiutil uses NativeDiskImages, which
/// extracts the files of an image into a directory. The free functions below keep their long-standing names and
/// signatures (`only` is an optional addition) and call the handler for the current platform, so callers do not change.
protocol DiskImageHandler {
    /// Makes the files of the image available in a directory and returns that directory.
    ///
    /// `only` lists the paths (relative to the volume root; `*` and `?` match within a name) the caller will read.
    /// A handler that has to extract files may restrict itself to those; hdiutil always provides everything.
    func mount(_ dmgPath: String, useShadow: Bool, useExistingMounts: Bool, randomMountpoint: Bool,
               skipVerification: Bool, only: [String]?) throws -> String
    /// Makes one more path available in a directory returned by `mount(... only:)`.
    func extend(_ mountpoint: String, with path: String) throws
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
               skipVerification: Bool, only _: [String]?) throws -> String
    {
        return try hdiutilMountdmg(dmgPath, useShadow: useShadow, useExistingMounts: useExistingMounts,
                                   randomMountpoint: randomMountpoint, skipVerification: skipVerification)
    }

    func extend(_ mountpoint: String, with path: String) throws {} // an attached image already has everything
    func unmount(_ mountpoint: String) throws { try hdiutilUnmountdmg(mountpoint) }
    func isMounted(_ dmgPath: String) -> Bool { hdiutilDiskImageIsMounted(dmgPath) }
    func isMountPoint(_ path: String) -> Bool { hdiutilPathIsVolumeMountPoint(path) }
    func diskImage(forMountPoint path: String) -> String? { hdiutilDiskImageForMountPoint(path) }
    func isWritable(_ dmgPath: String) -> Bool { hdiutilDmgIsWritable(dmgPath) }
}

#if os(macOS)
    let diskImageHandler: DiskImageHandler = HdiutilDiskImages()
#else
    let diskImageHandler: DiskImageHandler = NativeDiskImages()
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
              skipVerification: Bool = false,
              only: [String]? = nil) throws -> String
{
    return try diskImageHandler.mount(dmgPath, useShadow: useShadow, useExistingMounts: useExistingMounts,
                                      randomMountpoint: randomMountpoint, skipVerification: skipVerification, only: only)
}

/// Makes `path` (relative to the volume root) available in a mountpoint returned by `mountdmg(... only:)`.
func extendMountedDmg(_ mountpoint: String, with path: String) throws {
    try diskImageHandler.extend(mountpoint, with: path)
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
